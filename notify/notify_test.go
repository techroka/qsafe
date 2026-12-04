// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package notify

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// receiver is an httptest webhook endpoint that records requests.
type receiver struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	hdrs   []http.Header
	status int
	hits   atomic.Int32
}

func newReceiver(t *testing.T, status int) *receiver {
	r := &receiver{status: status}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.bodies, r.hdrs = append(r.bodies, b), append(r.hdrs, req.Header.Clone())
		r.mu.Unlock()
		r.hits.Add(1)
		if r.status >= 300 && r.status < 400 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) url(t *testing.T) *url.URL {
	u, err := url.Parse(r.srv.URL + "/hook/secret-token-path")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func testNotifier(t *testing.T, cfg Config) *Notifier {
	t.Helper()
	cfg.Enabled = true
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	n, err := New(cfg, quiet())
	if err != nil {
		t.Fatal(err)
	}
	n.backoff = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { n.Close(context.Background()) })
	return n
}

func sampleEvent() Event {
	return Event{JobID: "job_1", At: time.Now(), Asset: Asset{ID: "a1", Name: "web-01", Kind: "host"}, Findings: []Finding{
		{ID: "f1", Type: "ssh-config", Collector: "ssh", Algorithm: "ssh-rsa", QuantumRisk: "quantum-vulnerable", Severity: "high"},
		{ID: "f2", Type: "ssh-config", Collector: "ssh", Algorithm: "aes128-ctr", QuantumRisk: "quantum-weakened", Severity: "medium"},
		{ID: "f3", Type: "vpn-wireguard", Collector: "vpn", Algorithm: "x25519", QuantumRisk: "quantum-vulnerable", Severity: "high", Reopened: true},
	}}
}

func waitHits(t *testing.T, r *receiver, want int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for r.hits.Load() < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := r.hits.Load(); got != want {
		t.Fatalf("receiver hits = %d, want %d", got, want)
	}
}

func TestDisabledByDefault(t *testing.T) {
	cfg, err := ConfigFromEnv(envMap(map[string]string{
		// Channels configured but no enable flag: nothing is turned on.
		EnvWebhookURLs: "https://hooks.example.com/x", EnvSMTPAddr: "mail.example.com:587",
	}))
	if err != nil || cfg.Enabled || len(cfg.Webhooks) != 0 || cfg.SMTP != nil {
		t.Fatalf("default config must be disabled and ignore channels: %+v %v", cfg, err)
	}
	n, err := New(cfg, nil)
	if err != nil || n != nil {
		t.Fatalf("disabled config must give a nil notifier: %v %v", n, err)
	}
	if n.Enqueue(sampleEvent()) {
		t.Fatal("nil notifier must not accept events")
	}
	if n.Send(sampleEvent()) == nil {
		t.Fatal("Send on a disabled notifier must fail")
	}
	n.Close(context.Background()) // no panic
}

func TestConfigValidation(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "smtp-password")
	if err := os.WriteFile(pw, []byte("fake-smtp-password-placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(dir, "hooks")
	if err := os.WriteFile(hooks, []byte("# comment\nhttps://hooks.example.com/a\nhttp://127.0.0.1:9/b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := map[string]string{EnvEnabled: "true", EnvWebhookURLsFile: hooks, EnvSMTPAddr: "mail.example.com:587", EnvSMTPFrom: "QSafe <qsafe@example.com>",
		EnvSMTPTo: "sec@example.com, ops@example.com", EnvSMTPUsername: "qsafe", EnvSMTPPasswordF: pw, EnvMinRisk: "quantum-weakened", EnvTopN: "5"}
	cfg, err := ConfigFromEnv(envMap(ok))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || len(cfg.Webhooks) != 2 || cfg.SMTP.Password != "fake-smtp-password-placeholder" || cfg.SMTP.TLS != SMTPStartTLS ||
		len(cfg.SMTP.To) != 2 || cfg.MinRisk != "quantum-weakened" || cfg.TopN != 5 || cfg.Timeout != DefaultTimeout {
		t.Fatalf("config %+v smtp %+v", cfg, cfg.SMTP)
	}

	bad := []map[string]string{
		{EnvEnabled: "true"}, // no channel
		{EnvEnabled: "maybe", EnvWebhookURLs: "https://hooks.example.com/a"},
		{EnvEnabled: "true", EnvWebhookURLs: "http://hooks.example.com/a"},          // plain http off loopback
		{EnvEnabled: "true", EnvWebhookURLs: "https://user:pw@hooks.example.com/a"}, // credentials in URL
		{EnvEnabled: "true", EnvWebhookURLs: "ftp://hooks.example.com/a"},           // scheme
		{EnvEnabled: "true", EnvWebhookURLs: "https://hooks.example.com/a", EnvMinRisk: "scary"},
		{EnvEnabled: "true", EnvWebhookURLs: "https://hooks.example.com/a", EnvTopN: "0"},
		{EnvEnabled: "true", EnvWebhookURLs: "https://hooks.example.com/a", EnvWebhookSecret: "x", EnvWebhookSecretF: pw},
		{EnvEnabled: "true", EnvSMTPAddr: "mail.example.com:25", EnvSMTPFrom: "qsafe@example.com", EnvSMTPTo: "a@example.com", EnvSMTPTLS: "none"},
		{EnvEnabled: "true", EnvSMTPAddr: "mail.example.com", EnvSMTPFrom: "qsafe@example.com", EnvSMTPTo: "a@example.com"},
		{EnvEnabled: "true", EnvSMTPAddr: "mail.example.com:587", EnvSMTPFrom: "qsafe@example.com"},
		{EnvEnabled: "true", EnvSMTPAddr: "mail.example.com:587", EnvSMTPFrom: "qsafe@example.com", EnvSMTPTo: "a@example.com", EnvSMTPUsername: "u"},
		{EnvEnabled: "true", EnvSMTPAddr: "mail.example.com:587", EnvSMTPFrom: "qsafe@example.com", EnvSMTPTo: "a@example.com",
			EnvSMTPPassword: "x", EnvSMTPPasswordF: pw, EnvSMTPUsername: "u"},
	}
	for i, env := range bad {
		if _, err := ConfigFromEnv(envMap(env)); err == nil {
			t.Errorf("case %d should be refused: %v", i, env)
		} else if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "user:pw") {
			t.Errorf("case %d: error leaks URL secrets: %v", i, err)
		}
	}
	// SMTP without TLS is fine for a loopback relay.
	if _, err := ConfigFromEnv(envMap(map[string]string{EnvEnabled: "true", EnvSMTPAddr: "127.0.0.1:2525", EnvSMTPFrom: "qsafe@example.com",
		EnvSMTPTo: "a@example.com", EnvSMTPTLS: "none"})); err != nil {
		t.Fatal(err)
	}
}

func TestRedact(t *testing.T) {
	if got := Redact("https://hooks.example.com/services/T000/B000/fake-token?x=1"); got != "https://hooks.example.com/…" {
		t.Fatalf("redact: %s", got)
	}
}

func TestWebhookDeliveryAndThreshold(t *testing.T) {
	r := newReceiver(t, http.StatusNoContent)
	other := newReceiver(t, http.StatusNoContent) // not configured: must never be contacted
	n := testNotifier(t, Config{MinRisk: "quantum-vulnerable", TopN: 1, Webhooks: []*url.URL{r.url(t)}, WebhookSecret: "fake-webhook-secret"})

	// Below the threshold: nothing is queued or sent.
	low := sampleEvent()
	low.Findings = low.Findings[1:2]
	if n.Enqueue(low) {
		t.Fatal("event without findings at the threshold must not be queued")
	}
	if !n.Enqueue(sampleEvent()) {
		t.Fatal("event not queued")
	}
	waitHits(t, r, 1)
	n.Close(context.Background())
	if other.hits.Load() != 0 {
		t.Fatal("an endpoint that was not configured was contacted")
	}
	r.mu.Lock()
	body, hdr := r.bodies[0], r.hdrs[0]
	r.mu.Unlock()
	var p Payload
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Event != EventType || p.JobID != "job_1" || p.Asset.Name != "web-01" || p.NewFindings != 1 || p.Reopened != 1 ||
		p.ByRisk["quantum-vulnerable"] != 2 || p.ByRisk["quantum-weakened"] != 0 || len(p.Top) != 1 || !p.Truncated {
		t.Fatalf("payload %+v", p)
	}
	m := hmac.New(sha256.New, []byte("fake-webhook-secret"))
	m.Write(body)
	if hdr.Get(SignatureHeader) != "sha256="+hex.EncodeToString(m.Sum(nil)) || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", hdr)
	}
	for _, field := range []string{`"path"`, `"evidence"`, `"params"`} {
		if strings.Contains(string(body), field) {
			t.Fatalf("payload must not carry %s: %s", field, body)
		}
	}
}

func TestWebhookRetriesAreBounded(t *testing.T) {
	cases := []struct {
		status int
		want   int32
	}{
		{http.StatusInternalServerError, MaxAttempts}, // transient: retried, but only MaxAttempts times
		{http.StatusBadRequest, 1},                    // permanent: not retried
		{http.StatusFound, 1},                         // redirect: reported, never followed
	}
	for _, c := range cases {
		r := newReceiver(t, c.status)
		n := testNotifier(t, Config{MinRisk: "quantum-vulnerable", Webhooks: []*url.URL{r.url(t)}})
		if err := n.Send(sampleEvent()); err == nil {
			t.Fatalf("status %d: want an error", c.status)
		} else if strings.Contains(err.Error(), "secret-token-path") {
			t.Fatalf("error leaks the webhook path: %v", err)
		}
		if got := r.hits.Load(); got != c.want {
			t.Fatalf("status %d: %d attempts, want %d", c.status, got, c.want)
		}
		r.mu.Lock()
		for _, h := range r.hdrs {
			if h.Get(SignatureHeader) != "" {
				t.Fatal("no secret configured: no signature header expected")
			}
		}
		r.mu.Unlock()
	}
}

func TestWebhookTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	u, _ := url.Parse(srv.URL)
	n := testNotifier(t, Config{MinRisk: "quantum-vulnerable", Webhooks: []*url.URL{u}, Timeout: 50 * time.Millisecond})
	start := time.Now()
	if err := n.Send(sampleEvent()); err == nil {
		t.Fatal("want a timeout error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("send took %s despite a 50ms timeout", d)
	}
}

func TestQueueDoesNotBlock(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	u, _ := url.Parse(srv.URL)
	n := testNotifier(t, Config{MinRisk: "quantum-vulnerable", Webhooks: []*url.URL{u}, Timeout: time.Second})
	start := time.Now()
	for i := 0; i < queueSize*3; i++ {
		n.Enqueue(sampleEvent())
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Enqueue blocked for %s with a hanging endpoint", d)
	}
}

// fakeSMTP is a minimal SMTP server on 127.0.0.1.
type fakeSMTP struct {
	ln       net.Listener
	mu       sync.Mutex
	commands []string
	data     []string
	starttls bool
}

func newFakeSMTP(t *testing.T, starttls bool) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, starttls: starttls}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(s string) { io.WriteString(c, s+"\r\n") }
	say("220 fake.example.com ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.commands = append(f.commands, line)
		f.mu.Unlock()
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch verb {
		case "EHLO", "HELO":
			if f.starttls {
				say("250-fake.example.com")
				say("250-STARTTLS")
			} else {
				say("250-fake.example.com")
			}
			say("250-AUTH PLAIN")
			say("250 8BITMIME")
		case "AUTH":
			say("235 2.7.0 ok")
		case "MAIL", "RCPT":
			say("250 ok")
		case "DATA":
			say("354 go ahead")
			var msg strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				msg.WriteString(l)
			}
			f.mu.Lock()
			f.data = append(f.data, msg.String())
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		case "STARTTLS":
			say("454 not really")
		default:
			say("502 unknown")
		}
	}
}

func TestSMTPDelivery(t *testing.T) {
	f := newFakeSMTP(t, false)
	sc := &SMTPConfig{Addr: f.ln.Addr().String(), From: "QSafe <qsafe@example.com>", To: []string{"sec@example.com", "ops@example.com"},
		Username: "qsafe", Password: "fake-smtp-password-placeholder", TLS: SMTPStartTLS}
	n := testNotifier(t, Config{MinRisk: "quantum-vulnerable", SMTP: sc})
	if err := n.Send(sampleEvent()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cmds := strings.Join(f.commands, "\n")
	for _, want := range []string{"MAIL FROM:<qsafe@example.com>", "RCPT TO:<sec@example.com>", "RCPT TO:<ops@example.com>", "AUTH PLAIN"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("missing %q in:\n%s", want, cmds)
		}
	}
	if len(f.data) != 1 {
		t.Fatalf("messages: %d", len(f.data))
	}
	msg := f.data[0]
	for _, want := range []string{"Subject: [QSafe] 2 new finding(s) at or above quantum-vulnerable on web-01", "To: sec@example.com, ops@example.com",
		"web-01", "ssh-rsa", "(reopened)", "Auto-Submitted: auto-generated"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "aes128-ctr") {
		t.Error("finding below the threshold was mailed")
	}
}

func TestSMTPRefusesPlaintextOffLoopback(t *testing.T) {
	f := newFakeSMTP(t, false) // no STARTTLS offered
	sc := SMTPConfig{Addr: f.ln.Addr().String(), From: "qsafe@example.com", To: []string{"sec@example.com"}, TLS: SMTPStartTLS}
	s := newSMTP(sc, Config{Timeout: time.Second})
	s.loopback = func(string) bool { return false } // pretend the relay is remote
	err := s.Send(context.Background(), Payload{Asset: Asset{Name: "web-01"}})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("want a STARTTLS refusal, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if strings.HasPrefix(c, "MAIL") || strings.HasPrefix(c, "AUTH") {
			t.Fatalf("sent %q over plaintext to a non-loopback relay", c)
		}
	}
}

func TestHeaderInjection(t *testing.T) {
	p := Payload{MinRisk: "quantum-vulnerable", NewFindings: 1, Asset: Asset{Name: "web-01\r\nBcc: victim@example.com"}}
	if strings.ContainsAny(subject(p), "\r\n") {
		t.Fatalf("subject keeps CR/LF: %q", subject(p))
	}
}
