// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package openbao

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"qsafe/crypto/envelope"
	"qsafe/crypto/envelope/envelopetest"
)

const (
	testRoleID   = "qsafe-test-role-id-not-secret"
	testSecretID = "qsafe-test-secret-id-not-secret"
)

// fakeBao is a Transit + AppRole server backed by envelopetest.Fake.
type fakeBao struct {
	t        *testing.T
	ks       *envelopetest.Fake
	mu       sync.Mutex
	tokens   map[string]bool
	n        int
	ttl      int
	policies []string
	hits     map[string]int
	denyNext int // answer the next N transit calls with 403
	failWith int // answer every request with this status
}

func newFakeBao(t *testing.T) (*fakeBao, *httptest.Server) {
	fb := &fakeBao{t: t, ks: envelopetest.New(), tokens: map[string]bool{}, ttl: 3600, policies: []string{"qsafe-runtime"}, hits: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(fb.serve))
	t.Cleanup(srv.Close)
	return fb, srv
}

func (fb *fakeBao) hit(p string) int {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.hits[p]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (fb *fakeBao) serve(w http.ResponseWriter, r *http.Request) {
	fb.mu.Lock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	fb.hits[path]++
	if fb.failWith != 0 {
		fb.mu.Unlock()
		writeJSON(w, fb.failWith, map[string]any{"errors": []string{"local node not active"}})
		return
	}
	var in struct {
		RoleID     string              `json:"role_id"`
		SecretID   string              `json:"secret_id"`
		Bits       int                 `json:"bits"`
		BatchInput []map[string]string `json:"batch_input"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	if path == "auth/approle/login" {
		if in.RoleID != testRoleID || in.SecretID != testSecretID {
			fb.mu.Unlock()
			writeJSON(w, 400, map[string]any{"errors": []string{"invalid role or secret ID"}})
			return
		}
		fb.n++
		tok := "s.fake-token-" + string(rune('a'+fb.n))
		fb.tokens[tok] = true
		ttl := fb.ttl
		fb.mu.Unlock()
		writeJSON(w, 200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": ttl, "renewable": true}})
		return
	}
	tok := r.Header.Get("X-Vault-Token")
	if !fb.tokens[tok] {
		fb.mu.Unlock()
		writeJSON(w, 403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	if strings.HasPrefix(path, "transit/") && fb.denyNext > 0 {
		fb.denyNext--
		fb.mu.Unlock()
		writeJSON(w, 403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	policies, ttl := fb.policies, fb.ttl
	fb.mu.Unlock()
	ctx := r.Context()
	switch path {
	case "auth/token/lookup-self":
		writeJSON(w, 200, map[string]any{"data": map[string]any{"policies": policies, "ttl": ttl}})
	case "auth/token/renew-self":
		writeJSON(w, 200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": ttl, "renewable": true}})
	case "transit/datakey/plaintext/qsafe-kek":
		if in.Bits != 256 {
			writeJSON(w, 400, map[string]any{"errors": []string{"bad bits"}})
			return
		}
		dk, _ := fb.ks.DataKey(ctx)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"plaintext": base64.StdEncoding.EncodeToString(dk.Plaintext), "ciphertext": dk.Wrapped, "key_version": dk.Version}})
	case "transit/decrypt/qsafe-kek", "transit/rewrap/qsafe-kek":
		var res []map[string]any
		status := 200
		for _, it := range in.BatchInput {
			if path == "transit/decrypt/qsafe-kek" {
				pt, err := fb.ks.UnwrapBatch(ctx, []string{it["ciphertext"]})
				if err != nil {
					res, status = append(res, map[string]any{"error": "cipher: message authentication failed"}), 400
					continue
				}
				res = append(res, map[string]any{"plaintext": base64.StdEncoding.EncodeToString(pt[0])})
			} else {
				rw, err := fb.ks.Rewrap(ctx, []string{it["ciphertext"]})
				if err != nil {
					res, status = append(res, map[string]any{"error": err.Error()}), 400
					continue
				}
				res = append(res, map[string]any{"ciphertext": rw[0].Wrapped, "key_version": rw[0].Version})
			}
		}
		writeJSON(w, status, map[string]any{"data": map[string]any{"batch_results": res}})
	case "transit/hmac/qsafe-hmac":
		var res []map[string]any
		for _, it := range in.BatchInput {
			b, _ := base64.StdEncoding.DecodeString(it["input"])
			h, _ := fb.ks.HMAC(ctx, [][]byte{b})
			res = append(res, map[string]any{"hmac": h[0]})
		}
		writeJSON(w, 200, map[string]any{"data": map[string]any{"batch_results": res}})
	case "transit/keys/qsafe-kek/rotate":
		fb.ks.Rotate()
		w.WriteHeader(204)
	case "transit/keys/qsafe-kek":
		writeJSON(w, 200, map[string]any{"data": map[string]any{"name": "qsafe-kek", "latest_version": fb.ks.LatestVersion(), "min_decryption_version": 1}})
	case "transit/redirect":
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusTemporaryRedirect)
	default:
		writeJSON(w, 404, map[string]any{"errors": []string{"no handler for route " + path}})
	}
}

func appRoleConfig(addr string) Config {
	return Config{Addr: addr, RoleID: testRoleID, SecretID: testSecretID}
}

func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConfigValidate(t *testing.T) {
	ok := []Config{
		appRoleConfig("http://127.0.0.1:58200"),
		appRoleConfig("http://localhost:8200"),
		appRoleConfig("http://[::1]:8200"),
		appRoleConfig("https://bao.example.test:8200"),
		{Addr: "https://bao.example.test", RoleID: "r", SecretIDFile: "/run/secrets/qsafe-secret-id"},
		{Addr: "http://127.0.0.1:58200", Auth: AuthToken, Token: "qsafe-dev-token-not-secret"},
	}
	for _, c := range ok {
		if err := c.WithDefaults().Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := map[string]struct {
		cfg  Config
		want string
	}{
		"missing addr":        {Config{RoleID: "r", SecretID: "s"}, "QSAFE_OPENBAO_ADDR is required"},
		"plain http remote":   {appRoleConfig("http://bao.example.test:8200"), "refusing plain http"},
		"plain http private":  {appRoleConfig("http://10.0.0.5:8200"), "refusing plain http"},
		"bad scheme":          {appRoleConfig("ftp://127.0.0.1"), "scheme"},
		"userinfo":            {appRoleConfig("https://u:p@bao.example.test"), "scheme://host:port"},
		"path":                {appRoleConfig("https://bao.example.test/v1/"), "scheme://host:port"},
		"missing role id":     {Config{Addr: "https://bao.example.test", SecretID: "s"}, "QSAFE_OPENBAO_ROLE_ID is required"},
		"missing secret":      {Config{Addr: "https://bao.example.test", RoleID: "r"}, "exactly one"},
		"both secrets":        {Config{Addr: "https://bao.example.test", RoleID: "r", SecretID: "s", SecretIDFile: "f"}, "exactly one"},
		"token with approle":  {Config{Addr: "https://bao.example.test", RoleID: "r", SecretID: "s", Token: "t"}, "only used with"},
		"token auth remote":   {Config{Addr: "https://bao.example.test", Auth: AuthToken, Token: "t"}, "dev/tests only"},
		"token auth no token": {Config{Addr: "http://127.0.0.1:8200", Auth: AuthToken}, "needs QSAFE_OPENBAO_TOKEN"},
		"unknown auth":        {Config{Addr: "http://127.0.0.1:8200", Auth: "kubernetes"}, "unknown"},
		"same kek and hmac":   {Config{Addr: "http://127.0.0.1:8200", RoleID: "r", SecretID: "s", KEKName: "k", HMACKeyName: "k"}, "different"},
		"bad key name":        {Config{Addr: "http://127.0.0.1:8200", RoleID: "r", SecretID: "s", KEKName: "../sys"}, "invalid transit key"},
		"bad mount":           {Config{Addr: "http://127.0.0.1:8200", RoleID: "r", SecretID: "s", TransitMount: "a b"}, "invalid transit mount"},
	}
	for name, c := range bad {
		err := c.cfg.WithDefaults().Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{EnvAddr: " http://127.0.0.1:58200 ", EnvRoleID: "r", EnvSecretIDFile: "/x", EnvTransitMount: "/qsafe-transit/"}
	c := ConfigFromEnv(func(k string) string { return env[k] })
	if c.Addr != "http://127.0.0.1:58200" || c.Auth != AuthAppRole || c.TransitMount != "qsafe-transit" || c.KEKName != "qsafe-kek" || c.HMACKeyName != "qsafe-hmac" || c.SecretIDFile != "/x" {
		t.Fatalf("%+v", c)
	}
}

func TestClientKeyServiceRoundTrip(t *testing.T) {
	fb, srv := newFakeBao(t)
	c := newClient(t, appRoleConfig(srv.URL))
	ctx := context.Background()
	if err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
	e := envelope.New(c)
	stored, err := e.Encrypt(ctx, "assets", "name", "a1", []byte("web-01.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Decrypt(ctx, "assets", "name", "a1", stored)
	if err != nil || string(got) != "web-01.example.test" {
		t.Fatalf("decrypt %v %q", err, got)
	}
	fb.ks.Rotate()
	rw, err := e.Rewrap(ctx, [][]byte{stored})
	if err != nil {
		t.Fatal(err)
	}
	if env, _ := envelope.Parse(rw[0]); env.KEKVersion != 2 {
		t.Fatalf("rewrap version %+v", env)
	}
	h1, err := e.BlindIndex(ctx, "assets.name:host", "web-01", "web-01")
	if err != nil || h1[0] != h1[1] || !strings.HasPrefix(h1[0], "vault:v1:") {
		t.Fatalf("hmac %v %v", err, h1)
	}
	if fb.hit("auth/approle/login") != 1 {
		t.Fatalf("logged in %d times, want 1", fb.hit("auth/approle/login"))
	}
}

func TestBatchChunksAndFailsClosed(t *testing.T) {
	fb, srv := newFakeBao(t)
	c := newClient(t, appRoleConfig(srv.URL))
	ctx := context.Background()
	wrapped := make([]string, MaxBatch+5)
	for i := range wrapped {
		dk, err := fb.ks.DataKey(ctx)
		if err != nil {
			t.Fatal(err)
		}
		wrapped[i] = dk.Wrapped
	}
	out, err := c.UnwrapBatch(ctx, wrapped)
	if err != nil || len(out) != len(wrapped) {
		t.Fatalf("unwrap %v %d", err, len(out))
	}
	if n := fb.hit("transit/decrypt/qsafe-kek"); n != 2 {
		t.Fatalf("want 2 chunked requests, got %d", n)
	}
	wrapped[7] = "vault:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if out, err := c.UnwrapBatch(ctx, wrapped[:10]); err == nil || out != nil || !strings.Contains(err.Error(), "batch item 7") {
		t.Fatalf("one bad item must fail the batch: %v", err)
	}
}

func TestLoginErrorsNameTheAddress(t *testing.T) {
	_, srv := newFakeBao(t)
	cfg := appRoleConfig(srv.URL)
	cfg.SecretID = "wrong-secret-id-not-secret"
	err := newClient(t, cfg).Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), srv.URL) || !strings.Contains(err.Error(), "invalid role or secret ID") {
		t.Fatalf("want login error naming %s, got %v", srv.URL, err)
	}
}

func TestCheckFailsWhenUnavailable(t *testing.T) {
	fb, srv := newFakeBao(t)
	fb.failWith = http.StatusServiceUnavailable
	err := newClient(t, appRoleConfig(srv.URL)).Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), srv.URL) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("503: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = newClient(t, appRoleConfig(closed)).Check(ctx)
	if err == nil || !strings.Contains(err.Error(), closed) {
		t.Fatalf("closed port: want error naming %s, got %v", closed, err)
	}
}

func TestCheckRefusesRootToken(t *testing.T) {
	fb, srv := newFakeBao(t)
	fb.policies = []string{"root"}
	err := newClient(t, appRoleConfig(srv.URL)).Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "root token") {
		t.Fatalf("want root token refusal, got %v", err)
	}
}

func TestTokenRenewAndRelogin(t *testing.T) {
	fb, srv := newFakeBao(t)
	fb.ttl = 60
	c := newClient(t, appRoleConfig(srv.URL))
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	ctx := context.Background()
	if _, err := c.DataKey(ctx); err != nil {
		t.Fatal(err)
	}
	now = now.Add(50 * time.Second) // past 2/3 of the TTL: renew
	if _, err := c.DataKey(ctx); err != nil {
		t.Fatal(err)
	}
	if fb.hit("auth/token/renew-self") != 1 || fb.hit("auth/approle/login") != 1 {
		t.Fatalf("renew %d login %d", fb.hit("auth/token/renew-self"), fb.hit("auth/approle/login"))
	}
	now = now.Add(10 * time.Minute) // expired: log in again
	if _, err := c.DataKey(ctx); err != nil {
		t.Fatal(err)
	}
	if fb.hit("auth/approle/login") != 2 {
		t.Fatalf("want re-login after expiry, got %d logins", fb.hit("auth/approle/login"))
	}
	// A revoked token (403) triggers exactly one re-login and retry.
	fb.denyNext = 1
	if _, err := c.DataKey(ctx); err != nil {
		t.Fatal(err)
	}
	if fb.hit("auth/approle/login") != 3 {
		t.Fatalf("want re-login after 403, got %d logins", fb.hit("auth/approle/login"))
	}
	fb.denyNext = 2
	if _, err := c.DataKey(ctx); !IsPermissionDenied(err) || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("persistent 403 must surface with OpenBao's message, got %v", err)
	}
}

func TestSecretIDFileAndNoRedirects(t *testing.T) {
	_, srv := newFakeBao(t)
	f := filepath.Join(t.TempDir(), "secret-id")
	os.WriteFile(f, []byte(testSecretID+"\n"), 0o600)
	c := newClient(t, Config{Addr: srv.URL, RoleID: testRoleID, SecretIDFile: f})
	ctx := context.Background()
	if err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := c.call(ctx, http.MethodGet, "transit/redirect", nil, nil)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusTemporaryRedirect {
		t.Fatalf("redirect must not be followed, got %v", err)
	}
}

func TestOperator(t *testing.T) {
	fb, srv := newFakeBao(t)
	fb.tokens["qsafe-test-operator-token-not-secret"] = true
	op, err := NewOperator(Config{Addr: srv.URL}, "qsafe-test-operator-token-not-secret")
	if err != nil {
		t.Fatal(err)
	}
	v, err := op.RotateKEK(context.Background())
	if err != nil || v != 2 {
		t.Fatalf("rotate %d %v", v, err)
	}
	if _, err := NewOperator(Config{Addr: "http://bao.example.test"}, "t"); err == nil {
		t.Fatal("operator must refuse plain http to a remote address")
	}
	if _, err := NewOperator(Config{Addr: srv.URL}, ""); err == nil {
		t.Fatal("operator needs a token")
	}
}
