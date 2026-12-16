// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qsafe/agent"
	"qsafe/blob"
)

// tlsServer is ingest in mtls mode 'required' on a real TLS listener (loopback, httptest), with a generated
// server certificate, and agent a registered.
func tlsServer(t *testing.T, repo *fakeRepo) (*httptest.Server, string) {
	t.Helper()
	tlsCfg, pin, created, err := ServerTLS(TLSFiles{Dir: filepath.Join(t.TempDir(), "tls")})
	if err != nil || !created || !strings.HasPrefix(pin, "sha256:") {
		t.Fatalf("ServerTLS: %v created=%v pin=%q", err, created, pin)
	}
	srv := New(Config{Addr: "127.0.0.1:0", MTLSMode: MTLSRequired, AdminToken: tlsAdminToken}, repo, blob.Local{Dir: t.TempDir()}, nil)
	srv.Verifier.Now = func() time.Time { return fixedNow }
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, pin
}

const tlsAdminToken = "test-admin-token-0123456789"

func submit(t *testing.T, ts *httptest.Server, a agentKey, o agent.TLSOptions) (int, string, error) {
	t.Helper()
	code, body, err := agent.Submit(context.Background(), ts.URL, a.priv, makeJob(t, a, nil), false, o)
	return code, string(body), err
}

func TestMTLSRequiredAcceptsTheAgentsOwnCertificate(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	ts, pin := tlsServer(t, repo)

	code, body, err := submit(t, ts, a, agent.TLSOptions{Pin: pin})
	if err != nil || code != http.StatusAccepted {
		t.Fatalf("submit over mTLS: %d %s %v", code, body, err)
	}
	if len(repo.saved) != 1 {
		t.Fatalf("saved %d results", len(repo.saved))
	}
}

func TestMTLSRequiredRefusesWithoutTheRightCertificate(t *testing.T) {
	repo := newFakeRepo()
	a, other := newAgent(t), newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	repo.RegisterAgent(context.Background(), other.id, "other", other.pub, "test")
	ts, _ := tlsServer(t, repo)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())

	post := func(certs []tls.Certificate, as agentKey) (int, string) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs, ServerName: "127.0.0.1"}}}
		r := request(as, makeJob(t, as, nil), "")
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/jobs", r.Body)
		req.Header = r.Header
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var got map[string]string
		json.NewDecoder(resp.Body).Decode(&got)
		return resp.StatusCode, got["error"]
	}

	if code, msg := post(nil, a); code != http.StatusUnauthorized || !strings.Contains(msg, "no client certificate") {
		t.Fatalf("no certificate: %d %q", code, msg)
	}
	otherCert, _ := agent.IdentityCertificate(other.priv, time.Now())
	if code, msg := post([]tls.Certificate{otherCert}, a); code != http.StatusForbidden || !strings.Contains(msg, "belongs to agent "+other.id) {
		t.Fatalf("another agent's certificate: %d %q", code, msg)
	}
	ecCert := selfSignedECDSA(t)
	if code, msg := post([]tls.Certificate{ecCert}, a); code != http.StatusUnauthorized || !strings.Contains(msg, "not over an Ed25519") {
		t.Fatalf("non-agent certificate: %d %q", code, msg)
	}
	oldCert, _ := agent.IdentityCertificate(a.priv, time.Now().Add(-48*time.Hour))
	if code, msg := post([]tls.Certificate{oldCert}, a); code != http.StatusUnauthorized || !strings.Contains(msg, "expired") {
		t.Fatalf("expired certificate: %d %q", code, msg)
	}
	if len(repo.saved) != 0 || len(repo.jobs) != 0 {
		t.Fatalf("a refused request reached storage: saved=%d claimed=%d", len(repo.saved), len(repo.jobs))
	}

	// Revoking the agent closes the door even with its own certificate: the job signature check refuses it.
	repo.SetAgentRevoked(context.Background(), a.id, true)
	ownCert, _ := agent.IdentityCertificate(a.priv, time.Now())
	if code, msg := post([]tls.Certificate{ownCert}, a); code != http.StatusUnauthorized || !strings.Contains(msg, "revoked") {
		t.Fatalf("revoked agent: %d %q", code, msg)
	}
}

func TestMTLSRequiredReadsNeedTheAdminToken(t *testing.T) {
	ts, _ := tlsServer(t, newFakeRepo())
	get := func(path, token string) int {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, p := range []string{"/v1/assets", "/v1/components", "/v1/findings", "/v1/findings/x/history", "/v1/agents"} {
		if code := get(p, ""); code != http.StatusUnauthorized {
			t.Errorf("GET %s without the token: %d", p, code)
		}
		if code := get(p, "wrong-token-wrong-token"); code != http.StatusUnauthorized {
			t.Errorf("GET %s with a wrong token: %d", p, code)
		}
	}
	// No client certificate is needed for reads: the dashboard has none.
	if code := get("/v1/assets", tlsAdminToken); code != http.StatusOK {
		t.Fatalf("GET /v1/assets with the token: %d", code)
	}
	if code := get("/healthz", ""); code != http.StatusOK && code != http.StatusServiceUnavailable {
		t.Fatalf("healthz stays open: %d", code)
	}
}

func TestAgentChecksTheServer(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	ts, pin := tlsServer(t, repo)

	wrong := "sha256:" + strings.Repeat("0", 64)
	if _, _, err := submit(t, ts, a, agent.TLSOptions{Pin: wrong}); err == nil || !strings.Contains(err.Error(), "does not match -ingest-pin") {
		t.Fatalf("wrong pin: %v", err)
	}
	if _, _, err := submit(t, ts, a, agent.TLSOptions{}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("no pin and no CA, generated certificate: %v", err)
	}
	if _, _, err := submit(t, ts, a, agent.TLSOptions{Pin: "abc"}); err == nil || !strings.Contains(err.Error(), "64 hex") {
		t.Fatalf("malformed pin: %v", err)
	}
	// A CA file works instead of a pin: here the generated certificate itself is the trust anchor.
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, err := submit(t, ts, a, agent.TLSOptions{CAFile: ca}); err != nil || code != http.StatusAccepted {
		t.Fatalf("CA file: %d %v", code, err)
	}
	if code, _, err := submit(t, ts, a, agent.TLSOptions{Pin: strings.ToUpper(pin[:7]) + pin[7:]}); err != nil || code != http.StatusAccepted {
		t.Fatalf("pin is case-insensitive: %d %v", code, err)
	}
}

func TestAgentRefusesPlainHTTPToAnotherMachine(t *testing.T) {
	a := newAgent(t)
	for _, u := range []string{"http://192.0.2.10:8080", "http://ingest.example.test", "ftp://127.0.0.1"} {
		if _, _, err := agent.Submit(context.Background(), u, a.priv, []byte("{}"), false, agent.TLSOptions{}); err == nil {
			t.Fatalf("%s: submitted", u)
		}
	}
	if _, _, err := agent.Submit(context.Background(), "http://127.0.0.1:1", a.priv, []byte("{}"), false, agent.TLSOptions{Pin: "sha256:" + strings.Repeat("0", 64)}); err == nil || !strings.Contains(err.Error(), "need an https://") {
		t.Fatalf("pin over http: %v", err)
	}
	if _, _, err := agent.Submit(context.Background(), "https://127.0.0.1:1", a.priv, []byte("{}"), false, agent.TLSOptions{Pin: "sha256:" + strings.Repeat("0", 64), CAFile: "ca.pem"}); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("pin and ca together: %v", err)
	}
}

func TestServerTLSKeepsItsCertificateAndAcceptsGivenFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	_, pin1, created1, err := ServerTLS(TLSFiles{Dir: dir, Hosts: []string{"ingest.example.test", "192.0.2.5", " "}})
	if err != nil || !created1 {
		t.Fatal(err)
	}
	_, pin2, created2, err := ServerTLS(TLSFiles{Dir: dir})
	if err != nil || created2 || pin1 != pin2 {
		t.Fatalf("second start: created=%v same pin=%v err=%v", created2, pin1 == pin2, err)
	}
	for name, want := range map[string]os.FileMode{"server.key": 0o600, "server.crt": 0o644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", name, info.Mode().Perm(), err)
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("tls dir mode %v", info.Mode().Perm())
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "server.crt"))
	pair, _ := tls.X509KeyPair(certPEM, mustRead(t, filepath.Join(dir, "server.key")))
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if err := leaf.VerifyHostname("ingest.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("192.0.2.5"); err != nil {
		t.Fatal(err)
	}
	// A kept certificate that does not cover a new -tls-hosts name is refused, not silently reused.
	if _, _, _, err := ServerTLS(TLSFiles{Dir: dir, Hosts: []string{"ingest.example.test", "other.example.test"}}); err == nil || !strings.Contains(err.Error(), `"other.example.test"`) {
		t.Fatalf("new host on a kept certificate: %v", err)
	}
	// A key left by an interrupted generation does not block the next start.
	dir2 := filepath.Join(t.TempDir(), "tls")
	if err := os.MkdirAll(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "server.key"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, created, err := ServerTLS(TLSFiles{Dir: dir2}); err != nil || !created {
		t.Fatalf("after a partial generation: created=%v err=%v", created, err)
	}
	// Given files are used as they are.
	_, pin3, created3, err := ServerTLS(TLSFiles{Cert: filepath.Join(dir, "server.crt"), Key: filepath.Join(dir, "server.key"), Dir: t.TempDir()})
	if err != nil || created3 || pin3 != pin1 {
		t.Fatalf("given files: %v %v", created3, err)
	}
	if _, _, _, err := ServerTLS(TLSFiles{Cert: "x.crt", Dir: dir}); err == nil {
		t.Fatal("a certificate without a key was accepted")
	}
}

func TestCheckBindRequiredMode(t *testing.T) {
	if err := (Config{Addr: "0.0.0.0:8443", MTLSMode: MTLSRequired, AdminToken: tlsAdminToken}).CheckBind(); err != nil {
		t.Fatalf("required mode on any address: %v", err)
	}
	if err := (Config{Addr: "0.0.0.0:8443", MTLSMode: MTLSRequired}).CheckBind(); err == nil || !strings.Contains(err.Error(), "QSAFE_ADMIN_TOKEN") {
		t.Fatalf("required mode without an admin token: %v", err)
	}
	if err := (Config{Addr: "0.0.0.0:8443", MTLSMode: MTLSRequired, AdminToken: tlsAdminToken, DevAutoEnrol: true}).CheckBind(); err == nil {
		t.Fatal("dev auto-enrol accepted in required mode")
	}
	if err := (Config{Addr: "0.0.0.0:8080", MTLSMode: MTLSDevLoopback}).CheckBind(); err == nil {
		t.Fatal("dev-loopback accepted a non-loopback address")
	}
}

func selfSignedECDSA(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "not an agent"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
