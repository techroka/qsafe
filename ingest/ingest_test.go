// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"qsafe/blob"
	"qsafe/internal/testkeys"
	"qsafe/job"
	"qsafe/store"
)

// fakeRepo is an in-memory Repository.
type fakeRepo struct {
	mu       sync.Mutex
	agents   map[string]*store.Agent
	jobs     map[string]bool
	jobCount map[string]int
	saved    []store.SaveInput
	failed   map[string]string
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{agents: map[string]*store.Agent{}, jobs: map[string]bool{}, jobCount: map[string]int{}, failed: map[string]string{}}
}

func (f *fakeRepo) GetAgent(_ context.Context, id string) (*store.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.agents[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return a, nil
}

func (f *fakeRepo) RegisterAgent(_ context.Context, id, name string, pub ed25519.PublicKey, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.agents[id]; ok {
		if !a.PublicKey.Equal(pub) {
			return store.ErrKeyMismatch
		}
		if a.Revoked {
			return store.ErrAgentRevoked
		}
		return nil
	}
	f.agents[id] = &store.Agent{ID: id, Name: name, PublicKey: pub}
	return nil
}

func (f *fakeRepo) view(a *store.Agent) store.AgentView {
	v := store.AgentView{ID: a.ID, Name: a.Name, PublicKey: job.EncodePublicKey(a.PublicKey), Jobs: f.jobCount[a.ID]}
	if a.Revoked {
		now := time.Now()
		v.RevokedAt = &now
	}
	return v
}

func (f *fakeRepo) ListAgents(context.Context) ([]store.AgentView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []store.AgentView{}
	for _, a := range f.agents {
		out = append(out, f.view(a))
	}
	return out, nil
}

func (f *fakeRepo) GetAgentView(_ context.Context, id string) (store.AgentView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.agents[id]
	if !ok {
		return store.AgentView{}, store.ErrNotFound
	}
	return f.view(a), nil
}

func (f *fakeRepo) SetAgentRevoked(_ context.Context, id string, revoked bool) (store.AgentView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.agents[id]
	if !ok {
		return store.AgentView{}, store.ErrNotFound
	}
	a.Revoked = revoked
	return f.view(a), nil
}

func (f *fakeRepo) DeleteAgent(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.agents[id]; !ok {
		return store.ErrNotFound
	}
	if f.jobCount[id] > 0 {
		return store.ErrAgentHasJobs
	}
	delete(f.agents, id)
	return nil
}

func (f *fakeRepo) ClaimJob(_ context.Context, c store.JobClaim) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.jobs[c.ID] {
		return store.ErrDuplicateJob
	}
	f.jobs[c.ID] = true
	f.jobCount[c.AgentID]++
	return nil
}

func (f *fakeRepo) SaveResult(_ context.Context, in store.SaveInput) (store.SaveSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saved = append(f.saved, in)
	return store.SaveSummary{Components: len(in.BOM.Components), Findings: len(in.Findings)}, nil
}

func (f *fakeRepo) FailJob(_ context.Context, id, msg string) { f.failed[id] = msg }
func (f *fakeRepo) ListAssets(context.Context) ([]store.AssetView, error) {
	return []store.AssetView{{ID: "a1", Name: "web-01", Kind: "host"}}, nil
}
func (f *fakeRepo) ListComponents(context.Context, store.ComponentFilter) ([]store.ComponentView, error) {
	return []store.ComponentView{}, nil
}
func (f *fakeRepo) ListFindings(context.Context, string) ([]store.FindingView, error) {
	return []store.FindingView{}, nil
}
func (f *fakeRepo) Ping(context.Context) error { return nil }

type agentKey struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

func newAgent(t *testing.T) agentKey {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return agentKey{priv: priv, pub: pub, id: job.AgentIDFromPublicKey(pub)}
}

var fixedNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func makeJob(t *testing.T, a agentKey, mutate func(*job.ScanJob)) []byte {
	j := job.ScanJob{
		Schema: job.SchemaVersion, JobID: job.NewJobID(), AgentID: a.id, CreatedAt: fixedNow.Add(-time.Minute),
		Asset: job.AssetContext{Organisation: "Example Org", Hostname: "web-01", Owner: "ops"},
		Findings: []job.Finding{{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config",
			Params: map[string]string{"directive": "KexAlgorithms", "algorithms": "curve25519-sha256", "line": "3"}}},
		ToolOutputs: []job.ToolOutput{{Tool: job.ToolSyft, Status: job.ToolUnavailable, Note: "not installed"}},
	}
	if mutate != nil {
		mutate(&j)
	}
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func request(a agentKey, body []byte, sig string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/jobs", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Set(job.HeaderAgentID, a.id)
	if sig == "" {
		sig = job.Sign(a.priv, body)
	}
	r.Header.Set(job.HeaderSignature, sig)
	return r
}

func verifier(repo *fakeRepo) *Verifier {
	return &Verifier{Agents: repo, Replay: repo, Now: func() time.Time { return fixedNow }}
}

func status(err error) int {
	var re *RejectError
	if errors.As(err, &re) {
		return re.Status
	}
	if err == nil {
		return 200
	}
	return 500
}

func TestVerifyValid(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	body := makeJob(t, a, nil)
	j, err := verifier(repo).Verify(context.Background(), request(a, body, ""), body)
	if err != nil {
		t.Fatalf("valid job rejected: %v", err)
	}
	if j.AgentID != a.id || len(j.Findings) != 1 {
		t.Fatalf("decoded job %+v", j)
	}
}

func TestVerifyTampered(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	body := makeJob(t, a, nil)
	sig := job.Sign(a.priv, body)
	tampered := bytes.Replace(body, []byte("curve25519-sha256"), []byte("mlkem768x25519-sha256"), 1)
	if _, err := verifier(repo).Verify(context.Background(), request(a, tampered, sig), tampered); status(err) != http.StatusUnauthorized {
		t.Fatalf("tampered body: want 401, got %v", err)
	}
	// Signature from a different key.
	other := newAgent(t)
	if _, err := verifier(repo).Verify(context.Background(), request(a, body, job.Sign(other.priv, body)), body); status(err) != http.StatusUnauthorized {
		t.Fatalf("foreign signature: want 401, got %v", err)
	}
	if _, err := verifier(repo).Verify(context.Background(), request(a, body, "not-base64!"), body); status(err) != http.StatusUnauthorized {
		t.Fatalf("garbage signature: want 401, got %v", err)
	}
}

func TestVerifyUnknownAgent(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	body := makeJob(t, a, nil)
	_, err := verifier(repo).Verify(context.Background(), request(a, body, ""), body)
	if status(err) != http.StatusUnauthorized || !strings.Contains(err.Error(), "unknown agent") {
		t.Fatalf("want unknown agent 401, got %v", err)
	}
}

func TestVerifyReplay(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	body := makeJob(t, a, nil)
	v := verifier(repo)
	if _, err := v.Verify(context.Background(), request(a, body, ""), body); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), request(a, body, ""), body); status(err) != http.StatusConflict {
		t.Fatalf("replay: want 409, got %v", err)
	}
}

func TestVerifyStaleAndFuture(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	for name, ts := range map[string]time.Time{"stale": fixedNow.Add(-time.Hour), "future": fixedNow.Add(time.Hour)} {
		body := makeJob(t, a, func(j *job.ScanJob) { j.CreatedAt = ts })
		if _, err := verifier(repo).Verify(context.Background(), request(a, body, ""), body); status(err) != http.StatusUnauthorized {
			t.Fatalf("%s: want 401, got %v", name, err)
		}
	}
}

func TestVerifyAgentIDBinding(t *testing.T) {
	repo := newFakeRepo()
	a, b := newAgent(t), newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	body := makeJob(t, a, func(j *job.ScanJob) { j.AgentID = b.id }) // claims to be b, signed by a
	if _, err := verifier(repo).Verify(context.Background(), request(a, body, ""), body); status(err) != http.StatusUnauthorized {
		t.Fatalf("agent id mismatch: want 401, got %v", err)
	}
}

func TestVerifyRejectsPrivateKeyMaterial(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	k, _ := testkeys.New()
	body := makeJob(t, a, func(j *job.ScanJob) { j.Findings[0].Evidence = k.EdPKCS8PEM })
	if _, err := verifier(repo).Verify(context.Background(), request(a, body, ""), body); status(err) != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %v", err)
	}
	if len(repo.jobs) != 0 {
		t.Fatal("rejected payload must not be claimed/stored")
	}
}

func TestDevAutoEnrol(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	body := makeJob(t, a, nil)
	v := verifier(repo)
	v.DevAutoEnrol = true
	r := request(a, body, "")
	if _, err := v.Verify(context.Background(), r, body); status(err) != http.StatusUnauthorized {
		t.Fatalf("auto-enrol without public key header must fail: %v", err)
	}
	r = request(a, body, "")
	r.Header.Set(job.HeaderAgentPublicKey, job.EncodePublicKey(a.pub))
	r.RemoteAddr = "192.0.2.7:4000"
	if _, err := v.Verify(context.Background(), r, body); status(err) != http.StatusUnauthorized {
		t.Fatalf("auto-enrol from non-loopback must fail: %v", err)
	}
	other := newAgent(t)
	r = request(a, body, "")
	r.Header.Set(job.HeaderAgentPublicKey, job.EncodePublicKey(other.pub))
	if _, err := v.Verify(context.Background(), r, body); status(err) != http.StatusUnauthorized {
		t.Fatalf("auto-enrol with mismatched key must fail: %v", err)
	}
	r = request(a, body, "")
	r.Header.Set(job.HeaderAgentPublicKey, job.EncodePublicKey(a.pub))
	if _, err := v.Verify(context.Background(), r, body); err != nil {
		t.Fatalf("loopback auto-enrol failed: %v", err)
	}
	if _, ok := repo.agents[a.id]; !ok {
		t.Fatal("agent not enrolled")
	}
}

func TestHandlerFlow(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	dir := t.TempDir()
	srv := New(Config{Addr: "127.0.0.1:0", CORSOrigins: []string{"http://127.0.0.1:5173"}}, repo, blob.Local{Dir: dir}, nil)
	srv.Verifier.Now = func() time.Time { return fixedNow }
	h := srv.Handler()

	body := makeJob(t, a, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, request(a, body, ""))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /v1/jobs: %d %s", rec.Code, rec.Body)
	}
	var resp JobResponse
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if !strings.HasPrefix(resp.RawURI, "file://") || resp.Summary.Findings != 1 {
		t.Fatalf("response %+v", resp)
	}
	raw, err := os.ReadFile(strings.TrimPrefix(resp.RawURI, "file://"))
	if err != nil || !bytes.Equal(raw, body) {
		t.Fatal("raw payload not stored byte-for-byte")
	}
	if len(repo.saved) != 1 || repo.saved[0].BOM.SpecVersion != "1.6" || repo.saved[0].Asset.Hostname != "web-01" {
		t.Fatalf("saved %+v", repo.saved)
	}

	// Non-loopback submitter is refused in dev-loopback mode.
	r := request(a, makeJob(t, a, nil), "")
	r.RemoteAddr = "192.0.2.9:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback: %d", rec.Code)
	}

	// Listing + CORS.
	r = httptest.NewRequest(http.MethodGet, "/v1/assets", nil)
	r.Header.Set("Origin", "http://127.0.0.1:5173")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != "http://127.0.0.1:5173" || !strings.Contains(rec.Body.String(), `"items"`) {
		t.Fatalf("assets: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	r = httptest.NewRequest(http.MethodGet, "/v1/findings", nil)
	r.Header.Set("Origin", "http://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS must not allow arbitrary origins")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"blob":"local"`) {
		t.Fatalf("healthz %d %s", rec.Code, rec.Body)
	}
}

func TestCheckBind(t *testing.T) {
	ok := []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080"}
	bad := []string{"0.0.0.0:8080", ":8080", "192.0.2.1:8080"}
	for _, a := range ok {
		if err := (Config{Addr: a}).CheckBind(); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range bad {
		if err := (Config{Addr: a}).CheckBind(); err == nil {
			t.Errorf("%s should be refused", a)
		}
	}
	if err := (Config{Addr: "127.0.0.1:8080", MTLSMode: MTLSRequired}).CheckBind(); err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Errorf("mtls required should be a clear TODO error, got %v", err)
	}
}
