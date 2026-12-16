// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"qsafe/blob"
	"qsafe/job"
	"qsafe/store"
)

const testToken = "test-admin-token-0123456789"

func adminServer(t *testing.T, token string) (http.Handler, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	srv := New(Config{Addr: "127.0.0.1:0", CORSOrigins: []string{"http://127.0.0.1:5173"}, AdminToken: token}, repo, blob.Local{Dir: t.TempDir()}, nil)
	return srv.Handler(), repo
}

func call(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:40000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func registerBody(pub string, name string) string {
	b, _ := json.Marshal(RegisterAgentRequest{PublicKey: pub, Name: name})
	return string(b)
}

func TestAgentAdminAuth(t *testing.T) {
	a := newAgent(t)
	body := registerBody(job.EncodePublicKey(a.pub), "web01")

	h, _ := adminServer(t, "")
	if rec := call(h, http.MethodPost, "/v1/agents", testToken, body); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "QSAFE_ADMIN_TOKEN") {
		t.Fatalf("disabled admin: %d %s", rec.Code, rec.Body)
	}

	h, repo := adminServer(t, testToken)
	for _, tok := range []string{"", "wrong-token-wrong-token"} {
		if rec := call(h, http.MethodPost, "/v1/agents", tok, body); rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", tok, rec.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/agents", strings.NewReader(body))
	r.RemoteAddr = "192.0.2.7:1234"
	r.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback admin: %d", rec.Code)
	}
	if len(repo.agents) != 0 {
		t.Fatal("rejected requests must not register anything")
	}
	if rec := call(h, http.MethodGet, "/v1/agents", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("listing must not need the token: %d", rec.Code)
	}
}

func TestAgentAdminLifecycle(t *testing.T) {
	h, repo := adminServer(t, testToken)
	a := newAgent(t)
	pub := job.EncodePublicKey(a.pub)

	rec := call(h, http.MethodPost, "/v1/agents", testToken, registerBody("public_key="+pub, " web01 "))
	if rec.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	var v store.AgentView
	json.Unmarshal(rec.Body.Bytes(), &v)
	if v.ID != a.id || v.Name != "web01" || v.PublicKey != pub {
		t.Fatalf("view %+v", v)
	}
	if rec := call(h, http.MethodPost, "/v1/agents", testToken, registerBody(pub, "web01")); rec.Code != http.StatusCreated {
		t.Fatalf("re-register same key should succeed: %d", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/v1/agents", testToken, registerBody("nope", "x")); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad key: %d", rec.Code)
	}

	if rec := call(h, http.MethodPost, "/v1/agents/"+a.id+"/revoke", testToken, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "revokedAt") {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if !repo.agents[a.id].Revoked {
		t.Fatal("agent not revoked")
	}
	if rec := call(h, http.MethodPost, "/v1/agents", testToken, registerBody(pub, "web01")); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "restore") {
		t.Fatalf("register of revoked agent must not silently succeed: %d %s", rec.Code, rec.Body)
	}
	if rec := call(h, http.MethodPost, "/v1/agents/"+a.id+"/restore", testToken, ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "revokedAt") {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if rec := call(h, http.MethodPost, "/v1/agents/ag_missing/revoke", testToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke missing: %d", rec.Code)
	}

	repo.jobCount[a.id] = 1
	if rec := call(h, http.MethodDelete, "/v1/agents/"+a.id, testToken, ""); rec.Code != http.StatusConflict {
		t.Fatalf("delete with jobs: %d", rec.Code)
	}
	repo.jobCount[a.id] = 0
	if rec := call(h, http.MethodDelete, "/v1/agents/"+a.id, testToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if _, err := repo.GetAgent(context.Background(), a.id); err == nil {
		t.Fatal("agent still present after delete")
	}
}

func TestRevokedAgentJobsRejected(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	repo.SetAgentRevoked(context.Background(), a.id, true)
	body := makeJob(t, a, nil)
	_, err := verifier(repo).Verify(context.Background(), request(a, body, ""), body)
	if status(err) != http.StatusUnauthorized || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked agent: %v", err)
	}
}

func TestAgentsCORS(t *testing.T) {
	h, _ := adminServer(t, testToken)
	pre := func(path string) http.Header {
		r := httptest.NewRequest(http.MethodOptions, path, nil)
		r.Header.Set("Origin", "http://127.0.0.1:5173")
		r.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Header()
	}
	if got := pre("/v1/agents/x/revoke"); !strings.Contains(got.Get("Access-Control-Allow-Methods"), "POST") || !strings.Contains(got.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("agents preflight: %v", got)
	}
	if got := pre("/v1/jobs"); strings.Contains(got.Get("Access-Control-Allow-Methods"), "POST") {
		t.Fatalf("job submission must stay unreachable from web pages: %v", got)
	}
	r := httptest.NewRequest(http.MethodOptions, "/v1/agents", nil)
	r.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS must not allow arbitrary origins on agent management")
	}
}

func TestCheckAdminToken(t *testing.T) {
	if CheckAdminToken("") != nil || CheckAdminToken(testToken) != nil {
		t.Fatal("empty and long tokens are fine")
	}
	if CheckAdminToken("short") == nil {
		t.Fatal("short token must be refused")
	}
}
