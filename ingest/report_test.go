// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qsafe/blob"
	"qsafe/job"
	"qsafe/notify"
	"qsafe/store"
)

const (
	findingID = "22222222-2222-4222-8222-222222222222"
	assetID   = "11111111-1111-4111-8111-111111111111"
	snapID    = "33333333-3333-4333-8333-333333333333"
)

func reportServer(t *testing.T, token string) (http.Handler, *fakeRepo) {
	t.Helper()
	h, repo := adminServer(t, token)
	repo.findings = map[string]*store.FindingView{findingID: {ID: findingID, AssetID: assetID, AssetName: "@web-01", Severity: "high", Title: "t",
		Type: "ssh-config", Path: "/etc/ssh/sshd_config", QuantumRisk: "quantum-vulnerable", Triage: store.TriageView{Status: store.TriageOpen}}}
	repo.history = map[string][]store.TriageEvent{}
	repo.cbom = &store.CBOMDoc{SnapshotID: snapID, AssetID: assetID, SpecVersion: "1.6", CreatedAt: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		JSON: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)}
	repo.components = []store.ComponentView{{ID: "c1", AssetID: assetID, AssetName: "web-01", Name: "RSA-2048", QuantumRisk: "quantum-vulnerable"}}
	return h, repo
}

func TestReportEndpointsNeedAdminToken(t *testing.T) {
	paths := []struct{ method, path, body string }{
		{http.MethodGet, "/v1/export/findings?format=csv", ""},
		{http.MethodGet, "/v1/export/inventory?format=json", ""},
		{http.MethodGet, "/v1/snapshots/" + snapID + "/cbom", ""},
		{http.MethodGet, "/v1/assets/" + assetID + "/cbom", ""},
		{http.MethodPatch, "/v1/findings/" + findingID + "/triage", `{"status":"acknowledged"}`},
	}
	h, repo := reportServer(t, "") // no QSAFE_ADMIN_TOKEN: the admin API is off
	for _, p := range paths {
		if rec := call(h, p.method, p.path, testToken, p.body); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "QSAFE_ADMIN_TOKEN") {
			t.Errorf("%s %s without configured token: %d %s", p.method, p.path, rec.Code, rec.Body)
		}
	}
	h, repo = reportServer(t, testToken)
	for _, p := range paths {
		for _, tok := range []string{"", "wrong-token-wrong-token"} {
			if rec := call(h, p.method, p.path, tok, p.body); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s token %q: %d", p.method, p.path, tok, rec.Code)
			}
		}
	}
	if repo.findings[findingID].Triage.Status != store.TriageOpen {
		t.Fatal("rejected triage request changed state")
	}
	// Read endpoints stay open, as the other listings.
	for _, p := range []string{"/v1/findings", "/v1/findings/" + findingID + "/history"} {
		if rec := call(h, http.MethodGet, p, "", ""); rec.Code != http.StatusOK {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
}

func TestExportFindingsCSVAndJSON(t *testing.T) {
	h, repo := reportServer(t, testToken)
	repo.findings[findingID].Triage = store.TriageView{Status: store.TriageSuppressed, Reason: "=accepted", Assignee: "ops"}
	rec := call(h, http.MethodGet, "/v1/export/findings?format=csv&asset_id="+assetID, testToken, "")
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Fatalf("content type %q", ct)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="qsafe-findings-`+assetID+"-") || !strings.HasSuffix(cd, `.csv"`) {
		t.Fatalf("content disposition %q", cd)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers %v", rec.Header())
	}
	recs, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil || len(recs) != 2 {
		t.Fatalf("csv %v %q", err, recs)
	}
	got := strings.Join(recs[1], "|")
	for _, want := range []string{"'@web-01", "suppressed", "'=accepted", "ops"} {
		if !strings.Contains(got, want) {
			t.Errorf("row %q lacks %q", got, want)
		}
	}

	rec = call(h, http.MethodGet, "/v1/export/findings?format=json", testToken, "")
	var doc struct {
		Kind  string              `json:"kind"`
		Count int                 `json:"count"`
		Items []store.FindingView `json:"items"`
	}
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
		t.Fatalf("json export %d %s", rec.Code, rec.Body)
	}
	if doc.Kind != "findings" || doc.Count != 1 || doc.Items[0].Triage.Status != store.TriageSuppressed {
		t.Fatalf("doc %+v", doc)
	}

	for _, bad := range []string{"/v1/export/findings?format=xml", "/v1/export/secrets?format=csv", "/v1/export/findings?asset_id=not-a-uuid"} {
		if rec := call(h, http.MethodGet, bad, testToken, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, rec.Code)
		}
	}
}

func TestExportInventory(t *testing.T) {
	h, repo := reportServer(t, testToken)
	rec := call(h, http.MethodGet, "/v1/export/inventory?format=csv&include=libraries", testToken, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "RSA-2048") {
		t.Fatalf("inventory: %d %s", rec.Code, rec.Body)
	}
	if f := repo.compFilter[len(repo.compFilter)-1]; !f.All || !f.IncludeLibraries {
		t.Fatalf("export must ask for every component: %+v", f)
	}
}

func TestCBOMDownload(t *testing.T) {
	h, _ := reportServer(t, testToken)
	for _, p := range []string{"/v1/snapshots/" + snapID + "/cbom", "/v1/assets/" + assetID + "/cbom"} {
		rec := call(h, http.MethodGet, p, testToken, "")
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/vnd.cyclonedx+json; version=1.6" ||
			rec.Header().Get("Content-Disposition") != `attachment; filename="qsafe-cbom-`+assetID+`-20261204T100000Z.cdx.json"` ||
			!strings.Contains(rec.Body.String(), `"bomFormat":"CycloneDX"`) {
			t.Fatalf("%s: %d %v %s", p, rec.Code, rec.Header(), rec.Body)
		}
	}
	if rec := call(h, http.MethodGet, "/v1/assets/"+findingID+"/cbom", testToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown asset: %d", rec.Code)
	}
}

func TestTriageEndpoint(t *testing.T) {
	h, repo := reportServer(t, testToken)
	patch := func(body, actor string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPatch, "/v1/findings/"+findingID+"/triage", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("Authorization", "Bearer "+testToken)
		if actor != "" {
			r.Header.Set(ActorHeader, actor)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	for _, bad := range []string{`{"status":"suppressed"}`, `{"status":"resolved","reason":"  "}`, `{"status":"gone"}`, `{"status":"open","extra":1}`, `not json`} {
		if rec := patch(bad, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
	if rec := call(h, http.MethodPatch, "/v1/findings/44444444-4444-4444-8444-444444444444/triage", testToken, `{"status":"acknowledged"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown finding: %d", rec.Code)
	}
	rec := patch(`{"status":"suppressed","reason":"compensating control","assignee":"ops"}`, "alice\r\nX-Evil: 1")
	if rec.Code != 200 {
		t.Fatalf("triage: %d %s", rec.Code, rec.Body)
	}
	var v store.TriageView
	json.Unmarshal(rec.Body.Bytes(), &v)
	if v.Status != store.TriageSuppressed || v.Assignee != "ops" || v.UpdatedBy != store.ActorAdminToken {
		t.Fatalf("view %+v", v)
	}
	rec = call(h, http.MethodGet, "/v1/findings/"+findingID+"/history", "", "")
	var hist struct{ Items []store.TriageEvent }
	json.Unmarshal(rec.Body.Bytes(), &hist)
	if len(hist.Items) != 1 || hist.Items[0].Actor != store.ActorAdminToken || hist.Items[0].ClaimedActor != "aliceX-Evil: 1" ||
		hist.Items[0].FromStatus != store.TriageOpen || hist.Items[0].ToStatus != store.TriageSuppressed {
		t.Fatalf("history %+v", hist.Items)
	}
	if repo.findings[findingID].Triage.Status != store.TriageSuppressed {
		t.Fatal("state not stored")
	}
	if rec := call(h, http.MethodGet, "/v1/findings/44444444-4444-4444-8444-444444444444/history", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("history of unknown finding: %d", rec.Code)
	}
}

func TestReportCORS(t *testing.T) {
	h, _ := reportServer(t, testToken)
	pre := func(path, method string) http.Header {
		r := httptest.NewRequest(http.MethodOptions, path, nil)
		r.Header.Set("Origin", "http://127.0.0.1:5173")
		r.Header.Set("Access-Control-Request-Method", method)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Header()
	}
	got := pre("/v1/findings/"+findingID+"/triage", "PATCH")
	if !strings.Contains(got.Get("Access-Control-Allow-Methods"), "PATCH") || !strings.Contains(got.Get("Access-Control-Allow-Headers"), "Authorization") ||
		!strings.Contains(got.Get("Access-Control-Allow-Headers"), ActorHeader) {
		t.Fatalf("triage preflight: %v", got)
	}
	got = pre("/v1/export/findings", "GET")
	if !strings.Contains(got.Get("Access-Control-Allow-Headers"), "Authorization") || got.Get("Access-Control-Expose-Headers") != "Content-Disposition" {
		t.Fatalf("export preflight: %v", got)
	}
	if got := pre("/v1/jobs", "POST"); strings.Contains(got.Get("Access-Control-Allow-Methods"), "POST") {
		t.Fatalf("job submission must stay unreachable from web pages: %v", got)
	}
}

// recordingNotifier captures events (the Notifier seam).
type recordingNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (r *recordingNotifier) Enqueue(ev notify.Event) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return true
}

func vulnerableJob(t *testing.T, a agentKey) []byte {
	return makeJob(t, a, func(j *job.ScanJob) {
		j.Findings = []job.Finding{{Type: "ssh-host-key", Collector: "ssh", Path: "/etc/ssh/ssh_host_rsa_key.pub", Algorithm: "ssh-rsa"}}
	})
}

func TestIngestNotifiesOnlyNewFindings(t *testing.T) {
	repo := newFakeRepo()
	a := newAgent(t)
	repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
	srv := New(Config{Addr: "127.0.0.1:0"}, repo, blob.Local{Dir: t.TempDir()}, nil)
	srv.Verifier.Now = func() time.Time { return fixedNow }
	rn := &recordingNotifier{}
	srv.Notifier = rn
	h := srv.Handler()
	for i := 0; i < 2; i++ { // the second scan reports the same finding
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, request(a, vulnerableJob(t, a), ""))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("job %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if len(rn.events) != 1 {
		t.Fatalf("want one notification (first scan only), got %d", len(rn.events))
	}
	ev := rn.events[0]
	if ev.Asset.Name != "web-01" || ev.Asset.Kind != "host" || len(ev.Findings) != 1 || ev.Findings[0].Algorithm != "ssh-rsa" {
		t.Fatalf("event %+v", ev)
	}
}

// TestIngestWithRealNotifier wires the real notifier to an httptest
// receiver: a working endpoint gets one POST; a failing one never fails or
// slows down ingest.
func TestIngestWithRealNotifier(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusInternalServerError} {
		var hits atomic.Int32
		var body atomic.Value
		recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			body.Store(string(b))
			hits.Add(1)
			w.WriteHeader(status)
		}))
		u, _ := url.Parse(recv.URL + "/hook")
		n, err := notify.New(notify.Config{Enabled: true, MinRisk: "quantum-vulnerable", Webhooks: []*url.URL{u}, Timeout: time.Second},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		repo := newFakeRepo()
		a := newAgent(t)
		repo.RegisterAgent(context.Background(), a.id, "a", a.pub, "test")
		srv := New(Config{Addr: "127.0.0.1:0"}, repo, blob.Local{Dir: t.TempDir()}, nil)
		srv.Verifier.Now = func() time.Time { return fixedNow }
		srv.Notifier = n
		rec := httptest.NewRecorder()
		start := time.Now()
		srv.Handler().ServeHTTP(rec, request(a, vulnerableJob(t, a), ""))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status %d: ingest failed: %d %s", status, rec.Code, rec.Body)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("ingest waited %s for the notification", d)
		}
		deadline := time.Now().Add(3 * time.Second)
		for hits.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if hits.Load() == 0 {
			t.Fatalf("status %d: receiver never called", status)
		}
		if b, _ := body.Load().(string); !strings.Contains(b, `"event":"qsafe.findings.new"`) || strings.Contains(b, "/etc/ssh") {
			t.Fatalf("payload %s", b)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		n.Close(ctx)
		cancel()
		recv.Close()
	}
}
