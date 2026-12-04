// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"qsafe/crypto/envelope"
	"qsafe/crypto/envelope/envelopetest"
	"qsafe/crypto/openbao"
	"qsafe/job"
	"qsafe/normaliser"
)

var (
	rsaHostKey = job.Finding{Type: "ssh-host-key", Collector: "ssh", Path: "/etc/ssh/ssh_host_rsa_key.pub", Algorithm: "ssh-rsa",
		Evidence: "ssh-rsa AAAA... root@host"}
	kexConfig = job.Finding{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config",
		Params: map[string]string{"directive": "KexAlgorithms", "algorithms": "curve25519-sha256", "line": "3"}}
	newCipher = job.Finding{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config",
		Params: map[string]string{"directive": "Ciphers", "algorithms": "aes128-ctr", "line": "4"}}
)

// saveFindings saves one job with the given findings (and vulnerabilities).
func saveFindings(t *testing.T, ctx context.Context, s *Store, agentID string, asset job.AssetContext, fs []job.Finding, vulns ...normaliser.Vulnerability) (string, SaveSummary) {
	t.Helper()
	id := job.NewJobID()
	if err := s.ClaimJob(ctx, JobClaim{ID: id, AgentID: agentID, CreatedAt: time.Now(), PayloadSHA256: "00", PayloadBytes: 2}); err != nil {
		t.Fatal(err)
	}
	b := normaliser.NewBuilder(asset)
	b.AddFindings(fs)
	bom := b.BOM()
	bom.Vulnerabilities = append(bom.Vulnerabilities, vulns...)
	sum, err := s.SaveResult(ctx, SaveInput{JobID: id, Asset: asset, BOM: bom, Findings: fs, RawURI: "file:///tmp/x"})
	if err != nil {
		t.Fatal(err)
	}
	return id, sum
}

func findingByType(t *testing.T, fs []FindingView, typ, algorithmOrTitle string) FindingView {
	t.Helper()
	for _, f := range fs {
		if f.Type == typ && (f.Algorithm == algorithmOrTitle || strings.Contains(f.Title, algorithmOrTitle)) {
			return f
		}
	}
	t.Fatalf("no %s %s finding in %+v", typ, algorithmOrTitle, fs)
	return FindingView{}
}

func newAgentID(t *testing.T, ctx context.Context, s *Store) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := job.AgentIDFromPublicKey(pub)
	if err := s.RegisterAgent(ctx, id, "it", pub, "test"); err != nil {
		t.Fatal(err)
	}
	return id
}

func strp(s string) *string { return &s }

// TestTriageIntegration covers stable finding identity, triage carry-over
// across scans, history, the reopen rule, new-finding detection, legacy rows
// and CBOM reads (encryption off).
func TestTriageIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, _ := isolatedStore(t, ctx)
	agentID := newAgentID(t, ctx, s)
	asset := job.AssetContext{Organisation: "Triage Org", Hostname: "web-01.example.test", Owner: "ops"}
	vuln := normaliser.Vulnerability{ID: "CVE-2026-0001", Ratings: []normaliser.Rating{{Severity: "high"}},
		Properties: []normaliser.Property{{Name: "qsafe:package", Value: "openssl"}}}

	// Scan 1: everything is new.
	_, sum1 := saveFindings(t, ctx, s, agentID, asset, []job.Finding{rsaHostKey, kexConfig}, vuln)
	if sum1.NewFindings != 2 || len(sum1.Changes) != 2 || sum1.Baseline || sum1.Reopened != 0 {
		t.Fatalf("first scan summary %+v", sum1)
	}
	var keyCount int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE finding_key LIKE 'sha256:%'`).Scan(&keyCount); err != nil || keyCount != 2 {
		t.Fatalf("finding keys: %d %v", keyCount, err)
	}
	fs, err := s.ListFindings(ctx, sum1.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	rsa1 := findingByType(t, fs, "ssh-host-key", "ssh-rsa")
	if rsa1.Triage.Status != TriageOpen || rsa1.Triage.UpdatedAt != nil || rsa1.AssetName != asset.Hostname {
		t.Fatalf("untriaged finding %+v", rsa1)
	}

	// Validation.
	if _, err := s.SetTriage(ctx, rsa1.ID, TriageInput{Status: TriageSuppressed, Actor: ActorCLI}); !errors.Is(err, ErrInvalidTriage) {
		t.Fatalf("suppressed without reason: %v", err)
	}
	if _, err := s.SetTriage(ctx, rsa1.ID, TriageInput{Status: "won't fix", Reason: "x", Actor: ActorCLI}); !errors.Is(err, ErrInvalidTriage) {
		t.Fatalf("bad status: %v", err)
	}
	if _, err := s.SetTriage(ctx, "00000000-0000-4000-8000-000000000000", TriageInput{Status: TriageAcknowledged, Actor: ActorCLI}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := s.SetTriage(ctx, "not-a-uuid", TriageInput{Status: TriageAcknowledged, Actor: ActorCLI}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("malformed id: %v", err)
	}

	v, err := s.SetTriage(ctx, rsa1.ID, TriageInput{Status: TriageSuppressed, Reason: "host key rotation planned with the PQC rollout", Assignee: strp("ops-team"),
		Actor: ActorCLI, ClaimedActor: "alice"})
	if err != nil || v.Status != TriageSuppressed || v.Assignee != "ops-team" || v.UpdatedBy != ActorCLI {
		t.Fatalf("set triage %+v %v", v, err)
	}

	// Scan 2: same findings, new rows. Nothing new; triage carries over.
	_, sum2 := saveFindings(t, ctx, s, agentID, asset, []job.Finding{rsaHostKey, kexConfig}, vuln)
	if sum2.NewFindings != 0 || len(sum2.Changes) != 0 || sum2.Baseline {
		t.Fatalf("identical rescan must report nothing new: %+v", sum2)
	}
	fs, err = s.ListFindings(ctx, sum2.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	rsa2 := findingByType(t, fs, "ssh-host-key", "ssh-rsa")
	if rsa2.ID == rsa1.ID {
		t.Fatal("expected a new finding row for the new snapshot")
	}
	if rsa2.Triage.Status != TriageSuppressed || rsa2.Triage.Reason != "host key rotation planned with the PQC rollout" || rsa2.Triage.Assignee != "ops-team" {
		t.Fatalf("triage did not carry over: %+v", rsa2.Triage)
	}
	if kex := findingByType(t, fs, "ssh-config", "KexAlgorithms"); kex.Triage.Status != TriageOpen {
		t.Fatalf("other finding picked up triage: %+v", kex.Triage)
	}

	// Assignee-only change, then resolve.
	if _, err := s.SetTriage(ctx, rsa2.ID, TriageInput{Status: TriageSuppressed, Reason: "still planned", Assignee: strp("bob"), Actor: ActorAdminToken}); err != nil {
		t.Fatal(err)
	}
	if v, err := s.SetTriage(ctx, rsa2.ID, TriageInput{Status: TriageResolved, Reason: "host key replaced", Actor: ActorAdminToken}); err != nil || v.Assignee != "bob" {
		t.Fatalf("resolve keeps the assignee when omitted: %+v %v", v, err)
	}
	hist, err := s.TriageHistory(ctx, rsa1.ID) // any row of the same identity
	if err != nil || len(hist) != 3 {
		t.Fatalf("history %+v %v", hist, err)
	}
	if h := hist[2]; h.FromStatus != TriageOpen || h.ToStatus != TriageSuppressed || h.Actor != ActorCLI || h.ClaimedActor != "alice" ||
		h.ToAssignee != "ops-team" || h.FromAssignee != "" || h.FindingID != rsa1.ID {
		t.Fatalf("first event %+v", h)
	}
	if h := hist[1]; h.FromAssignee != "ops-team" || h.ToAssignee != "bob" || h.FromStatus != TriageSuppressed || h.ToStatus != TriageSuppressed {
		t.Fatalf("assignee change %+v", h)
	}
	if h := hist[0]; h.ToStatus != TriageResolved || h.Reason != "host key replaced" || h.FromAssignee != "" || h.ToAssignee != "" {
		t.Fatalf("resolve event %+v", h)
	}

	// Scan 3: the resolved finding is still there, so it reopens; a new
	// finding appears.
	job3, sum3 := saveFindings(t, ctx, s, agentID, asset, []job.Finding{rsaHostKey, kexConfig, newCipher}, vuln)
	if sum3.Reopened != 1 || sum3.NewFindings != 1 || len(sum3.Changes) != 2 {
		t.Fatalf("scan 3 summary %+v", sum3)
	}
	var sawReopen, sawNew bool
	for _, c := range sum3.Changes {
		sawReopen = sawReopen || (c.Reopened && c.Algorithm == "ssh-rsa" && c.QuantumRisk == "quantum-vulnerable")
		sawNew = sawNew || (!c.Reopened && c.Type == "ssh-config")
	}
	if !sawReopen || !sawNew {
		t.Fatalf("changes %+v", sum3.Changes)
	}
	fs, _ = s.ListFindings(ctx, sum3.AssetID)
	rsa3 := findingByType(t, fs, "ssh-host-key", "ssh-rsa")
	if rsa3.Triage.Status != TriageOpen || rsa3.Triage.Reason != "" || rsa3.Triage.Assignee != "bob" || rsa3.Triage.UpdatedBy != ActorSystem {
		t.Fatalf("reopened triage %+v", rsa3.Triage)
	}
	hist, _ = s.TriageHistory(ctx, rsa3.ID)
	if len(hist) != 4 || hist[0].Actor != ActorSystem || hist[0].ScanJobID != job3 || hist[0].FromStatus != TriageResolved || !strings.Contains(hist[0].Reason, job3) {
		t.Fatalf("system event %+v", hist[0])
	}

	// Vulnerabilities carry triage too; a legacy row without a key gets one.
	v3 := findingByType(t, fs, "vulnerability", "CVE-2026-0001")
	if _, err := s.Pool.Exec(ctx, `UPDATE vulnerabilities SET finding_key = NULL WHERE id = $1`, v3.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTriage(ctx, v3.ID, TriageInput{Status: TriageInProgress, Actor: ActorCLI}); err != nil {
		t.Fatal(err)
	}
	fs, _ = s.ListFindings(ctx, sum3.AssetID)
	if v := findingByType(t, fs, "vulnerability", "CVE-2026-0001"); v.Triage.Status != TriageInProgress {
		t.Fatalf("vulnerability triage %+v", v.Triage)
	}
	kex3 := findingByType(t, fs, "ssh-config", "KexAlgorithms")
	if _, err := s.Pool.Exec(ctx, `UPDATE findings SET finding_key = NULL WHERE id = $1`, kex3.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTriage(ctx, kex3.ID, TriageInput{Status: TriageAcknowledged, Actor: ActorCLI}); err != nil {
		t.Fatal(err)
	}
	var key string
	if err := s.Pool.QueryRow(ctx, `SELECT finding_key FROM findings WHERE id = $1`, kex3.ID).Scan(&key); err != nil || !strings.HasPrefix(key, "sha256:") {
		t.Fatalf("legacy row key %q %v", key, err)
	}
	if want, _ := s.FindingKey(ctx, kexConfig); key != want {
		t.Fatalf("recomputed key %s, want %s", key, want)
	}

	// Baseline: when the previous scan has no keys (pre-0003 rows), nothing
	// counts as new.
	if _, err := s.Pool.Exec(ctx, `UPDATE findings SET finding_key = NULL WHERE snapshot_id = $1`, sum3.SnapshotID); err != nil {
		t.Fatal(err)
	}
	other := newCipher
	other.Params = map[string]string{"directive": "MACs", "algorithms": "hmac-sha1"}
	_, sum4 := saveFindings(t, ctx, s, agentID, asset, []job.Finding{rsaHostKey, other})
	if !sum4.Baseline || sum4.NewFindings != 0 {
		t.Fatalf("baseline scan %+v", sum4)
	}

	// CBOM reads.
	doc, err := s.LatestCBOM(ctx, sum4.AssetID)
	if err != nil || doc.SnapshotID != sum4.SnapshotID || doc.SpecVersion != "1.6" || !strings.Contains(string(doc.JSON), `"bomFormat"`) {
		t.Fatalf("latest cbom %+v %v", doc.SnapshotID, err)
	}
	if d, err := s.SnapshotCBOM(ctx, sum1.SnapshotID); err != nil || d.AssetID != sum1.AssetID {
		t.Fatalf("snapshot cbom %v", err)
	}
	for _, id := range []string{"00000000-0000-4000-8000-000000000000", "nope"} {
		if _, err := s.SnapshotCBOM(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown snapshot %s: %v", id, err)
		}
	}
	all, err := s.ListComponents(ctx, ComponentFilter{AssetID: sum4.AssetID, All: true, IncludeLibraries: true})
	if err != nil || len(all) == 0 {
		t.Fatalf("all components %d %v", len(all), err)
	}

	// Deleting the asset removes its triage and history (ON DELETE CASCADE).
	if _, err := s.Pool.Exec(ctx, `DELETE FROM assets WHERE id = $1`, sum1.AssetID); err != nil {
		t.Fatal(err)
	}
	var left int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM finding_triage_events`).Scan(&left)
	if left != 0 {
		t.Fatalf("history rows left after asset delete: %d", left)
	}
}

// TestTriageEncryptedIntegration checks that triage text is sealed at rest,
// finding keys are keyed HMACs, and the crypto maintenance commands cover
// the new columns.
func TestTriageEncryptedIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	plain, _ := isolatedStore(t, ctx)
	enc := &Store{Pool: plain.Pool, Enc: envelope.New(envelopetest.New())}
	agentID := newAgentID(t, ctx, plain)
	asset := job.AssetContext{Organisation: "Enc Triage", Hostname: "secret-host.example.test"}

	_, sum := saveFindings(t, ctx, enc, agentID, asset, []job.Finding{rsaHostKey})
	var key string
	if err := plain.Pool.QueryRow(ctx, `SELECT finding_key FROM findings WHERE snapshot_id = $1`, sum.SnapshotID).Scan(&key); err != nil ||
		!strings.HasPrefix(key, "hmac:vault:v1:") {
		t.Fatalf("encrypted finding key %q %v", key, err)
	}
	fs, err := enc.ListFindings(ctx, sum.AssetID)
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %+v", err, fs)
	}
	if _, err := enc.SetTriage(ctx, fs[0].ID, TriageInput{Status: TriageSuppressed, Reason: "secret-reason-text", Assignee: strp("secret-assignee"),
		Actor: ActorAdminToken, ClaimedActor: "secret-claimed-actor"}); err != nil {
		t.Fatal(err)
	}
	var leaks int
	if err := plain.Pool.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT coalesce(reason,'') || coalesce(assignee,'') || coalesce(reason_enc::text,'') || coalesce(assignee_enc::text,'') t FROM finding_triage
		UNION ALL SELECT coalesce(detail::text,'') || coalesce(detail_enc::text,'') FROM finding_triage_events) x
		WHERE t LIKE '%secret-%'`).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("triage text visible at rest: %d %v", leaks, err)
	}
	var plainCols int
	plain.Pool.QueryRow(ctx, `SELECT count(*) FROM finding_triage WHERE reason IS NOT NULL OR assignee IS NOT NULL`).Scan(&plainCols)
	if plainCols != 0 {
		t.Fatal("plaintext triage columns must be NULL when encrypted")
	}
	fs, _ = enc.ListFindings(ctx, sum.AssetID)
	if tr := fs[0].Triage; tr.Reason != "secret-reason-text" || tr.Assignee != "secret-assignee" {
		t.Fatalf("decrypted triage %+v", tr)
	}
	if h, err := enc.TriageHistory(ctx, fs[0].ID); err != nil || len(h) != 1 || h[0].Reason != "secret-reason-text" || h[0].ClaimedActor != "secret-claimed-actor" {
		t.Fatalf("history %+v %v", h, err)
	}
	if _, err := plain.ListFindings(ctx, sum.AssetID); !errors.Is(err, ErrEncryptionDisabled) {
		t.Fatalf("reading encrypted triage without encryption must fail closed: %v", err)
	}

	st, err := enc.EncryptionStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cols := map[string]ColumnStatus{}
	for _, c := range st {
		cols[c.Name()] = c
	}
	for _, name := range []string{"finding_triage.reason", "finding_triage.assignee", "finding_triage_events.detail"} {
		c, ok := cols[name]
		if !ok || c.Plaintext != 0 || c.ByKEKVersion[1] != 1 {
			t.Fatalf("status %s: %+v", name, c)
		}
	}
	// Rollback and re-encryption cover the triage columns.
	if done, err := enc.DecryptAll(ctx, 10, nil); err != nil || done["finding_triage.reason"] != 1 || done["finding_triage_events.detail"] != 1 {
		t.Fatalf("decrypt-all %v %v", done, err)
	}
	var reason string
	if err := plain.Pool.QueryRow(ctx, `SELECT reason FROM finding_triage`).Scan(&reason); err != nil || reason != "secret-reason-text" {
		t.Fatalf("decrypted reason %q %v", reason, err)
	}
	if done, err := enc.EncryptExisting(ctx, 10, nil); err != nil || done["finding_triage.assignee"] != 1 || done["finding_triage_events.detail"] != 1 {
		t.Fatalf("encrypt-existing %v %v", done, err)
	}
	if h, err := enc.TriageHistory(ctx, fs[0].ID); err != nil || h[0].Reason != "secret-reason-text" {
		t.Fatalf("history after re-encryption %+v %v", h, err)
	}

	// Switching the key scheme (encryption off) makes the next scan a
	// baseline instead of reporting every finding as new.
	_, sum2 := saveFindings(t, ctx, plain, agentID, job.AssetContext{Organisation: "Enc Triage", Hostname: "plain-host.example.test"}, []job.Finding{rsaHostKey})
	if sum2.NewFindings != 1 {
		t.Fatalf("new plaintext host: %+v", sum2)
	}
	_, sum3 := saveFindings(t, ctx, enc, agentID, job.AssetContext{Organisation: "Enc Triage", Hostname: "plain-host.example.test"}, []job.Finding{rsaHostKey})
	if !sum3.Baseline || sum3.NewFindings != 0 {
		t.Fatalf("scheme switch must be a baseline: %+v", sum3)
	}
}

func keyStatus(t *testing.T, ctx context.Context, s *Store) map[string]KeyStatus {
	t.Helper()
	ks, err := s.FindingKeyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]KeyStatus{}
	for _, k := range ks {
		out[k.Table] = k
	}
	return out
}

// TestRekeyFindingKeysIntegration: encrypt-existing replaces the unkeyed
// sha256 finding keys of a database that ran with encryption off by HMAC keys
// (triage stays attached, re-runs change nothing, colliding triage is
// refused), and decrypt-all turns them back.
// rekeyKeyService is the fake key service, or a real OpenBao when QSAFE_TEST_OPENBAO_ADDR, _ROLE_ID and
// _SECRET_ID are set (as make test-openbao sets them), so the re-key can be run against real Transit keys.
func rekeyKeyService(t *testing.T) envelope.KeyService {
	addr := os.Getenv("QSAFE_TEST_OPENBAO_ADDR")
	if addr == "" {
		return envelopetest.New()
	}
	c, err := openbao.New(openbao.Config{Addr: addr, RoleID: os.Getenv("QSAFE_TEST_OPENBAO_ROLE_ID"), SecretID: os.Getenv("QSAFE_TEST_OPENBAO_SECRET_ID")})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("re-keying with the real OpenBao at", addr)
	return c
}

func TestRekeyFindingKeysIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	plain, _ := isolatedStore(t, ctx)
	enc := &Store{Pool: plain.Pool, Enc: envelope.New(rekeyKeyService(t))}
	agentID := newAgentID(t, ctx, plain)
	asset := job.AssetContext{Organisation: "Rekey Org", Hostname: "rekey-01.example.test"}
	vuln := normaliser.Vulnerability{ID: "CVE-2026-0002", Properties: []normaliser.Property{{Name: "qsafe:package", Value: "openssl"}}}

	_, sum := saveFindings(t, ctx, plain, agentID, asset, []job.Finding{rsaHostKey, kexConfig}, vuln)
	saveFindings(t, ctx, plain, agentID, asset, []job.Finding{rsaHostKey, kexConfig}, vuln)
	fs, err := plain.ListFindings(ctx, sum.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.SetTriage(ctx, findingByType(t, fs, "ssh-host-key", "ssh-rsa").ID, TriageInput{Status: TriageSuppressed, Reason: "accepted", Actor: ActorCLI}); err != nil {
		t.Fatal(err)
	}
	if _, err := plain.SetTriage(ctx, findingByType(t, fs, "vulnerability", "CVE-2026-0002").ID, TriageInput{Status: TriageAcknowledged, Actor: ActorCLI}); err != nil {
		t.Fatal(err)
	}
	// Triage of a finding no longer in any snapshot: nothing to recompute from.
	if _, err := plain.Pool.Exec(ctx, `INSERT INTO finding_triage (id, asset_id, finding_key, updated_by) VALUES ($1, $2, 'sha256:orphan', 'cli')`, newUUID(), sum.AssetID); err != nil {
		t.Fatal(err)
	}
	if ks := keyStatus(t, ctx, plain); ks["findings"].SHA256 != 4 || ks["vulnerabilities"].SHA256 != 2 || ks["finding_triage"].SHA256 != 3 || ks["findings"].HMAC != 0 {
		t.Fatalf("status before: %+v", ks)
	}

	done, err := enc.EncryptExisting(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if done["findings.finding_key"] != 4 || done["vulnerabilities.finding_key"] != 2 || done["finding_triage.finding_key"] != 2 {
		t.Fatalf("encrypt-existing %v", done)
	}
	ks := keyStatus(t, ctx, enc)
	if ks["findings"].SHA256 != 0 || ks["findings"].HMAC != 4 || ks["vulnerabilities"].SHA256 != 0 || ks["finding_triage"].SHA256 != 1 || ks["finding_triage"].HMAC != 2 {
		t.Fatalf("status after: %+v", ks)
	}
	want, _ := enc.FindingKey(ctx, rsaHostKey)
	var n int
	if err := plain.Pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE finding_key = $1`, want).Scan(&n); err != nil || n != 2 {
		t.Fatalf("re-keyed rows must carry the key ingest writes: %d %v", n, err)
	}
	fs, err = enc.ListFindings(ctx, sum.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	if f := findingByType(t, fs, "ssh-host-key", "ssh-rsa"); f.Triage.Status != TriageSuppressed || f.Triage.Reason != "accepted" {
		t.Fatalf("finding triage lost: %+v", f.Triage)
	}
	if f := findingByType(t, fs, "vulnerability", "CVE-2026-0002"); f.Triage.Status != TriageAcknowledged {
		t.Fatalf("vulnerability triage lost: %+v", f.Triage)
	}
	// The next encrypted scan compares against the re-keyed rows.
	if _, sum2 := saveFindings(t, ctx, enc, agentID, asset, []job.Finding{rsaHostKey, kexConfig, newCipher}, vuln); sum2.Baseline || sum2.NewFindings != 1 {
		t.Fatalf("scan after re-key: %+v", sum2)
	}
	if again, err := enc.EncryptExisting(ctx, 1, nil); err != nil || sumMap(again) != 0 {
		t.Fatalf("re-run %v %v", again, err)
	}

	// A finding triaged under both schemes is refused until one is removed.
	other := job.AssetContext{Organisation: "Rekey Org", Hostname: "rekey-02.example.test"}
	_, osum := saveFindings(t, ctx, plain, agentID, other, []job.Finding{rsaHostKey})
	ofs, _ := plain.ListFindings(ctx, osum.AssetID)
	if _, err := plain.SetTriage(ctx, ofs[0].ID, TriageInput{Status: TriageAcknowledged, Actor: ActorCLI}); err != nil {
		t.Fatal(err)
	}
	saveFindings(t, ctx, enc, agentID, other, []job.Finding{rsaHostKey})
	ofs, _ = enc.ListFindings(ctx, osum.AssetID)
	if _, err := enc.SetTriage(ctx, ofs[0].ID, TriageInput{Status: TriageInProgress, Actor: ActorCLI}); err != nil {
		t.Fatal(err)
	}
	if _, err := enc.EncryptExisting(ctx, 10, nil); err == nil || !strings.Contains(err.Error(), "triaged under both key schemes") {
		t.Fatalf("collision: %v", err)
	}
	if _, err := plain.Pool.Exec(ctx, `DELETE FROM finding_triage WHERE asset_id = $1 AND finding_key LIKE 'sha256:%'`, osum.AssetID); err != nil {
		t.Fatal(err)
	}
	if done, err := enc.EncryptExisting(ctx, 10, nil); err != nil || done["findings.finding_key"] != 1 {
		t.Fatalf("after resolving the collision %v %v", done, err)
	}

	// decrypt-all restores the keys ingest writes with encryption off.
	if _, err := enc.DecryptAll(ctx, 2, nil); err != nil {
		t.Fatal(err)
	}
	if ks := keyStatus(t, ctx, plain); ks["findings"].HMAC != 0 || ks["vulnerabilities"].HMAC != 0 || ks["finding_triage"].HMAC != 0 || ks["finding_triage"].SHA256 != 4 {
		t.Fatalf("status after decrypt-all: %+v", ks)
	}
	fs, err = plain.ListFindings(ctx, sum.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	if f := findingByType(t, fs, "ssh-host-key", "ssh-rsa"); f.Triage.Status != TriageSuppressed {
		t.Fatalf("triage after decrypt-all: %+v", f.Triage)
	}
}
