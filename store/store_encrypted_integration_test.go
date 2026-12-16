// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"qsafe/crypto/envelope"
	"qsafe/crypto/envelope/envelopetest"
	"qsafe/job"
	"qsafe/normaliser"
)

// isolatedStore migrates a fresh schema of the QSAFE_TEST_DATABASE_URL
// database, so whole-database operations (encrypt-existing, decrypt-all,
// migrate down) never touch other data. The schema is dropped afterwards.
func isolatedStore(t *testing.T, ctx context.Context) (*Store, string) {
	t.Helper()
	base := os.Getenv("QSAFE_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("QSAFE_TEST_DATABASE_URL not set")
	}
	admin, err := Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	var rnd [6]byte
	rand.Read(rnd[:])
	schema := "qsafe_it_" + hex.EncodeToString(rnd[:])
	if _, err := admin.Pool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	s, err := Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		_, err := admin.Pool.Exec(context.Background(), `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
		admin.Close()
		if err != nil {
			t.Errorf("drop schema %s: %v", schema, err)
		}
	})
	if _, err := MigrateUp(ctx, s.Pool); err != nil {
		t.Fatal(err)
	}
	return s, u.String()
}

type itJob struct {
	id    string
	asset job.AssetContext
}

func saveJob(t *testing.T, ctx context.Context, s *Store, agentID string, asset job.AssetContext, evidence string) (itJob, SaveSummary) {
	t.Helper()
	j := itJob{id: job.NewJobID(), asset: asset}
	if err := s.ClaimJob(ctx, JobClaim{ID: j.id, AgentID: agentID, CreatedAt: time.Now(), PayloadSHA256: "00", PayloadBytes: 2}); err != nil {
		t.Fatal(err)
	}
	findings := []job.Finding{{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config", Evidence: evidence,
		Params: map[string]string{"directive": "KexAlgorithms", "algorithms": "curve25519-sha256,mlkem768x25519-sha256", "line": "1"}}}
	b := normaliser.NewBuilder(asset)
	b.AddFindings(findings)
	sum, err := s.SaveResult(ctx, SaveInput{JobID: j.id, Asset: asset, BOM: b.BOM(), Findings: findings, RawURI: "file:///tmp/x", Notes: []string{"note about " + asset.Hostname}})
	if err != nil {
		t.Fatal(err)
	}
	return j, sum
}

func findAsset(t *testing.T, assets []AssetView, name string) *AssetView {
	t.Helper()
	for i := range assets {
		if assets[i].Name == name {
			return &assets[i]
		}
	}
	t.Fatalf("asset %q not listed in %+v", name, assets)
	return nil
}

func plaintextLeft(t *testing.T, ctx context.Context, s *Store) int {
	t.Helper()
	st, err := s.EncryptionStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range st {
		if c.Table != "blob" {
			n += c.Plaintext
		}
	}
	return n
}

// TestStoreEncryptedIntegration covers the encrypted write and read paths,
// blind-index lookups, migration of legacy rows, fail-closed reads, KEK
// rotation with rewrap, rollback and the guarded down migration.
func TestStoreEncryptedIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	plain, _ := isolatedStore(t, ctx)
	ks := envelopetest.New()
	enc := &Store{Pool: plain.Pool, Enc: envelope.New(ks)}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	agentID := job.AgentIDFromPublicKey(pub)
	if err := plain.RegisterAgent(ctx, agentID, "it", pub, "test"); err != nil {
		t.Fatal(err)
	}

	// 1. A legacy job written before encryption was enabled.
	legacyAsset := job.AssetContext{Organisation: "Enc Org", Hostname: "Legacy-Host.example.test", Owner: "ops"}
	legacyJob, legacySum := saveJob(t, ctx, plain, agentID, legacyAsset, "legacy evidence")

	// 2. Encryption on: a new host and an application are stored encrypted.
	asset := job.AssetContext{Organisation: "Enc Org", Hostname: "secret-host.example.test", Application: "payroll-api", Owner: "ops"}
	j, sum := saveJob(t, ctx, enc, agentID, asset, "KexAlgorithms curve25519-sha256")
	var name, path, cbom, props, loc, notes *string
	var nameEnc, bidx *string
	if err := plain.Pool.QueryRow(ctx, `SELECT name, name_enc::text, name_bidx FROM assets WHERE id = $1`, sum.AssetID).Scan(&name, &nameEnc, &bidx); err != nil {
		t.Fatal(err)
	}
	if name != nil || nameEnc == nil || bidx == nil || strings.Contains(*nameEnc, "payroll") || !strings.HasPrefix(*bidx, "vault:v1:") {
		t.Fatalf("application name not encrypted: %v %v %v", name, nameEnc, bidx)
	}
	if err := plain.Pool.QueryRow(ctx, `SELECT f.path, s.cbom::text, c.properties::text, o.location, j.notes::text
		FROM findings f JOIN snapshots s ON s.id = f.snapshot_id JOIN crypto_components c ON c.snapshot_id = s.id
		JOIN component_occurrences o ON o.component_id = c.id JOIN scan_jobs j ON j.id = f.scan_job_id
		WHERE f.scan_job_id = $1 LIMIT 1`, j.id).Scan(&path, &cbom, &props, &loc, &notes); err != nil {
		t.Fatal(err)
	}
	if path != nil || cbom != nil || props != nil || loc != nil || notes != nil {
		t.Fatal("sensitive columns must be NULL when encrypted")
	}
	if found, err := plain.HasFindingContaining(ctx, "secret-host"); err != nil || found {
		t.Fatalf("hostname visible in findings/snapshots: %v %v", found, err)
	}
	var leaks int
	if err := plain.Pool.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT name_enc::text t FROM assets UNION ALL SELECT cbom_enc::text FROM snapshots UNION ALL SELECT properties_enc::text FROM crypto_components
		UNION ALL SELECT location_enc::text FROM component_occurrences UNION ALL SELECT path_enc::text || params_enc::text || coalesce(evidence_enc::text,'') FROM findings
		UNION ALL SELECT notes_enc::text FROM scan_jobs) x WHERE t LIKE '%secret-host%' OR t LIKE '%sshd_config%'`).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("plaintext inside envelopes: %d %v", leaks, err)
	}

	// 3. Reads decrypt, with one batch unwrap per listing.
	before := ks.CallCount("UnwrapBatch")
	assets, err := enc.ListAssets(ctx, AssetFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if ks.CallCount("UnwrapBatch") != before+1 {
		t.Fatalf("ListAssets made %d unwrap calls", ks.CallCount("UnwrapBatch")-before)
	}
	app := findAsset(t, assets, "payroll-api")
	host := findAsset(t, assets, "secret-host.example.test")
	findAsset(t, assets, "Legacy-Host.example.test")
	if app.Kind != "application" || app.ParentID != host.ID || app.Owner != "ops" || app.WorstRisk != "quantum-vulnerable" {
		t.Fatalf("app %+v", app)
	}
	before = ks.CallCount("UnwrapBatch")
	comps, err := enc.ListComponents(ctx, ComponentFilter{AssetID: app.ID})
	if err != nil || len(comps) != 3 || comps[0].AssetName != "payroll-api" || len(comps[0].Occurrences) == 0 || comps[0].Occurrences[0].Location == "" {
		t.Fatalf("components %v %+v", err, comps)
	}
	if ks.CallCount("UnwrapBatch") != before+1 {
		t.Fatal("ListComponents must use one batch unwrap for the page")
	}
	fs, err := enc.ListFindings(ctx, app.ID)
	if err != nil || len(fs) != 1 || fs[0].Path != "/etc/ssh/sshd_config" || fs[0].Evidence != "KexAlgorithms curve25519-sha256" ||
		fs[0].Params["directive"] != "KexAlgorithms" || fs[0].Title != "SSH configuration KexAlgorithms: /etc/ssh/sshd_config" {
		t.Fatalf("findings %v %+v", err, fs)
	}

	// 4. Blind index: equality lookups (host names case-insensitive), and the
	// upsert keeps one row per host.
	got, err := enc.ListAssets(ctx, AssetFilter{Name: " SECRET-HOST.example.test. ", Kind: "host"})
	if err != nil || len(got) != 1 || got[0].ID != host.ID {
		t.Fatalf("blind index lookup %v %+v", err, got)
	}
	if got, _ := enc.ListAssets(ctx, AssetFilter{Name: "payroll-api"}); len(got) != 1 || got[0].ID != app.ID {
		t.Fatalf("application lookup %+v", got)
	}
	if got, _ := enc.ListAssets(ctx, AssetFilter{Name: "Payroll-API"}); len(got) != 0 {
		t.Fatalf("application names match exactly: %+v", got)
	}
	if got, _ := enc.ListAssets(ctx, AssetFilter{Name: "legacy-host.example.test"}); len(got) != 1 || got[0].Name != "Legacy-Host.example.test" {
		t.Fatalf("legacy row lookup %+v", got)
	}
	_, again := saveJob(t, ctx, enc, agentID, job.AssetContext{Organisation: "Enc Org", Hostname: "Secret-Host.example.test", Application: "payroll-api"}, "")
	if again.AssetID != app.ID {
		t.Fatal("re-ingest must reuse the encrypted application row")
	}
	// Legacy host re-ingested with encryption on: the legacy row is reused.
	_, legacyAgain := saveJob(t, ctx, enc, agentID, job.AssetContext{Organisation: "Enc Org", Hostname: "legacy-host.example.test"}, "")
	if legacyAgain.AssetID != legacySum.AssetID {
		t.Fatal("legacy host must be reused, not duplicated")
	}
	var hosts int
	plain.Pool.QueryRow(ctx, `SELECT count(*) FROM assets WHERE kind = 'host'`).Scan(&hosts)
	if hosts != 2 {
		t.Fatalf("want 2 host rows, got %d", hosts)
	}

	// 5. Without the key, encrypted rows fail closed.
	if _, err := plain.ListAssets(ctx, AssetFilter{}); !errors.Is(err, ErrEncryptionDisabled) {
		t.Fatalf("want ErrEncryptionDisabled, got %v", err)
	}

	// 6. encrypt-existing converts the legacy rows.
	if err := enc.MarkEncryptionEnabled(ctx, "qsafe-kek"); err != nil {
		t.Fatal(err)
	}
	if err := enc.MarkEncryptionEnabled(ctx, "other-kek"); err == nil {
		t.Fatal("a different KEK name must be refused")
	}
	if plaintextLeft(t, ctx, enc) == 0 {
		t.Fatal("expected legacy plaintext before encrypt-existing")
	}
	if _, err := enc.EncryptExisting(ctx, 2, nil); err != nil {
		t.Fatal(err)
	}
	if n := plaintextLeft(t, ctx, enc); n != 0 {
		t.Fatalf("%d plaintext values left", n)
	}
	if again, err := enc.EncryptExisting(ctx, 2, nil); err != nil || len(again) == 0 || sumMap(again) != 0 {
		t.Fatalf("encrypt-existing must be idempotent: %v %v", again, err)
	}
	assets, err = enc.ListAssets(ctx, AssetFilter{})
	if err != nil {
		t.Fatal(err)
	}
	findAsset(t, assets, "Legacy-Host.example.test")
	if got, _ := enc.ListAssets(ctx, AssetFilter{Name: "LEGACY-host.example.test"}); len(got) != 1 {
		t.Fatalf("migrated host lookup by blind index: %+v", got)
	}
	lf, err := enc.ListFindings(ctx, legacySum.AssetID)
	if err != nil || len(lf) != 1 || lf[0].Path != "/etc/ssh/sshd_config" {
		t.Fatalf("legacy findings %v %+v", err, lf)
	}
	var fid string
	var ev, evEnc []byte
	if err := plain.Pool.QueryRow(ctx, `SELECT id::text, evidence, evidence_enc FROM findings WHERE scan_job_id = $1`, legacyJob.id).Scan(&fid, &ev, &evEnc); err != nil {
		t.Fatal(err)
	}
	if got, err := enc.Enc.Decrypt(ctx, "findings", "evidence", fid, evEnc); ev != nil || err != nil || string(got) != "legacy evidence" {
		t.Fatalf("migrated legacy evidence: plaintext %q, decrypted %q, %v", ev, got, err)
	}

	// 7. Copying an envelope to another row fails closed (AAD).
	if _, err := plain.Pool.Exec(ctx, `UPDATE assets SET name_enc = (SELECT name_enc FROM assets WHERE id = $1) WHERE id = $2`, host.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := enc.ListAssets(ctx, AssetFilter{}); !errors.Is(err, envelope.ErrAuth) {
		t.Fatalf("swapped envelope: want ErrAuth, got %v", err)
	}
	sealedName, _ := enc.Enc.Encrypt(ctx, "assets", "name", app.ID, []byte("payroll-api"))
	if _, err := plain.Pool.Exec(ctx, `UPDATE assets SET name_enc = $2 WHERE id = $1`, app.ID, sealedName); err != nil {
		t.Fatal(err)
	}

	// 8. Reverting 0002 is refused while encrypted data exists (0003, the
	// triage tables, goes first and comes back right after).
	if v, err := MigrateDown(ctx, plain.Pool); err != nil || v != 3 {
		t.Fatalf("down 0003: %d %v", v, err)
	}
	if _, err := MigrateDown(ctx, plain.Pool); err == nil || !strings.Contains(err.Error(), "decrypt-all") {
		t.Fatalf("down migration must refuse: %v", err)
	}
	if done, err := MigrateUp(ctx, plain.Pool); err != nil || len(done) != 1 || done[0] != 3 {
		t.Fatalf("up 0003 again: %v %v", done, err)
	}

	// 9. Rotation: rotate, rewrap, raise min_decryption_version.
	ks.Rotate()
	latest, done, err := enc.RewrapAll(ctx, 3, nil)
	if err != nil || latest != 2 || sumMap(done) == 0 {
		t.Fatalf("rewrap %d %v %v", latest, done, err)
	}
	if v, ok, _ := enc.MinKEKVersionInUse(ctx); !ok || v != 2 {
		t.Fatalf("min version in use %d %v", v, ok)
	}
	ks.SetMinDecryptionVersion(2)
	if _, err := enc.ListFindings(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := enc.ListAssets(ctx, AssetFilter{Name: "payroll-api"}); len(got) != 1 || got[0].Name != "payroll-api" {
		t.Fatalf("after rotation %+v", got)
	}

	// 10. Raw payload tracking.
	v := 2
	if err := enc.RecordRawObject(ctx, j.id, "file:///tmp/blobs/jobs/"+agentID+"/"+j.id+".json", &v); err != nil {
		t.Fatal(err)
	}
	objs, err := enc.RawObjects(ctx, RawEncrypted, 0, "", 10)
	if err != nil || len(objs) != 1 || objs[0].Key() != "jobs/"+agentID+"/"+j.id+".json" {
		t.Fatalf("raw objects %v %+v", err, objs)
	}
	if objs, _ := enc.RawObjects(ctx, RawBelow, 2, "", 10); len(objs) != 0 {
		t.Fatal("nothing is below version 2")
	}
	if err := enc.ClearEncryptionMarker(ctx); err == nil {
		t.Fatal("marker must stay while encrypted data remains")
	}
	if err := enc.SetRawKEKVersion(ctx, j.id, nil); err != nil {
		t.Fatal(err)
	}

	// 11. Rollback: decrypt-all, then the plaintext store reads everything,
	// the marker clears and 0002 can be reverted and re-applied.
	if _, err := enc.DecryptAll(ctx, 2, nil); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := enc.MinKEKVersionInUse(ctx); ok {
		t.Fatalf("envelopes remain at v%d", v)
	}
	assets, err = plain.ListAssets(ctx, AssetFilter{})
	if err != nil {
		t.Fatal(err)
	}
	findAsset(t, assets, "payroll-api")
	findAsset(t, assets, "secret-host.example.test")
	if fs, err := plain.ListFindings(ctx, app.ID); err != nil || fs[0].Path != "/etc/ssh/sshd_config" {
		t.Fatalf("plaintext findings %v %+v", err, fs)
	}
	if err := enc.ClearEncryptionMarker(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := enc.EncryptionState(ctx); ok {
		t.Fatal("marker not cleared")
	}
	for _, want := range []int{3, 2} {
		if v, err := MigrateDown(ctx, plain.Pool); err != nil || v != want {
			t.Fatalf("down %d: %d %v", want, v, err)
		}
	}
	if done, err := MigrateUp(ctx, plain.Pool); err != nil || len(done) != 2 {
		t.Fatalf("up again: %v %v", done, err)
	}
}

func sumMap(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
