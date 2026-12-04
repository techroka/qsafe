// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"qsafe/job"
	"qsafe/normaliser"
)

// TestStoreIntegration needs a disposable Postgres: set
// QSAFE_TEST_DATABASE_URL (e.g. the dev compose database). Skipped otherwise.
func TestStoreIntegration(t *testing.T) {
	url := os.Getenv("QSAFE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("QSAFE_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := MigrateUp(ctx, s.Pool); err != nil {
		t.Fatal(err)
	}
	if again, err := MigrateUp(ctx, s.Pool); err != nil || len(again) != 0 {
		t.Fatalf("migrations not idempotent: %v %v", again, err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := job.AgentIDFromPublicKey(pub)
	if err := s.RegisterAgent(ctx, id, "it", pub, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.RegisterAgent(ctx, id, "it", pub, "test"); err != nil {
		t.Fatal("re-register same key should be a no-op:", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := s.RegisterAgent(ctx, id, "it", other, "test"); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("want ErrKeyMismatch, got %v", err)
	}
	jobID := job.NewJobID()
	claim := JobClaim{ID: jobID, AgentID: id, CreatedAt: time.Now(), PayloadSHA256: "00", PayloadBytes: 2}
	if err := s.ClaimJob(ctx, claim); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimJob(ctx, claim); !errors.Is(err, ErrDuplicateJob) {
		t.Fatalf("want ErrDuplicateJob, got %v", err)
	}
	asset := job.AssetContext{Organisation: "IT Org " + jobID, Hostname: "it-host-" + jobID, Application: "it-app-" + jobID, Owner: "it-team"}
	findings := []job.Finding{{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config",
		Params: map[string]string{"directive": "KexAlgorithms", "algorithms": "curve25519-sha256,mlkem768x25519-sha256", "line": "1"}}}
	b := normaliser.NewBuilder(asset)
	b.AddFindings(findings)
	bom := b.BOM()
	sum, err := s.SaveResult(ctx, SaveInput{JobID: jobID, Asset: asset, BOM: bom, Findings: findings, RawURI: "file:///tmp/x"})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Components != len(bom.Components) || sum.Findings != 1 || sum.Occurrences == 0 {
		t.Fatalf("summary %+v", sum)
	}
	assets, err := s.ListAssets(ctx, AssetFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var app *AssetView
	for i := range assets {
		if assets[i].Name == asset.Application {
			app = &assets[i]
		}
	}
	if app == nil || app.Kind != "application" || app.Owner != "it-team" || app.ParentID == "" || app.WorstRisk != "quantum-vulnerable" {
		t.Fatalf("application asset %+v", app)
	}
	comps, err := s.ListComponents(ctx, ComponentFilter{AssetID: app.ID})
	if err != nil || len(comps) != 3 {
		t.Fatalf("components %v %+v", err, comps)
	}
	if comps[0].QuantumSafe || comps[0].QuantumRisk != "quantum-vulnerable" || len(comps[0].Occurrences) == 0 {
		t.Fatalf("first component %+v", comps[0])
	}
	fs, err := s.ListFindings(ctx, app.ID)
	if err != nil || len(fs) != 1 || fs[0].Severity != "high" || fs[0].Title == "" {
		t.Fatalf("findings %v %+v", err, fs)
	}
	agentAdmin(t, ctx, s, id, jobID)
}

// agentAdmin covers listing, name resolution, revoke/restore and delete;
// id is an agent that has submitted jobID.
func agentAdmin(t *testing.T, ctx context.Context, s *Store, id, jobID string) {
	views, err := s.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var mine *AgentView
	for i := range views {
		if views[i].ID == id {
			mine = &views[i]
		}
	}
	if mine == nil || mine.Jobs != 1 || mine.LastSeenAt == nil || mine.RevokedAt != nil || mine.PublicKey == "" {
		t.Fatalf("list view %+v", mine)
	}

	if v, err := s.SetAgentRevoked(ctx, id, true); err != nil || v.RevokedAt == nil {
		t.Fatalf("revoke %v %+v", err, v)
	}
	if a, _ := s.GetAgent(ctx, id); !a.Revoked {
		t.Fatal("GetAgent must report revoked")
	}
	if err := s.RegisterAgent(ctx, id, "it", mine.publicKey(t), "test"); !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("re-register revoked: want ErrAgentRevoked, got %v", err)
	}
	if v, err := s.SetAgentRevoked(ctx, id, false); err != nil || v.RevokedAt != nil {
		t.Fatalf("restore %v %+v", err, v)
	}
	if err := s.DeleteAgent(ctx, id); !errors.Is(err, ErrAgentHasJobs) {
		t.Fatalf("delete with jobs: want ErrAgentHasJobs, got %v", err)
	}
	if _, err := s.SetAgentRevoked(ctx, "ag_missing_"+jobID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke missing: %v", err)
	}

	name := "it-twin-" + jobID
	var twins []string
	for range 2 {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		tid := job.AgentIDFromPublicKey(pub)
		if err := s.RegisterAgent(ctx, tid, name, pub, "test"); err != nil {
			t.Fatal(err)
		}
		twins = append(twins, tid)
	}
	if _, err := s.ResolveAgent(ctx, name); !errors.Is(err, ErrAmbiguousAgent) {
		t.Fatalf("ambiguous name: %v", err)
	}
	if got, err := s.ResolveAgent(ctx, twins[0]); err != nil || got != twins[0] {
		t.Fatalf("resolve by id: %v %s", err, got)
	}
	if err := s.DeleteAgent(ctx, twins[1]); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ResolveAgent(ctx, name); err != nil || got != twins[0] {
		t.Fatalf("resolve by unique name: %v %s", err, got)
	}
	if err := s.DeleteAgent(ctx, twins[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveAgent(ctx, name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolve deleted: %v", err)
	}
	if err := s.DeleteAgent(ctx, twins[0]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

func (v AgentView) publicKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, err := job.DecodePublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
