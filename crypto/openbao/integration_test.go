// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package openbao

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"qsafe/crypto/envelope"
)

// TestOpenBaoIntegration runs against a real dev OpenBao configured by
// scripts/openbao-dev-setup.sh (make test-openbao). Skipped unless
// QSAFE_TEST_OPENBAO_ADDR, _ROLE_ID and _SECRET_ID are set. With
// QSAFE_TEST_OPENBAO_OPERATOR_TOKEN it also rotates the KEK; with
// QSAFE_TEST_OPENBAO_ALLOW_MIN_VERSION=1 it raises min_decryption_version
// (only on a throwaway OpenBao: older envelopes become undecryptable).
func TestOpenBaoIntegration(t *testing.T) {
	addr := os.Getenv("QSAFE_TEST_OPENBAO_ADDR")
	if addr == "" {
		t.Skip("QSAFE_TEST_OPENBAO_ADDR not set")
	}
	cfg := Config{Addr: addr, RoleID: os.Getenv("QSAFE_TEST_OPENBAO_ROLE_ID"), SecretID: os.Getenv("QSAFE_TEST_OPENBAO_SECRET_ID")}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := c.LookupSelf(ctx)
	if err != nil || len(info.Policies) != 1 || info.Policies[0] != "qsafe-runtime" {
		t.Fatalf("runtime token policies %v %v (want only qsafe-runtime)", info.Policies, err)
	}

	e := envelope.New(c)
	items := make([]envelope.Item, 40)
	for i := range items {
		items[i] = envelope.Item{Ref: envelope.Ref{Table: "findings", Column: "path", PK: "it-" + string(rune('a'+i%26)) + string(rune('0'+i/26))}, Data: []byte("/etc/ssh/sshd_config")}
	}
	sealed, err := e.EncryptBatch(ctx, items)
	if err != nil {
		t.Fatal(err)
	}
	for i := range items {
		items[i].Data = sealed[i]
	}
	out, err := e.DecryptBatch(ctx, items)
	if err != nil || len(out) != len(items) || string(out[39]) != "/etc/ssh/sshd_config" {
		t.Fatalf("batch decrypt %v", err)
	}
	if _, err := e.Decrypt(ctx, "findings", "path", "another-row", sealed[0]); err == nil {
		t.Fatal("wrong row must fail")
	}
	h, err := e.BlindIndex(ctx, "assets.name:host", "web-01", "web-01", "web-02")
	if err != nil || h[0] != h[1] || h[0] == h[2] {
		t.Fatalf("hmac %v %v", h, err)
	}

	// The runtime policy allows nothing beyond datakey/decrypt/rewrap/hmac.
	token, err := c.authToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	denied := []struct{ method, path string }{
		{http.MethodPost, "transit/encrypt/qsafe-kek"},
		{http.MethodPost, "transit/datakey/wrapped/qsafe-kek"},
		{http.MethodGet, "transit/export/encryption-key/qsafe-kek"},
		{http.MethodGet, "transit/export/encryption-key/qsafe-kek/1"},
		{http.MethodGet, "transit/backup/qsafe-kek"},
		{http.MethodGet, "transit/keys/qsafe-kek"},
		{http.MethodPost, "transit/keys/qsafe-kek/rotate"},
		{http.MethodPost, "transit/keys/qsafe-kek/config"},
		{http.MethodDelete, "transit/keys/qsafe-kek"},
		{http.MethodPost, "transit/hmac/qsafe-kek"},
		{http.MethodPost, "transit/decrypt/qsafe-hmac"},
		{http.MethodGet, "transit/keys/qsafe-hmac"},
		{http.MethodGet, "sys/mounts"},
		{http.MethodPost, "auth/token/create"},
	}
	for _, d := range denied {
		status, body, err := c.raw(ctx, d.method, d.path, token, map[string]any{"plaintext": "aGk=", "exportable": true})
		if err != nil || status != http.StatusForbidden {
			t.Errorf("runtime token: %s %s = HTTP %d %s (want 403 permission denied)", d.method, d.path, status, body)
		}
	}

	if root := os.Getenv("QSAFE_TEST_OPENBAO_ROOT_TOKEN"); root != "" {
		rc, err := New(Config{Addr: addr, Auth: AuthToken, Token: root})
		if err != nil {
			t.Fatal(err)
		}
		if err := rc.Check(ctx); err == nil || !strings.Contains(err.Error(), "root token") {
			t.Fatalf("root token must be refused, got %v", err)
		}
	}

	opToken := os.Getenv("QSAFE_TEST_OPENBAO_OPERATOR_TOKEN")
	if opToken == "" {
		t.Log("QSAFE_TEST_OPENBAO_OPERATOR_TOKEN not set: skipping rotation")
		return
	}
	op, err := NewOperator(Config{Addr: addr}, opToken)
	if err != nil {
		t.Fatal(err)
	}
	kek, err := op.ReadKey(ctx, "qsafe-kek")
	if err != nil {
		t.Fatal(err)
	}
	if kek.Type != "aes256-gcm96" || kek.Exportable || kek.AllowPlaintextBackup || kek.DeletionAllowed {
		t.Fatalf("KEK flags %+v", kek)
	}
	hk, err := op.ReadKey(ctx, "qsafe-hmac")
	if err != nil || hk.Type != "hmac" || hk.Exportable || hk.AllowPlaintextBackup || hk.DeletionAllowed {
		t.Fatalf("HMAC key flags %+v %v", hk, err)
	}
	// The operator policy cannot read data or loosen the key.
	for _, d := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "transit/decrypt/qsafe-kek", map[string]any{"ciphertext": "vault:v1:AAAA"}},
		{http.MethodPost, "transit/datakey/plaintext/qsafe-kek", map[string]any{}},
		{http.MethodPost, "transit/keys/qsafe-kek/config", map[string]any{"exportable": true}},
		{http.MethodPost, "transit/keys/qsafe-kek/config", map[string]any{"deletion_allowed": true}},
	} {
		status, body, err := op.c.raw(ctx, d.method, d.path, opToken, d.body)
		if err != nil || status != http.StatusForbidden {
			t.Errorf("operator token: %s %s %v = HTTP %d %s (want 403)", d.method, d.path, d.body, status, body)
		}
	}

	before, _ := envelope.Parse(sealed[0])
	v, err := op.RotateKEK(ctx)
	if err != nil || v != kek.LatestVersion+1 {
		t.Fatalf("rotate %d %v", v, err)
	}
	if latest, err := e.LatestKEKVersion(ctx); err != nil || latest != v {
		t.Fatalf("runtime sees latest %d %v", latest, err)
	}
	rw, err := e.Rewrap(ctx, sealed[:2])
	if err != nil {
		t.Fatal(err)
	}
	after, _ := envelope.Parse(rw[0])
	if after.KEKVersion != v || after.CT != before.CT || after.Nonce != before.Nonce {
		t.Fatalf("rewrap %+v", after)
	}
	if _, err := e.Decrypt(ctx, "findings", "path", items[0].PK, sealed[0]); err != nil {
		t.Fatalf("old envelope before min version: %v", err)
	}
	if os.Getenv("QSAFE_TEST_OPENBAO_ALLOW_MIN_VERSION") != "1" {
		t.Log("QSAFE_TEST_OPENBAO_ALLOW_MIN_VERSION!=1: not raising min_decryption_version")
		return
	}
	if err := op.SetMinDecryptionVersion(ctx, v); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decrypt(ctx, "findings", "path", items[0].PK, sealed[0]); err == nil {
		t.Fatal("envelope below min_decryption_version must fail")
	}
	got, err := e.Decrypt(ctx, "findings", "path", items[0].PK, rw[0])
	if err != nil || string(got) != "/etc/ssh/sshd_config" {
		t.Fatalf("rewrapped envelope %v %q", err, got)
	}
}
