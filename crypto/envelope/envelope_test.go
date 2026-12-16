// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package envelope_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"qsafe/crypto/envelope"
	"qsafe/crypto/envelope/envelopetest"
)

var ctx = context.Background()

func seal(t *testing.T, e *envelope.Encryptor, table, col, pk, pt string) []byte {
	t.Helper()
	b, err := e.Encrypt(ctx, table, col, pk, []byte(pt))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTripAndFormat(t *testing.T) {
	f := envelopetest.New()
	e := envelope.New(f)
	stored := seal(t, e, "findings", "path", "row-1", "/etc/ssh/sshd_config")
	if bytes.Contains(stored, []byte("sshd_config")) {
		t.Fatal("plaintext visible in envelope")
	}
	var m map[string]any
	if err := json.Unmarshal(stored, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"v", "kek", "kek_version", "wrapped_dek", "nonce", "ct"} {
		if _, ok := m[k]; !ok {
			t.Errorf("envelope lacks %q: %s", k, stored)
		}
	}
	if len(m) != 6 || m["v"] != float64(1) || m["kek"] != "qsafe-kek" || m["kek_version"] != float64(1) ||
		!strings.HasPrefix(m["wrapped_dek"].(string), "vault:v1:") {
		t.Fatalf("envelope %s", stored)
	}
	nonce, _ := base64.StdEncoding.DecodeString(m["nonce"].(string))
	ct, _ := base64.StdEncoding.DecodeString(m["ct"].(string))
	if len(nonce) != 12 || len(ct) != len("/etc/ssh/sshd_config")+16 {
		t.Fatalf("nonce %d bytes, ct %d bytes", len(nonce), len(ct))
	}
	got, err := e.Decrypt(ctx, "findings", "path", "row-1", stored)
	if err != nil || string(got) != "/etc/ssh/sshd_config" {
		t.Fatalf("decrypt: %v %q", err, got)
	}
	// Same plaintext twice: different DEK and nonce, so different envelopes.
	again := seal(t, e, "findings", "path", "row-1", "/etc/ssh/sshd_config")
	if bytes.Equal(again, stored) {
		t.Fatal("two seals of the same value must differ")
	}
	if f.CallCount("DataKey") != 2 {
		t.Fatalf("want one DataKey per value, got %d", f.CallCount("DataKey"))
	}
	empty := seal(t, e, "t", "c", "1", "")
	if got, err := e.Decrypt(ctx, "t", "c", "1", empty); err != nil || len(got) != 0 {
		t.Fatalf("empty value: %v %q", err, got)
	}
}

func mutate(t *testing.T, stored []byte, fn func(*envelope.Envelope)) []byte {
	t.Helper()
	var env envelope.Envelope
	if err := json.Unmarshal(stored, &env); err != nil {
		t.Fatal(err)
	}
	fn(&env)
	b, _ := json.Marshal(env)
	return b
}

func flipB64(t *testing.T, s string, at int) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if at < 0 {
		at += len(b)
	}
	b[at] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

func TestTamperingFailsClosed(t *testing.T) {
	f := envelopetest.New()
	e := envelope.New(f)
	stored := seal(t, e, "findings", "evidence", "row-1", "KexAlgorithms curve25519-sha256")
	other := seal(t, e, "findings", "evidence", "row-2", "something else")
	var otherEnv envelope.Envelope
	json.Unmarshal(other, &otherEnv)

	cases := map[string]struct {
		table, col, pk string
		data           []byte
		want           error
	}{
		"ciphertext byte":  {data: mutate(t, stored, func(e *envelope.Envelope) { e.CT = flipB64(t, e.CT, 0) }), want: envelope.ErrAuth},
		"tag byte":         {data: mutate(t, stored, func(e *envelope.Envelope) { e.CT = flipB64(t, e.CT, -1) }), want: envelope.ErrAuth},
		"nonce":            {data: mutate(t, stored, func(e *envelope.Envelope) { e.Nonce = flipB64(t, e.Nonce, 3) }), want: envelope.ErrAuth},
		"truncated ct":     {data: mutate(t, stored, func(e *envelope.Envelope) { e.CT = base64.StdEncoding.EncodeToString([]byte("short")) }), want: envelope.ErrMalformed},
		"short nonce":      {data: mutate(t, stored, func(e *envelope.Envelope) { e.Nonce = "AAAA" }), want: envelope.ErrMalformed},
		"wrapped dek":      {data: mutate(t, stored, func(e *envelope.Envelope) { e.WrappedDEK = e.WrappedDEK[:len(e.WrappedDEK)-4] + "AAA=" })},
		"swapped dek":      {data: mutate(t, stored, func(e *envelope.Envelope) { e.WrappedDEK = otherEnv.WrappedDEK }), want: envelope.ErrAuth},
		"version mismatch": {data: mutate(t, stored, func(e *envelope.Envelope) { e.KEKVersion = 2 }), want: envelope.ErrMalformed},
		"unknown v":        {data: mutate(t, stored, func(e *envelope.Envelope) { e.V = 2 }), want: envelope.ErrUnsupportedVersion},
		"wrong kek":        {data: mutate(t, stored, func(e *envelope.Envelope) { e.KEK = "other-kek" }), want: envelope.ErrWrongKEK},
		"wrong row":        {pk: "row-2", data: stored, want: envelope.ErrAuth},
		"wrong column":     {col: "path", data: stored, want: envelope.ErrAuth},
		"wrong table":      {table: "owners", data: stored, want: envelope.ErrAuth},
		"not json":         {data: []byte("KexAlgorithms curve25519-sha256"), want: envelope.ErrMalformed},
		"extra field":      {data: append(stored[:len(stored)-1:len(stored)-1], []byte(`,"x":1}`)...), want: envelope.ErrMalformed},
		"trailing data":    {data: append(append([]byte{}, stored...), []byte(` {}`)...), want: envelope.ErrMalformed},
		"missing v":        {data: []byte(`{"kek":"qsafe-kek"}`), want: envelope.ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			table, col, pk := "findings", "evidence", "row-1"
			if c.table != "" {
				table = c.table
			}
			if c.col != "" {
				col = c.col
			}
			if c.pk != "" {
				pk = c.pk
			}
			got, err := e.Decrypt(ctx, table, col, pk, c.data)
			if err == nil || got != nil {
				t.Fatalf("want error and no plaintext, got %q %v", got, err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}
}

func TestDEKZeroedAfterUse(t *testing.T) {
	f := envelopetest.New()
	e := envelope.New(f)
	var items []envelope.Item
	for i, v := range []string{"a", "b", "c"} {
		items = append(items, envelope.Item{Ref: envelope.Ref{Table: "t", Column: "c", PK: string(rune('1' + i))}, Data: []byte(v)})
	}
	sealed, err := e.EncryptBatch(ctx, items)
	if err != nil {
		t.Fatal(err)
	}
	for i := range items {
		items[i].Data = sealed[i]
	}
	if _, err := e.DecryptBatch(ctx, items); err != nil {
		t.Fatal(err)
	}
	if _, err := e.LatestKEKVersion(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.Issued) != 7 { // 3 sealed + 3 unwrapped + 1 version probe
		t.Fatalf("issued %d DEKs", len(f.Issued))
	}
	for i, k := range f.Issued {
		if !bytes.Equal(k, make([]byte, len(k))) {
			t.Fatalf("DEK %d not zeroed after use", i)
		}
	}
	// A failed open must zero the unwrapped DEKs too.
	f.Issued = nil
	items[1].Data = mutate(t, items[1].Data, func(e *envelope.Envelope) { e.CT = flipB64(t, e.CT, 0) })
	if _, err := e.DecryptBatch(ctx, items); !errors.Is(err, envelope.ErrAuth) {
		t.Fatalf("want ErrAuth, got %v", err)
	}
	for i, k := range f.Issued {
		if !bytes.Equal(k, make([]byte, len(k))) {
			t.Fatalf("DEK %d not zeroed after failed batch", i)
		}
	}
}

func TestDecryptBatchSingleUnwrapCall(t *testing.T) {
	f := envelopetest.New()
	e := envelope.New(f)
	var items []envelope.Item
	for i := range 50 {
		pk := string(rune('A' + i))
		items = append(items, envelope.Item{Ref: envelope.Ref{Table: "assets", Column: "name", PK: pk}, Data: []byte("host-" + pk)})
	}
	sealed, err := e.EncryptBatch(ctx, items)
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]envelope.Item, len(items))
	for i := range items {
		enc[i] = envelope.Item{Ref: items[i].Ref, Data: sealed[i]}
	}
	got, err := e.DecryptBatch(ctx, enc)
	if err != nil {
		t.Fatal(err)
	}
	for i := range items {
		if string(got[i]) != string(items[i].Data) {
			t.Fatalf("item %d: %q", i, got[i])
		}
	}
	if n := f.CallCount("UnwrapBatch"); n != 1 {
		t.Fatalf("want 1 batch unwrap for the page, got %d", n)
	}
	if n := f.CallCount("DataKey"); n != 50 {
		t.Fatalf("want a DEK per value, got %d", n)
	}
	if out, err := e.DecryptBatch(ctx, nil); err != nil || len(out) != 0 || f.CallCount("UnwrapBatch") != 1 {
		t.Fatal("empty batch must not call the key service")
	}
}

func TestEncryptBatchError(t *testing.T) {
	f := envelopetest.New()
	f.Fail = errors.New("openbao down")
	e := envelope.New(f)
	items := make([]envelope.Item, 20)
	for i := range items {
		items[i] = envelope.Item{Ref: envelope.Ref{Table: "t", Column: "c", PK: "x"}, Data: []byte("v")}
	}
	if out, err := e.EncryptBatch(ctx, items); err == nil || out != nil {
		t.Fatalf("want error, got %v", err)
	}
	if _, err := e.Encrypt(ctx, "bad:table", "c", "1", []byte("v")); err == nil {
		t.Fatal("':' in the table name must be refused (ambiguous AAD)")
	}
	if _, err := e.Encrypt(ctx, "t", "c", "", []byte("v")); err == nil {
		t.Fatal("empty pk must be refused")
	}
}

func TestRewrapKeepsCiphertext(t *testing.T) {
	f := envelopetest.New()
	e := envelope.New(f)
	a := seal(t, e, "snapshots", "cbom", "s1", `{"bomFormat":"CycloneDX"}`)
	b := seal(t, e, "owners", "contact", "o1", "ops@example.test")
	if v := f.Rotate(); v != 2 {
		t.Fatalf("rotate -> %d", v)
	}
	// Old envelopes still open after rotation (min_decryption_version 1).
	if _, err := e.Decrypt(ctx, "snapshots", "cbom", "s1", a); err != nil {
		t.Fatal(err)
	}
	out, err := e.Rewrap(ctx, [][]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	for i, old := range [][]byte{a, b} {
		before, _ := envelope.Parse(old)
		after, err := envelope.Parse(out[i])
		if err != nil {
			t.Fatal(err)
		}
		if after.KEKVersion != 2 || !strings.HasPrefix(after.WrappedDEK, "vault:v2:") {
			t.Fatalf("item %d not rewrapped: %+v", i, after)
		}
		if after.CT != before.CT || after.Nonce != before.Nonce {
			t.Fatalf("item %d: rewrap must not touch nonce/ciphertext", i)
		}
	}
	// After min_decryption_version=2 only the rewrapped envelopes open.
	f.SetMinDecryptionVersion(2)
	if _, err := e.Decrypt(ctx, "snapshots", "cbom", "s1", a); err == nil {
		t.Fatal("v1 envelope must fail after min_decryption_version=2")
	}
	got, err := e.Decrypt(ctx, "owners", "contact", "o1", out[1])
	if err != nil || string(got) != "ops@example.test" {
		t.Fatalf("rewrapped decrypt: %v %q", err, got)
	}
	if v, err := e.LatestKEKVersion(ctx); err != nil || v != 2 {
		t.Fatalf("latest version %d %v", v, err)
	}
}

func TestBlindIndex(t *testing.T) {
	f := envelopetest.New()
	e := envelope.New(f)
	h, err := e.BlindIndex(ctx, "assets.name:host", "web-01", "web-01", "web-02")
	if err != nil {
		t.Fatal(err)
	}
	if h[0] != h[1] || h[0] == h[2] || strings.Contains(h[0], "web") {
		t.Fatalf("blind index %v", h)
	}
	other, _ := e.BlindIndex(ctx, "assets.name:application", "web-01")
	if other[0] == h[0] {
		t.Fatal("domains must separate equal values")
	}
	if f.CallCount("HMAC") != 2 {
		t.Fatal("one HMAC call per BlindIndex")
	}
	if _, err := e.BlindIndex(ctx, ""); err == nil {
		t.Fatal("empty domain must be refused")
	}
}

func TestLooksLikeEnvelope(t *testing.T) {
	e := envelope.New(envelopetest.New())
	stored := seal(t, e, "blob", "raw", "jobs/a/b.json", `{"schema":"x"}`)
	if !envelope.LooksLikeEnvelope(stored) {
		t.Fatal("envelope not recognised")
	}
	for _, legacy := range []string{`{"schema":"qsafe.job/v1","job_id":"j"}`, `not json`, ``, `[1,2]`, `{"v":1}`} {
		if envelope.LooksLikeEnvelope([]byte(legacy)) {
			t.Errorf("%q misread as an envelope", legacy)
		}
	}
}
