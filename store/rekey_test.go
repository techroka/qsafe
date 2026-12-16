// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"qsafe/crypto/envelope"
	"qsafe/crypto/envelope/envelopetest"
	"qsafe/job"
)

func TestStoredFindingIdentityMatchesIngest(t *testing.T) {
	f := job.Finding{Type: "ssh-config", Collector: "ssh", Path: " /etc/ssh//sshd_config", Algorithm: "Curve25519-SHA256",
		Params: map[string]string{"directive": "KexAlgorithms", "line": "3"}}
	pj, _ := json.Marshal(f.Params)
	if got, want := storedFindingIdentity(f.Type, f.Collector, f.Algorithm, f.Path, pj), findingIdentity(f.Type, f.Collector, f.Algorithm, f.Path, f.Params); got != want {
		t.Fatalf("stored identity %q, ingest identity %q", got, want)
	}
}

// TestPlanRekey: re-keying yields exactly the key ingest would write under the
// target scheme, in both directions, and never moves a key that does not
// belong to the identity it was read with.
func TestPlanRekey(t *testing.T) {
	ctx := context.Background()
	plain := &Store{}
	enc := &Store{Enc: envelope.New(envelopetest.New())}
	f := job.Finding{Type: "ssh-host-key", Collector: "ssh", Path: "/etc/ssh/ssh_host_rsa_key.pub", Algorithm: "ssh-rsa"}
	other := job.Finding{Type: "ssh-host-key", Collector: "ssh", Path: "/etc/ssh/ssh_host_ed25519_key.pub", Algorithm: "ssh-ed25519"}
	id, otherID := findingIdentity(f.Type, f.Collector, f.Algorithm, f.Path, f.Params), findingIdentity(other.Type, other.Collector, other.Algorithm, other.Path, other.Params)
	vid := vulnIdentity("CVE-2026-0001", "openssl", "pkg:deb/openssl")

	shaF, _ := plain.FindingKey(ctx, f)
	hmacF, _ := enc.FindingKey(ctx, f)
	shaOther, _ := plain.FindingKey(ctx, other)
	shaV, _ := plain.keysFor(ctx, keySchemeSHA256, []string{vid})
	hmacV, _ := enc.keysFor(ctx, keySchemeHMAC, []string{vid})
	if !strings.HasPrefix(shaF, keySchemeSHA256) || !strings.HasPrefix(hmacF, keySchemeHMAC) {
		t.Fatalf("schemes: %s %s", shaF, hmacF)
	}

	groups := []keyGroup{
		{assetID: "a1", key: shaF, identity: id},
		{assetID: "a2", key: shaF, identity: id},     // same finding on another asset
		{assetID: "a1", key: shaOther, identity: id}, // key of a different finding: must not move
		{assetID: "a1", key: shaV[0], identity: vid}, // vulnerability
		{assetID: "a1", key: hmacF, identity: id},    // already keyed: not a sha256 key
		{assetID: "a3", key: shaOther, identity: otherID},
	}
	moves, skipped, err := enc.planRekey(ctx, keySchemeSHA256, keySchemeHMAC, groups)
	if err != nil {
		t.Fatal(err)
	}
	hmacOther, _ := enc.FindingKey(ctx, other)
	want := []keyMove{{"a1", shaF, hmacF}, {"a2", shaF, hmacF}, {"a1", shaV[0], hmacV[0]}, {"a3", shaOther, hmacOther}}
	if len(moves) != len(want) {
		t.Fatalf("moves %+v", moves)
	}
	for i := range want {
		if moves[i] != want[i] {
			t.Fatalf("move %d: %+v, want %+v", i, moves[i], want[i])
		}
	}
	if len(skipped) != 2 || skipped[0].key != shaOther || skipped[1].key != hmacF {
		t.Fatalf("skipped %+v", skipped)
	}

	// decrypt-all direction: back to the key ingest writes with encryption off.
	moves, skipped, err = enc.planRekey(ctx, keySchemeHMAC, keySchemeSHA256, []keyGroup{{assetID: "a1", key: hmacF, identity: id}, {assetID: "a1", key: shaF, identity: id}})
	if err != nil || len(moves) != 1 || moves[0] != (keyMove{"a1", hmacF, shaF}) || len(skipped) != 1 {
		t.Fatalf("reverse %+v %+v %v", moves, skipped, err)
	}

	// Idempotent: a second plan over the moved keys has nothing to do.
	if moves, _, err := enc.planRekey(ctx, keySchemeSHA256, keySchemeHMAC, []keyGroup{{assetID: "a1", key: hmacF, identity: id}}); err != nil || len(moves) != 0 {
		t.Fatalf("re-run %+v %v", moves, err)
	}
	if moves, _, err := enc.planRekey(ctx, keySchemeSHA256, keySchemeHMAC, nil); err != nil || len(moves) != 0 {
		t.Fatalf("empty %+v %v", moves, err)
	}
}

func TestKeysForNeedsEncryptorForHMAC(t *testing.T) {
	if _, err := (&Store{}).keysFor(context.Background(), keySchemeHMAC, []string{"x"}); !errors.Is(err, ErrEncryptionDisabled) {
		t.Fatalf("hmac without encryptor: %v", err)
	}
	if _, err := (&Store{}).keysFor(context.Background(), "md5:", []string{"x"}); err == nil {
		t.Fatal("unknown scheme must fail")
	}
}
