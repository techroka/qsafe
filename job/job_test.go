// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package job

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"job_id":"job_1"}`)
	sig := Sign(priv, body)
	if err := Verify(pub, body, sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, []byte(`{"job_id":"job_2"}`), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered: %v", err)
	}
	id := AgentIDFromPublicKey(pub)
	if !strings.HasPrefix(id, "ag_") || len(id) != 27 {
		t.Fatalf("agent id %q", id)
	}
	dec, err := DecodePublicKey(EncodePublicKey(pub))
	if err != nil || !dec.Equal(pub) {
		t.Fatal("public key round trip")
	}
	if _, err := DecodePublicKey("AAAA"); err == nil {
		t.Fatal("short key accepted")
	}
}
