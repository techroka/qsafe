// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"qsafe/job"
)

func newKey(t *testing.T) (ed25519.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, job.EncodePublicKey(pub)
}

func TestReadAgentInput(t *testing.T) {
	pub, b64 := newKey(t)
	identity := "agent_id=" + job.AgentIDFromPublicKey(pub) + "\npublic_key=" + b64 + "\n"
	cases := []struct {
		name     string
		args     []string
		stdin    string
		tty      bool
		wantName string
		wantErr  string
	}{
		{name: "key arg only", args: []string{b64}},
		{name: "key and name args", args: []string{b64, "web01"}, wantName: "web01"},
		{name: "public_key= arg", args: []string{"public_key=" + b64, "web01"}, wantName: "web01"},
		{name: "piped identity with name", args: []string{"web01"}, stdin: identity, wantName: "web01"},
		{name: "piped identity no name", stdin: identity},
		{name: "piped bare key", stdin: b64 + "\n"},
		{name: "prompt key and name", tty: true, stdin: b64 + "\nweb01\n", wantName: "web01"},
		{name: "prompt retries bad key", tty: true, stdin: "nope\npublic_key=" + b64 + "\n\n"},
		{name: "prompt name from arg", args: []string{"web01"}, tty: true, stdin: b64 + "\n", wantName: "web01"},
		{name: "prompt cancelled", tty: true, stdin: "", wantErr: "cancelled"},
		{name: "pipe without key", stdin: "hello\n", wantErr: "no public key"},
		{name: "bad key with name", args: []string{"nope", "web01"}, wantErr: "not an agent public key"},
		{name: "too many args", args: []string{b64, "a", "b"}, wantErr: "too many"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var prompt bytes.Buffer
			got, err := readAgentInput(c.args, strings.NewReader(c.stdin), c.tty, &prompt)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !got.pub.Equal(pub) {
				t.Fatalf("key = %x, want %x", got.pub, pub)
			}
			if got.name != c.wantName {
				t.Fatalf("name = %q, want %q", got.name, c.wantName)
			}
			if !c.tty && prompt.Len() > 0 {
				t.Fatalf("prompted without a terminal: %q", prompt.String())
			}
		})
	}
}
