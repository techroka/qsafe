// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package envelopetest provides an in-memory envelope.KeyService that mimics
// OpenBao Transit (versioned KEK, "vault:vN:" wrapped keys, rotation,
// min_decryption_version, batch calls, HMAC) so tests run without OpenBao.
// It is for tests only: its keys live in process memory.
package envelopetest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"qsafe/crypto/envelope"
)

// Fake is an in-memory KeyService.
type Fake struct {
	mu         sync.Mutex
	name       string
	keks       map[int][]byte
	latest     int
	minDecrypt int
	hmacKey    []byte

	// Issued records every plaintext DEK slice handed out (by DataKey and
	// UnwrapBatch), so tests can check callers zero them.
	Issued [][]byte
	// Calls counts calls per method name.
	Calls map[string]int
	// Fail, when set, makes every call return it.
	Fail error
}

// New returns a Fake with KEK "qsafe-kek" at version 1.
func New() *Fake {
	f := &Fake{name: "qsafe-kek", keks: map[int][]byte{}, Calls: map[string]int{}, minDecrypt: 1, hmacKey: random(32)}
	f.Rotate()
	return f
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Rotate adds a new KEK version, like transit/keys/<name>/rotate.
func (f *Fake) Rotate() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.latest++
	f.keks[f.latest] = random(32)
	return f.latest
}

// SetMinDecryptionVersion mimics transit/keys/<name>/config.
func (f *Fake) SetMinDecryptionVersion(v int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.minDecrypt = v
}

// LatestVersion returns the current KEK version.
func (f *Fake) LatestVersion() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.latest
}

// CallCount returns how often method was called.
func (f *Fake) CallCount(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Calls[method]
}

func (f *Fake) begin(method string) error {
	f.Calls[method]++
	return f.Fail
}

func (f *Fake) KEKName() string { return f.name }

func (f *Fake) gcm(v int) (cipher.AEAD, error) {
	k, ok := f.keks[v]
	if !ok {
		return nil, fmt.Errorf("fake: unknown key version %d", v)
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (f *Fake) wrap(dek []byte) (string, error) {
	g, err := f.gcm(f.latest)
	if err != nil {
		return "", err
	}
	nonce := random(g.NonceSize())
	ct := g.Seal(nonce, nonce, dek, []byte(f.name))
	return fmt.Sprintf("vault:v%d:%s", f.latest, base64.StdEncoding.EncodeToString(ct)), nil
}

func (f *Fake) unwrap(w string) ([]byte, error) {
	v, err := envelope.WrappedVersion(w)
	if err != nil {
		return nil, errors.New("fake: invalid ciphertext")
	}
	if v < f.minDecrypt {
		return nil, errors.New("fake: ciphertext version is disallowed by policy (too old)")
	}
	g, err := f.gcm(v)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(w[strings.LastIndex(w, ":")+1:])
	if err != nil || len(raw) < g.NonceSize() {
		return nil, errors.New("fake: invalid ciphertext")
	}
	pt, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], []byte(f.name))
	if err != nil {
		return nil, errors.New("fake: cipher: message authentication failed")
	}
	return pt, nil
}

func (f *Fake) DataKey(context.Context) (envelope.DataKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("DataKey"); err != nil {
		return envelope.DataKey{}, err
	}
	dek := random(envelope.DEKBytes)
	w, err := f.wrap(dek)
	if err != nil {
		return envelope.DataKey{}, err
	}
	f.Issued = append(f.Issued, dek)
	return envelope.DataKey{Plaintext: dek, Wrapped: w, Version: f.latest}, nil
}

func (f *Fake) UnwrapBatch(_ context.Context, wrapped []string) ([][]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("UnwrapBatch"); err != nil {
		return nil, err
	}
	out := make([][]byte, len(wrapped))
	for i, w := range wrapped {
		pt, err := f.unwrap(w)
		if err != nil {
			return nil, fmt.Errorf("batch item %d: %w", i, err)
		}
		out[i] = pt
	}
	f.Issued = append(f.Issued, out...)
	return out, nil
}

func (f *Fake) Rewrap(_ context.Context, wrapped []string) ([]envelope.Rewrapped, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("Rewrap"); err != nil {
		return nil, err
	}
	out := make([]envelope.Rewrapped, len(wrapped))
	for i, w := range wrapped {
		pt, err := f.unwrap(w)
		if err != nil {
			return nil, fmt.Errorf("batch item %d: %w", i, err)
		}
		nw, err := f.wrap(pt)
		clear(pt)
		if err != nil {
			return nil, err
		}
		out[i] = envelope.Rewrapped{Wrapped: nw, Version: f.latest}
	}
	return out, nil
}

func (f *Fake) HMAC(_ context.Context, inputs [][]byte) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("HMAC"); err != nil {
		return nil, err
	}
	out := make([]string, len(inputs))
	for i, in := range inputs {
		m := hmac.New(sha256.New, f.hmacKey)
		m.Write(in)
		out[i] = "vault:v1:" + base64.StdEncoding.EncodeToString(m.Sum(nil))
	}
	return out, nil
}
