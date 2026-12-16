// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package envelope implements QSafe's envelope encryption for sensitive
// fields and raw payloads.
//
// Every value gets its own 256-bit data key (DEK) from a KeyService (OpenBao
// Transit in production). The DEK encrypts that one value with AES-256-GCM and
// is then zeroed; only the DEK wrapped by the key-encryption key (KEK) is
// stored, inside a JSON envelope:
//
//	{"v":1,"kek":"qsafe-kek","kek_version":N,"wrapped_dek":"vault:vN:...","nonce":"<b64>","ct":"<b64>"}
//
// The additional authenticated data binds the ciphertext to where it is
// stored, "qsafe:v1:<table>:<column>:<row pk>", so a ciphertext copied to
// another row or column fails to decrypt. Everything fails closed: a bad tag,
// unknown version, malformed envelope or wrong location is an error, never
// partial plaintext.
package envelope

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const (
	// Version is the only envelope format version this code reads or writes.
	Version = 1
	// AADPrefix starts every AAD string.
	AADPrefix = "qsafe:v1:"
	// DEKBytes is the data key size (AES-256).
	DEKBytes   = 32
	nonceBytes = 12
	tagBytes   = 16
	// DefaultConcurrency bounds parallel DataKey calls in EncryptBatch.
	DefaultConcurrency = 8
)

var (
	// ErrMalformed: the stored value is not a well-formed envelope.
	ErrMalformed = errors.New("envelope: malformed")
	// ErrUnsupportedVersion: the envelope's "v" is not Version.
	ErrUnsupportedVersion = errors.New("envelope: unsupported version")
	// ErrWrongKEK: the envelope names a KEK other than the configured one.
	ErrWrongKEK = errors.New("envelope: wrapped with a different KEK")
	// ErrAuth: AES-GCM authentication failed (tampered value, wrong row,
	// column or key).
	ErrAuth = errors.New("envelope: authentication failed")
)

// DataKey is a fresh DEK from the KeyService. Plaintext must be zeroed by the
// caller after its single use.
type DataKey struct {
	Plaintext []byte
	Wrapped   string // e.g. "vault:v3:..."
	Version   int    // KEK version that wrapped it
}

// Rewrapped is a DEK re-encrypted under the latest KEK version.
type Rewrapped struct {
	Wrapped string
	Version int
}

// KeyService wraps and unwraps DEKs under the KEK and computes blind-index
// HMACs. openbao.Client implements it against OpenBao Transit;
// envelopetest.Fake implements it in memory for tests.
type KeyService interface {
	// KEKName is the Transit key name recorded in envelopes.
	KEKName() string
	// DataKey returns a new random 256-bit DEK and its wrapped form.
	DataKey(ctx context.Context) (DataKey, error)
	// UnwrapBatch unwraps DEKs in one round trip. The caller zeroes them.
	UnwrapBatch(ctx context.Context, wrapped []string) ([][]byte, error)
	// Rewrap re-encrypts wrapped DEKs under the latest KEK version without
	// exposing them.
	Rewrap(ctx context.Context, wrapped []string) ([]Rewrapped, error)
	// HMAC returns keyed HMACs of the inputs (blind index), in order.
	HMAC(ctx context.Context, inputs [][]byte) ([]string, error)
}

// Envelope is the stored JSON form. Field order matches the documented format.
type Envelope struct {
	V          int    `json:"v"`
	KEK        string `json:"kek"`
	KEKVersion int    `json:"kek_version"`
	WrappedDEK string `json:"wrapped_dek"`
	Nonce      string `json:"nonce"`
	CT         string `json:"ct"`
}

// Marshal returns the envelope's canonical JSON.
func (e *Envelope) Marshal() ([]byte, error) { return json.Marshal(e) }

var identRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// Ref names where a value lives; it becomes the AAD.
type Ref struct {
	Table, Column, PK string
}

// AAD returns "qsafe:v1:<table>:<column>:<pk>". Table and column are
// lower-case identifiers (no ':'), and the pk is last, so the string is
// unambiguous.
func (r Ref) AAD() ([]byte, error) {
	if !identRe.MatchString(r.Table) || !identRe.MatchString(r.Column) {
		return nil, fmt.Errorf("envelope: invalid table/column %q/%q", r.Table, r.Column)
	}
	if r.PK == "" {
		return nil, errors.New("envelope: empty row key")
	}
	return []byte(AADPrefix + r.Table + ":" + r.Column + ":" + r.PK), nil
}

func (r Ref) String() string { return r.Table + "." + r.Column + "[" + r.PK + "]" }

// Parse strictly decodes and validates an envelope.
func Parse(b []byte) (*Envelope, error) {
	var head struct {
		V *int `json:"v"`
	}
	if err := json.Unmarshal(b, &head); err != nil || head.V == nil {
		return nil, ErrMalformed
	}
	if *head.V != Version {
		return nil, fmt.Errorf("%w %d", ErrUnsupportedVersion, *head.V)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var e Envelope
	if err := dec.Decode(&e); err != nil {
		return nil, ErrMalformed
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrMalformed
	}
	if e.KEK == "" || e.KEKVersion < 1 || !strings.HasPrefix(e.WrappedDEK, wrappedPrefix(e.KEKVersion)) ||
		len(e.WrappedDEK) == len(wrappedPrefix(e.KEKVersion)) {
		return nil, ErrMalformed
	}
	if n, err := base64.StdEncoding.DecodeString(e.Nonce); err != nil || len(n) != nonceBytes {
		return nil, ErrMalformed
	}
	if ct, err := base64.StdEncoding.DecodeString(e.CT); err != nil || len(ct) < tagBytes {
		return nil, ErrMalformed
	}
	return &e, nil
}

// LooksLikeEnvelope reports whether b is a JSON object with the envelope's
// identifying fields. It tells legacy plaintext blobs apart from encrypted
// ones; a value that looks like an envelope must then open, or it is an error.
func LooksLikeEnvelope(b []byte) bool {
	t := bytes.TrimLeft(b[:min(len(b), 64)], " \t\r\n")
	if !bytes.HasPrefix(t, []byte("{")) {
		return false
	}
	var probe struct {
		V          *json.RawMessage `json:"v"`
		WrappedDEK *json.RawMessage `json:"wrapped_dek"`
		CT         *json.RawMessage `json:"ct"`
	}
	if json.Unmarshal(b, &probe) != nil {
		return false
	}
	return probe.V != nil && probe.WrappedDEK != nil && probe.CT != nil
}

func wrappedPrefix(v int) string { return "vault:v" + strconv.Itoa(v) + ":" }

// WrappedVersion extracts N from "vault:vN:...".
func WrappedVersion(w string) (int, error) {
	rest, ok := strings.CutPrefix(w, "vault:v")
	if !ok {
		return 0, ErrMalformed
	}
	num, _, ok := strings.Cut(rest, ":")
	v, err := strconv.Atoi(num)
	if !ok || err != nil || v < 1 {
		return 0, ErrMalformed
	}
	return v, nil
}

// Encryptor seals and opens values through a KeyService. It keeps no DEK
// cache: every Seal asks for a new DEK and every Open unwraps again.
type Encryptor struct {
	ks          KeyService
	concurrency int
}

// New returns an Encryptor over ks.
func New(ks KeyService) *Encryptor {
	return &Encryptor{ks: ks, concurrency: DefaultConcurrency}
}

// KEKName is the KEK recorded in new envelopes.
func (e *Encryptor) KEKName() string { return e.ks.KEKName() }

// KeyService returns the underlying key service.
func (e *Encryptor) KeyService() KeyService { return e.ks }

// Seal encrypts plaintext for ref with a fresh DEK.
func (e *Encryptor) Seal(ctx context.Context, ref Ref, plaintext []byte) (*Envelope, error) {
	aad, err := ref.AAD()
	if err != nil {
		return nil, err
	}
	dk, err := e.ks.DataKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("data key for %s: %w", ref, err)
	}
	return seal(dk, e.ks.KEKName(), aad, plaintext)
}

// Encrypt seals plaintext for (table, column, pk) and returns the envelope
// JSON to store. Use it for any new sensitive column (for example
// notification webhook URLs or SMTP passwords).
func (e *Encryptor) Encrypt(ctx context.Context, table, column, pk string, plaintext []byte) ([]byte, error) {
	env, err := e.Seal(ctx, Ref{table, column, pk}, plaintext)
	if err != nil {
		return nil, err
	}
	return env.Marshal()
}

// Decrypt opens an envelope stored at (table, column, pk).
func (e *Encryptor) Decrypt(ctx context.Context, table, column, pk string, stored []byte) ([]byte, error) {
	out, err := e.DecryptBatch(ctx, []Item{{Ref: Ref{table, column, pk}, Data: stored}})
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

// Item is one value for a batch call: plaintext for EncryptBatch, envelope
// JSON for DecryptBatch.
type Item struct {
	Ref
	Data []byte
}

// EncryptBatch seals each item with its own DEK, fetching DEKs with bounded
// concurrency. Results are envelope JSON in input order.
func (e *Encryptor) EncryptBatch(ctx context.Context, items []Item) ([][]byte, error) {
	out := make([][]byte, len(items))
	if len(items) == 0 {
		return out, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	next := make(chan int)
	workers := min(e.concurrency, len(items))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				env, err := e.Seal(ctx, items[i].Ref, items[i].Data)
				var b []byte
				if err == nil {
					b, err = env.Marshal()
				}
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					continue
				}
				out[i] = b
			}
		}()
	}
feed:
	for i := range items {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// DecryptBatch opens many envelopes with a single UnwrapBatch call (used by
// list endpoints: one Transit round trip per page). Any failure fails the
// whole batch and no plaintext is returned.
func (e *Encryptor) DecryptBatch(ctx context.Context, items []Item) ([][]byte, error) {
	if len(items) == 0 {
		return [][]byte{}, nil
	}
	envs := make([]*Envelope, len(items))
	aads := make([][]byte, len(items))
	wrapped := make([]string, len(items))
	for i, it := range items {
		aad, err := it.Ref.AAD()
		if err != nil {
			return nil, err
		}
		env, err := Parse(it.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", it.Ref, err)
		}
		if env.KEK != e.ks.KEKName() {
			return nil, fmt.Errorf("%s: %w %q", it.Ref, ErrWrongKEK, env.KEK)
		}
		envs[i], aads[i], wrapped[i] = env, aad, env.WrappedDEK
	}
	deks, err := e.ks.UnwrapBatch(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrap data keys: %w", err)
	}
	defer func() {
		for _, k := range deks {
			clear(k)
		}
	}()
	if len(deks) != len(items) {
		return nil, fmt.Errorf("unwrap data keys: got %d keys for %d values", len(deks), len(items))
	}
	out := make([][]byte, len(items))
	for i := range items {
		pt, err := open(envs[i], deks[i], aads[i])
		if err != nil {
			for j := range out[:i] {
				clear(out[j])
			}
			return nil, fmt.Errorf("%s: %w", items[i].Ref, err)
		}
		out[i] = pt
	}
	return out, nil
}

// Rewrap re-encrypts the wrapped DEK of each stored envelope under the latest
// KEK version. Nonce and ciphertext are left exactly as they were.
func (e *Encryptor) Rewrap(ctx context.Context, stored [][]byte) ([][]byte, error) {
	if len(stored) == 0 {
		return [][]byte{}, nil
	}
	envs := make([]*Envelope, len(stored))
	wrapped := make([]string, len(stored))
	for i, b := range stored {
		env, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		if env.KEK != e.ks.KEKName() {
			return nil, fmt.Errorf("item %d: %w %q", i, ErrWrongKEK, env.KEK)
		}
		envs[i], wrapped[i] = env, env.WrappedDEK
	}
	res, err := e.ks.Rewrap(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("rewrap data keys: %w", err)
	}
	if len(res) != len(stored) {
		return nil, fmt.Errorf("rewrap data keys: got %d results for %d values", len(res), len(stored))
	}
	out := make([][]byte, len(stored))
	for i, env := range envs {
		v, err := WrappedVersion(res[i].Wrapped)
		if err != nil || v != res[i].Version {
			return nil, fmt.Errorf("item %d: rewrap returned inconsistent key version", i)
		}
		env.WrappedDEK, env.KEKVersion = res[i].Wrapped, res[i].Version
		if out[i], err = env.Marshal(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// LatestKEKVersion learns the KEK's latest version by asking for a data key
// (the runtime policy cannot read key metadata); the DEK is zeroed unused.
func (e *Encryptor) LatestKEKVersion(ctx context.Context) (int, error) {
	dk, err := e.ks.DataKey(ctx)
	if err != nil {
		return 0, err
	}
	clear(dk.Plaintext)
	return dk.Version, nil
}

// BlindIndex returns HMACs for equality lookups on encrypted columns. domain
// separates columns (e.g. "assets.name:host") so equal values in different
// columns do not correlate; callers normalise values first.
func (e *Encryptor) BlindIndex(ctx context.Context, domain string, values ...string) ([]string, error) {
	if domain == "" || strings.Contains(domain, "\n") {
		return nil, errors.New("envelope: invalid blind index domain")
	}
	in := make([][]byte, len(values))
	for i, v := range values {
		in[i] = []byte("qsafe:bidx:v1:" + domain + "\n" + v)
	}
	if len(in) == 0 {
		return []string{}, nil
	}
	out, err := e.ks.HMAC(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("blind index: %w", err)
	}
	if len(out) != len(in) {
		return nil, fmt.Errorf("blind index: got %d results for %d values", len(out), len(in))
	}
	return out, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != DEKBytes {
		return nil, fmt.Errorf("envelope: data key is %d bytes, want %d", len(key), DEKBytes)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block) // 96-bit nonce, 128-bit tag
}

// seal encrypts with dk and zeroes dk.Plaintext whatever happens.
func seal(dk DataKey, kek string, aad, plaintext []byte) (*Envelope, error) {
	defer clear(dk.Plaintext)
	if v, err := WrappedVersion(dk.Wrapped); err != nil || v != dk.Version {
		return nil, errors.New("envelope: key service returned an inconsistent wrapped key")
	}
	gcm, err := newGCM(dk.Plaintext)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return &Envelope{V: Version, KEK: kek, KEKVersion: dk.Version, WrappedDEK: dk.Wrapped,
		Nonce: base64.StdEncoding.EncodeToString(nonce), CT: base64.StdEncoding.EncodeToString(ct)}, nil
}

// open decrypts env with dek (zeroed afterwards by the caller's batch).
func open(env *Envelope, dek, aad []byte) ([]byte, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, ErrMalformed
	}
	ct, err := base64.StdEncoding.DecodeString(env.CT)
	if err != nil {
		return nil, ErrMalformed
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
