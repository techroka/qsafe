// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package blob

import (
	"context"
	"errors"
	"fmt"

	"qsafe/crypto/envelope"
)

// AAD location of raw payloads: "qsafe:v1:blob:raw:<object key>".
const (
	RawTable  = "blob"
	RawColumn = "raw"
)

// VersionedPutter is a Store that reports the KEK version of what it wrote.
type VersionedPutter interface {
	PutVersioned(ctx context.Context, key string, data []byte, contentType string) (uri string, kekVersion int, err error)
}

// Encrypted wraps a Store with envelope encryption: objects are sealed (one
// fresh DEK per object, AAD bound to the object key) before Put and opened
// on Get. Objects written before encryption was enabled are returned as
// they are; an object that is an envelope must open, or Get fails. Use
// GetRecorded when the object's KEK version is known, so a plaintext object
// in place of an encrypted one is refused.
type Encrypted struct {
	Inner Store
	Enc   *envelope.Encryptor
}

// NewEncrypted wraps inner.
func NewEncrypted(inner Store, enc *envelope.Encryptor) *Encrypted {
	return &Encrypted{Inner: inner, Enc: enc}
}

func (e *Encrypted) Kind() string { return e.Inner.Kind() + "+envelope" }

func (e *Encrypted) Put(ctx context.Context, key string, data []byte, contentType string) (string, error) {
	uri, _, err := e.PutVersioned(ctx, key, data, contentType)
	return uri, err
}

// PutVersioned seals data and stores the envelope JSON under key.
func (e *Encrypted) PutVersioned(ctx context.Context, key string, data []byte, contentType string) (string, int, error) {
	sealed, v, err := e.Seal(ctx, key, data)
	if err != nil {
		return "", 0, err
	}
	uri, err := e.Inner.Put(ctx, key, sealed, "application/json")
	return uri, v, err
}

// Seal returns the envelope JSON for data stored under key and its KEK version.
func (e *Encrypted) Seal(ctx context.Context, key string, data []byte) ([]byte, int, error) {
	env, err := e.Enc.Seal(ctx, envelope.Ref{Table: RawTable, Column: RawColumn, PK: key}, data)
	if err != nil {
		return nil, 0, fmt.Errorf("encrypt raw payload: %w", err)
	}
	b, err := env.Marshal()
	return b, env.KEKVersion, err
}

// ErrNotEnvelope is returned for an object recorded as encrypted that is not
// an envelope.
var ErrNotEnvelope = errors.New("raw payload is recorded as encrypted but is not an envelope")

func (e *Encrypted) Get(ctx context.Context, key string) ([]byte, error) {
	return e.GetRecorded(ctx, key, nil)
}

// GetRecorded is Get for an object whose KEK version was recorded
// (scan_jobs.raw_kek_version, nil: stored as plaintext). With a version
// recorded the object must be an envelope: anything else fails closed
// instead of being returned as legacy plaintext.
func (e *Encrypted) GetRecorded(ctx context.Context, key string, kekVersion *int) ([]byte, error) {
	data, err := e.Inner.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	if !envelope.LooksLikeEnvelope(data) {
		if kekVersion != nil {
			return nil, fmt.Errorf("%s (KEK version %d): %w", key, *kekVersion, ErrNotEnvelope)
		}
		return data, nil // legacy plaintext payload, see 'qsafe crypto encrypt-existing'
	}
	pt, err := e.Enc.Decrypt(ctx, RawTable, RawColumn, key, data)
	if err != nil {
		return nil, fmt.Errorf("decrypt raw payload %s: %w", key, err)
	}
	return pt, nil
}
