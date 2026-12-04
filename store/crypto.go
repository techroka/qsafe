// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

// Field-level encryption helpers. With Store.Enc set, sensitive values are
// sealed with envelope encryption (OpenBao Transit) before they reach
// Postgres; with it nil, everything is stored as before. See
// docs/ARCHITECTURE.md "Encryption at rest" for the field inventory.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"qsafe/crypto/envelope"
)

// ErrEncryptionDisabled is returned when a row holds an encrypted value but
// the store has no Encryptor. Reads fail closed instead of skipping the row.
var ErrEncryptionDisabled = errors.New("store: row is encrypted but encryption is disabled (set QSAFE_ENCRYPTION_ENABLED=true and configure OpenBao)")

// EncryptedColumn is one column covered by envelope encryption: the value
// lives in Column (legacy plaintext) or Column+"_enc" (envelope).
type EncryptedColumn struct {
	Table, Column string
	JSON          bool // jsonb column (plaintext is its JSON text)
	BlindIndex    bool // has Column+"_bidx" (only assets.name)
}

// EncryptedColumns is the field inventory, in processing order.
var EncryptedColumns = []EncryptedColumn{
	{Table: "assets", Column: "name", BlindIndex: true},
	{Table: "owners", Column: "contact"},
	{Table: "scan_jobs", Column: "notes", JSON: true},
	{Table: "snapshots", Column: "cbom", JSON: true},
	{Table: "crypto_components", Column: "properties", JSON: true},
	{Table: "component_occurrences", Column: "location"},
	{Table: "component_occurrences", Column: "context"},
	{Table: "findings", Column: "path"},
	{Table: "findings", Column: "params", JSON: true},
	{Table: "findings", Column: "evidence"},
	{Table: "finding_triage", Column: "reason"},
	{Table: "finding_triage", Column: "assignee"},
	{Table: "finding_triage_events", Column: "detail", JSON: true},
}

// Blind-index domains: one per (column, kind) so equal names in different
// places do not share an HMAC.
const (
	bidxHost        = "assets.name:host"
	bidxApplication = "assets.name:application"
	bidxFindingKey  = "findings.finding_key"
)

// NormaliseHostname is applied before a host name is blind-indexed (and to
// host name lookups): trimmed, lower-case, without trailing dots. Host names
// are case-insensitive, so "Web-01" and "web-01." are the same host.
func NormaliseHostname(s string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), ".")
}

// assetIndexInput returns the blind-index domain and normalised value for an
// asset name. Application names are indexed exactly as given, which keeps
// their uniqueness the same as the legacy (organisation, kind, name) key.
func assetIndexInput(kind, name string) (string, string) {
	if kind == "host" {
		return bidxHost, NormaliseHostname(name)
	}
	return bidxApplication, name
}

// newUUID returns a random (version 4) UUID. Row ids are chosen before
// insert because the encryption AAD includes the row's primary key.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// field is one sensitive value ready to write: at most one of plain / enc is
// set; both nil means SQL NULL in both columns.
type field struct {
	plain any    // *string for text columns, []byte for jsonb
	enc   []byte // envelope JSON for the *_enc column
}

// Enc returns the value for the *_enc column (nil = NULL).
func (f *field) Enc() any {
	if f.enc == nil {
		return nil
	}
	return f.enc
}

// Plain returns the value for the legacy column (nil = NULL).
func (f *field) Plain() any {
	switch v := f.plain.(type) {
	case nil:
		return nil
	case *string:
		if v == nil {
			return nil
		}
	case []byte:
		if v == nil {
			return nil
		}
	}
	return f.plain
}

// sealer collects the sensitive values of one write and seals them together
// (DEKs fetched concurrently) before the database transaction starts.
type sealer struct {
	enc    *envelope.Encryptor
	items  []envelope.Item
	fields []*field
}

// text adds a text value; "" is stored as NULL (as before encryption).
func (s *sealer) text(table, column, pk, v string) *field {
	f := &field{}
	if v == "" {
		return f
	}
	f.plain = &v
	s.add(f, table, column, pk, []byte(v))
	return f
}

// textAlways adds a text value that is never NULL ("" is a value), for
// columns that are NOT NULL in the legacy schema.
func (s *sealer) textAlways(table, column, pk, v string) *field {
	f := &field{plain: &v}
	s.add(f, table, column, pk, []byte(v))
	return f
}

// json adds a jsonb value (its JSON text).
func (s *sealer) json(table, column, pk string, v []byte) *field {
	f := &field{plain: v}
	s.add(f, table, column, pk, v)
	return f
}

func (s *sealer) add(f *field, table, column, pk string, pt []byte) {
	if s.enc == nil {
		return
	}
	s.items = append(s.items, envelope.Item{Ref: envelope.Ref{Table: table, Column: column, PK: pk}, Data: pt})
	s.fields = append(s.fields, f)
}

// seal encrypts everything added; the plaintext columns become NULL.
func (s *sealer) seal(ctx context.Context) error {
	if s.enc == nil || len(s.items) == 0 {
		return nil
	}
	out, err := s.enc.EncryptBatch(ctx, s.items)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	for i, f := range s.fields {
		f.enc, f.plain = out[i], nil
	}
	return nil
}

// opener collects the encrypted values of one listing and opens them with a
// single batch unwrap (one Transit call per page).
type opener struct {
	enc   *envelope.Encryptor
	items []envelope.Item
	sets  []func([]byte) error
}

// text resolves a text field: env (if not NULL) is decrypted into *dst later;
// otherwise the legacy plaintext is used.
func (o *opener) text(table, column, pk string, legacy *string, env []byte, dst *string) {
	if env == nil {
		if legacy != nil {
			*dst = *legacy
		}
		return
	}
	o.add(table, column, pk, env, func(b []byte) error { *dst = string(b); return nil })
}

// raw resolves a jsonb field into dst as JSON bytes.
func (o *opener) raw(table, column, pk string, legacy []byte, env []byte, dst *[]byte) {
	if env == nil {
		*dst = legacy
		return
	}
	o.add(table, column, pk, env, func(b []byte) error { *dst = b; return nil })
}

func (o *opener) add(table, column, pk string, env []byte, set func([]byte) error) {
	o.items = append(o.items, envelope.Item{Ref: envelope.Ref{Table: table, Column: column, PK: pk}, Data: env})
	o.sets = append(o.sets, set)
}

// encrypted reports whether any value needed decryption.
func (o *opener) encrypted() bool { return len(o.items) > 0 }

func (o *opener) open(ctx context.Context) error {
	if len(o.items) == 0 {
		return nil
	}
	if o.enc == nil {
		return ErrEncryptionDisabled
	}
	out, err := o.enc.DecryptBatch(ctx, o.items)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	for i, set := range o.sets {
		if err := set(out[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) newSealer() *sealer { return &sealer{enc: s.Enc} }
func (s *Store) newOpener() *opener { return &opener{enc: s.Enc} }
