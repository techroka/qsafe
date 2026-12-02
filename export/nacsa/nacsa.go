// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package nacsa is a PLACEHOLDER for a future export to the NACSA (Malaysia
// National Cyber Security Agency) cryptographic inventory reporting format.
//
// The real NACSA form/schema has NOT been obtained. Every field below is a
// guess marked TODO and must be replaced once NACSA's published form is
// available.
//
// Anything exported from here is a self-assessment aid only: unofficial, not a
// NACSA form, submission or certification, and not affiliated with or
// endorsed by NACSA. Users must verify it before submitting anything to NACSA.
package nacsa

import _ "embed"

// SchemaJSON is the placeholder JSON schema (schema.json).
//
//go:embed schema.json
var SchemaJSON []byte

// Report is a placeholder report envelope. TODO: replace with the fields of NACSA's published form.
type Report struct {
	FormVersion  string  `json:"form_version"`  // TODO: NACSA form version identifier
	Organisation string  `json:"organisation"`  // TODO: confirm required identifiers (e.g. registration number)
	SectorCode   string  `json:"sector_code"`   // TODO: confirm sector taxonomy
	ContactEmail string  `json:"contact_email"` // TODO: confirm contact fields
	ReportedAt   string  `json:"reported_at"`   // TODO: confirm date format
	Entries      []Entry `json:"entries"`
}

// Entry is one cryptographic asset line. TODO: confirm columns.
type Entry struct {
	System          string `json:"system"`             // TODO
	Owner           string `json:"owner"`              // TODO
	Algorithm       string `json:"algorithm"`          // TODO
	KeySizeOrParams string `json:"key_size_or_params"` // TODO
	Usage           string `json:"usage"`              // TODO (e.g. TLS, SSH, VPN, data-at-rest)
	QuantumRisk     string `json:"quantum_risk"`       // TODO: map QSafe classes to NACSA's published categories
	MigrationPlan   string `json:"migration_plan"`     // TODO
}
