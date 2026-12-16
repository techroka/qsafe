// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

// Stable finding identity. findings / vulnerabilities rows are per snapshot;
// finding_key identifies "the same finding" across scans of one asset so
// triage state and "is this new?" survive a rescan. See docs/ARCHITECTURE.md
// "Triage".

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"qsafe/job"
)

// Finding key schemes (the prefix of findings.finding_key).
const (
	keySchemeSHA256 = "sha256:" // encryption at rest off
	keySchemeHMAC   = "hmac:"   // encryption at rest on: OpenBao Transit HMAC (blind index)
)

// identityParams are the finding params that tell findings in one file
// apart. Line numbers and the algorithms/proposals params are left out on
// purpose: they change when a file is edited. (The Algorithm field itself is
// part of the identity; for config directives it is the configured list.)
var identityParams = []string{"directive", "connection", "kind", "role", "referenced_path", "host_key_path"}

// normalisePath trims and cleans a path so "/etc/ssh//sshd_config" and
// "/etc/ssh/sshd_config " are the same finding.
func normalisePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

// findingIdentity is the canonical identity string of an agent finding.
func findingIdentity(typ, collector, algorithm, p string, params map[string]string) string {
	parts := []string{"finding/v1", typ, collector, strings.ToLower(strings.TrimSpace(algorithm)), normalisePath(p)}
	for _, k := range identityParams {
		parts = append(parts, k+"="+strings.TrimSpace(params[k]))
	}
	return strings.Join(parts, "\x1f")
}

// storedFindingIdentity is findingIdentity of a findings row, from its
// (decrypted) path and params JSON.
func storedFindingIdentity(typ, collector, algorithm, p string, paramsJSON []byte) string {
	var pm map[string]string
	_ = json.Unmarshal(paramsJSON, &pm) // ingest always writes a JSON object
	return findingIdentity(typ, collector, algorithm, p, pm)
}

// vulnIdentity is the canonical identity string of a Grype vulnerability.
func vulnIdentity(vulnID, pkg, ref string) string {
	return strings.Join([]string{"vulnerability/v1", strings.TrimSpace(vulnID), strings.TrimSpace(pkg), strings.TrimSpace(ref)}, "\x1f")
}

// findingKeys turns canonical identities into finding keys: SHA-256 with
// encryption off, a Transit HMAC with it on (one call for all values). A
// plain hash of a path is guessable from a list of common paths, so with
// encrypted paths the key must be keyed too.
func (s *Store) findingKeys(ctx context.Context, identities []string) ([]string, error) {
	return s.keysFor(ctx, s.keyScheme(), identities)
}

// keysFor computes finding keys under the given scheme; keySchemeHMAC needs
// the Encryptor.
func (s *Store) keysFor(ctx context.Context, scheme string, identities []string) ([]string, error) {
	out := make([]string, len(identities))
	if len(identities) == 0 {
		return out, nil
	}
	switch scheme {
	case keySchemeSHA256:
		for i, id := range identities {
			sum := sha256.Sum256([]byte(id))
			out[i] = keySchemeSHA256 + hex.EncodeToString(sum[:])
		}
		return out, nil
	case keySchemeHMAC:
		if s.Enc == nil {
			return nil, ErrEncryptionDisabled
		}
		h, err := s.Enc.BlindIndex(ctx, bidxFindingKey, identities...)
		if err != nil {
			return nil, err
		}
		for i := range h {
			out[i] = keySchemeHMAC + h[i]
		}
		return out, nil
	}
	return nil, fmt.Errorf("store: unknown finding key scheme %q", scheme)
}

// keyScheme is the scheme prefix new keys get with the current settings.
func (s *Store) keyScheme() string {
	if s.Enc == nil {
		return keySchemeSHA256
	}
	return keySchemeHMAC
}

// FindingKey returns the stable key of one job finding with the store's
// current settings (exported for tests and tools).
func (s *Store) FindingKey(ctx context.Context, f job.Finding) (string, error) {
	k, err := s.findingKeys(ctx, []string{findingIdentity(f.Type, f.Collector, f.Algorithm, f.Path, f.Params)})
	if err != nil {
		return "", err
	}
	return k[0], nil
}
