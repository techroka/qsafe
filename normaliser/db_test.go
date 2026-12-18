// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import (
	"strings"
	"testing"

	"qsafe/job"
)

func dbFinding(typ string, params map[string]string) job.Finding {
	params["engine"] = "postgresql"
	return job.Finding{Type: typ, Collector: "db", Path: "postgres://db.example.test:5432", Params: params}
}

func componentsByName(t *testing.T, fs ...job.Finding) map[string]Component {
	t.Helper()
	b := NewBuilder(job.AssetContext{Hostname: "db-01"})
	b.AddFindings(fs)
	out := map[string]Component{}
	for _, c := range b.BOM().Components {
		out[c.Name] = c
	}
	return out
}

func TestDatabaseTLSFindingsBecomeComponents(t *testing.T) {
	got := componentsByName(t,
		dbFinding("db-tls", map[string]string{"tls": "on", "protocol": "1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "group": "X25519"}),
		dbFinding("db-tls-certificate", map[string]string{"subject": "CN=db.example.test", "issuer": "CN=db.example.test", "not_before": "2026-01-01T00:00:00Z",
			"not_after": "2027-01-01T00:00:00Z", "serial": "ABC", "fingerprint": strings.Repeat("ab", 32), "signature_algorithm": "SHA256-RSA",
			"key_algorithm": "RSA", "bits": "2048"}),
		dbFinding("db-tls-config", map[string]string{"ssl": "on", "min_protocol": "TLSv1.2", "ciphers": "HIGH:MEDIUM:+3DES:!aNULL", "groups": "prime256v1"}),
		dbFinding("db-password-hash", map[string]string{"algorithm": "scram-sha-256"}),
	)
	want := map[string]string{
		"TLS 1.3":       RiskVulnerable, // X25519 key exchange
		"X25519":        RiskVulnerable,
		"AES-256-GCM":   RiskResistant,
		"ECDH-P256":     RiskVulnerable,
		"SCRAM-SHA-256": RiskWeakened,
		"RSA-SHA256":    RiskVulnerable,
	}
	for name, risk := range want {
		c, ok := got[name]
		if !ok {
			t.Errorf("missing component %s; have %v", name, keys(got))
			continue
		}
		if r := c.Prop(PropQuantumRisk); r != risk {
			t.Errorf("%s: risk %s, want %s", name, r, risk)
		}
	}
	if _, ok := got["CN=db.example.test"]; !ok {
		t.Errorf("no certificate component; have %v", keys(got))
	}
	if _, ok := got["PostgreSQL TLS settings"]; !ok {
		t.Errorf("no settings component; have %v", keys(got))
	}
}

func TestDatabaseWithoutTLSIsReported(t *testing.T) {
	got := componentsByName(t, dbFinding("db-tls", map[string]string{"tls": "refused"}))
	if _, ok := got["PostgreSQL without TLS"]; !ok {
		t.Fatalf("no component for a server without TLS; have %v", keys(got))
	}
}

func TestDatabaseHybridKeyExchangeAndMD5(t *testing.T) {
	got := componentsByName(t,
		dbFinding("db-tls", map[string]string{"tls": "on", "protocol": "1.3", "cipher_suite": "TLS_AES_128_GCM_SHA256", "group": "X25519MLKEM768"}),
		dbFinding("db-password-hash", map[string]string{"algorithm": "md5"}))
	if r := got["X25519MLKEM768"].Prop(PropQuantumRisk); r != RiskPQCHybrid {
		t.Errorf("hybrid group: %s", r)
	}
	if c := got["MD5"]; c.Prop(PropQuantumRisk) == "" || c.Prop(PropClassicalStatus) != ClassicalBroken {
		t.Errorf("md5 password hashing: risk %q classical %q", c.Prop(PropQuantumRisk), c.Prop(PropClassicalStatus))
	}
}

func keys(m map[string]Component) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
