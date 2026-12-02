// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package guard is the single choke point that keeps private key material out
// of anything QSafe collects, stores or transmits.
//
// HARD RULE: QSafe never reads or sends private key contents. Collectors are
// written to avoid opening private key files at all; this package is the
// defence-in-depth layer that every collector output, every tool output and
// the final serialised job pass through. Any string that looks like private
// key material is replaced wholesale by Redacted, and CheckBytes lets callers
// fail closed (refuse to send/store) if anything slipped through.
package guard

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"qsafe/job"
)

// Redacted replaces any value that matched a private-key pattern.
const Redacted = "[REDACTED:private-key-material]"

// ErrPrivateKeyMaterial is returned by Check/CheckBytes on a match.
var ErrPrivateKeyMaterial = errors.New("private key material detected")

// Match describes one detection.
type Match struct {
	Kind string
}

var textPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	// PEM / RFC 7468 and SSH2 (RFC 4716 style) private key armour, any flavour:
	// PRIVATE KEY, RSA/EC/DSA/OPENSSH/ENCRYPTED PRIVATE KEY, PGP PRIVATE KEY BLOCK...
	{"pem-private-key", regexp.MustCompile(`(?i)-{4,5}\s?(BEGIN|END)\s[A-Z0-9 ]*PRIVATE\s+KEY[A-Z ]*-{4,5}`)},
	{"putty-private-key", regexp.MustCompile(`(?i)PuTTY-User-Key-File-\d+\s*:`)},
	{"putty-private-key", regexp.MustCompile(`(?i)\bPrivate-(Lines|MAC|Hash)\s*:`)},
	// WireGuard (and similar INI style) secrets.
	{"wireguard-private-key", regexp.MustCompile(`(?im)^\s*(PrivateKey|PresharedKey)\s*=\s*\S+`)},
	// Generic "private_key = <base64>" assignments.
	{"assigned-private-key", regexp.MustCompile(`(?i)\b(private[_-]?key|preshared[_-]?key)["']?\s*[:=]\s*["']?[A-Za-z0-9+/_-]{16,}`)},
	// base64("openssh-key-v1\0") - the body of an OpenSSH private key.
	{"openssh-private-key", regexp.MustCompile(`b3BlbnNzaC1rZXktdjE`)},
	{"openssh-private-key", regexp.MustCompile(`openssh-key-v1\x00`)},
	// Well known base64 prefixes of DER private keys (PKCS#1 RSA, PKCS#8 RSA,
	// PKCS#8 Ed25519/X25519, SEC1 EC P-256/P-384/P-521, encrypted PKCS#8).
	{"der-private-key-b64", regexp.MustCompile(`MII[A-Za-z0-9+/]{2}[QgwA]IBAA[KJ][CBQ]|MII[A-Za-z0-9+/]{2}[QgwA]IBADAN|MC4CAQAwBQYDK2V[uwx]|MHcCAQEEI|MIGkAgEBBDA|MIHcAgEBBEI|MIG2AgEAMBAG|MIGHAgEAMBMG|BgkqhkiG9w0BBQ0w`)},
}

var (
	b64Run = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
	hexRun = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}){32,}\b`)
)

// Scan returns every detection in s (deduplicated by kind).
func Scan(s string) []Match {
	if s == "" {
		return nil
	}
	seen := map[string]bool{}
	add := func(k string) { seen[k] = true }
	for _, p := range textPatterns {
		if p.re.MatchString(s) {
			add(p.kind)
		}
	}
	if derLooksPrivate([]byte(s), true) {
		add("der-private-key-raw")
	}
	for _, run := range b64Run.FindAllString(s, -1) {
		if b := decodeB64Prefix(run); b != nil && derLooksPrivate(b, false) {
			add("der-private-key-b64")
		}
	}
	for _, run := range hexRun.FindAllString(s, -1) {
		n := len(run)
		if n > 128 {
			n = 128
		}
		if b, err := hex.DecodeString(run[:n]); err == nil && derLooksPrivate(b, false) {
			add("der-private-key-hex")
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]Match, 0, len(seen))
	for k := range seen {
		out = append(out, Match{Kind: k})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// Check returns an error wrapping ErrPrivateKeyMaterial if s matches.
func Check(s string) error {
	if m := Scan(s); len(m) > 0 {
		kinds := make([]string, len(m))
		for i := range m {
			kinds[i] = m[i].Kind
		}
		return fmt.Errorf("%w (%s)", ErrPrivateKeyMaterial, strings.Join(kinds, ","))
	}
	return nil
}

// CheckBytes is Check for raw payloads (e.g. the serialised job).
func CheckBytes(b []byte) error { return Check(string(b)) }

// Redact returns Redacted (and true) if s contains private key material.
func Redact(s string) (string, bool) {
	if len(Scan(s)) > 0 {
		return Redacted, true
	}
	return s, false
}

// SanitizeFinding redacts every field of f that matches. It returns the
// number of redacted fields.
func SanitizeFinding(f job.Finding) (job.Finding, int) {
	n := 0
	red := func(s string) string {
		r, hit := Redact(s)
		if hit {
			n++
		}
		return r
	}
	f.Type = red(f.Type)
	f.Collector = red(f.Collector)
	f.Path = red(f.Path)
	f.Algorithm = red(f.Algorithm)
	f.Evidence = red(f.Evidence)
	if len(f.Params) > 0 {
		p := make(map[string]string, len(f.Params))
		for k, v := range f.Params {
			if _, hit := Redact(k); hit {
				n++
				continue
			}
			p[k] = red(v)
		}
		f.Params = p
	}
	return f, n
}

// secretMaterialTypes are CycloneDX relatedCryptoMaterial types whose "value"
// must never be carried, whatever it looks like.
var secretMaterialTypes = map[string]bool{
	"private-key": true, "secret-key": true, "shared-secret": true, "password": true,
	"credential": true, "token": true, "seed": true, "key": true,
}

// SanitizeJSON walks a JSON document and redacts every string value that
// matches, drops keys that match, and removes "value" from objects describing
// secret crypto material. Non-JSON input is treated as one string.
func SanitizeJSON(raw []byte) ([]byte, int) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw, 0
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		s, hit := Redact(string(raw))
		if !hit {
			b, _ := json.Marshal(string(raw))
			return b, 0
		}
		b, _ := json.Marshal(s)
		return b, 1
	}
	n := 0
	v = walk(v, &n)
	if n == 0 {
		return raw, 0
	}
	out, err := json.Marshal(v)
	if err != nil {
		b, _ := json.Marshal(Redacted)
		return b, n
	}
	return out, n
}

func walk(v any, n *int) any {
	switch t := v.(type) {
	case string:
		r, hit := Redact(t)
		if hit {
			*n++
		}
		return r
	case []any:
		for i := range t {
			t[i] = walk(t[i], n)
		}
		return t
	case map[string]any:
		if typ, ok := t["type"].(string); ok && secretMaterialTypes[strings.ToLower(typ)] {
			if _, has := t["value"]; has {
				delete(t, "value")
				*n++
			}
		}
		for k, val := range t {
			if _, hit := Redact(k); hit {
				delete(t, k)
				*n++
				continue
			}
			t[k] = walk(val, n)
		}
		return t
	default:
		return v
	}
}

// SanitizeJob runs every finding and tool output through the guard and
// returns the number of redactions made.
func SanitizeJob(j *job.ScanJob) int {
	total := 0
	for i := range j.Findings {
		f, n := SanitizeFinding(j.Findings[i])
		j.Findings[i] = f
		total += n
	}
	for i := range j.ToolOutputs {
		to := &j.ToolOutputs[i]
		if len(to.Data) > 0 {
			d, n := SanitizeJSON(to.Data)
			to.Data = d
			total += n
		}
		var hit bool
		to.Note, hit = Redact(to.Note)
		if hit {
			total++
		}
		to.Location, hit = Redact(to.Location)
		if hit {
			total++
		}
	}
	for i := range j.Notes {
		var hit bool
		j.Notes[i], hit = Redact(j.Notes[i])
		if hit {
			total++
		}
	}
	var hit bool
	j.ScanRoot, hit = Redact(j.ScanRoot)
	if hit {
		total++
	}
	return total
}

func decodeB64Prefix(run string) []byte {
	run = strings.TrimRight(run, "=")
	if len(run) > 96 {
		run = run[:96]
	}
	run = run[:len(run)/4*4]
	b, err := base64.RawStdEncoding.DecodeString(run)
	if err != nil {
		return nil
	}
	return b
}

var (
	oidPBES2      = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d}
	oidPKCS12PBE  = []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01}
	oidPKCS7Data  = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	opensshMagic  = []byte("openssh-key-v1\x00")
	sequenceStart = byte(0x30)
)

// derLooksPrivate reports whether b starts with (or, if anywhere is set,
// contains) the DER encoding of a private key container: PKCS#1/PKCS#8/SEC1
// (SEQUENCE then INTEGER 0/1), encrypted PKCS#8, PKCS#12, or an OpenSSH key.
func derLooksPrivate(b []byte, anywhere bool) bool {
	if bytes.Contains(b, opensshMagic) {
		return true
	}
	if !anywhere {
		return derAt(b)
	}
	for i := 0; i+8 < len(b); i++ {
		if b[i] == sequenceStart && derAt(b[i:]) {
			return true
		}
	}
	return false
}

func derAt(b []byte) bool {
	if len(b) < 8 || b[0] != sequenceStart {
		return false
	}
	hl := 0
	switch {
	case b[1] < 0x80:
		hl = 2
	case b[1] == 0x81:
		hl = 3
	case b[1] == 0x82:
		hl = 4
	case b[1] == 0x83:
		hl = 5
	default:
		return false
	}
	if len(b) < hl+4 {
		return false
	}
	rest := b[hl:]
	// SEQUENCE { INTEGER 0|1, ... } => PKCS#1 / PKCS#8 / SEC1 / DSA private key.
	if rest[0] == 0x02 && rest[1] == 0x01 && (rest[2] == 0x00 || rest[2] == 0x01) {
		next := rest[3]
		// INTEGER (PKCS#1 n / DSA p), SEQUENCE (PKCS#8 algid), OCTET STRING (SEC1 key)
		if next == 0x02 || next == 0x30 || next == 0x04 {
			return true
		}
	}
	// PKCS#12 PFX: SEQUENCE { INTEGER 3, ContentInfo{ pkcs7-data ... } }
	if rest[0] == 0x02 && rest[1] == 0x01 && rest[2] == 0x03 && bytes.Contains(firstN(rest, 24), oidPKCS7Data) {
		return true
	}
	// Encrypted PKCS#8: SEQUENCE { SEQUENCE { OID pbes2 | pkcs12-pbe ... } ... }
	head := firstN(rest, 24)
	if rest[0] == 0x30 && (bytes.Contains(head, oidPBES2) || bytes.Contains(head, oidPKCS12PBE)) {
		return true
	}
	return false
}

func firstN(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

// LooksLikePKCS12Header is exported for the keystore collector's magic check.
func LooksLikePKCS12Header(b []byte) bool {
	if len(b) < 8 || b[0] != sequenceStart {
		return false
	}
	hl := 0
	switch {
	case b[1] < 0x80:
		hl = 2
	case b[1] == 0x81:
		hl = 3
	case b[1] == 0x82:
		hl = 4
	case b[1] == 0x83:
		hl = 5
	case b[1] == 0x80: // BER indefinite length (Java keytool output)
		hl = 2
	default:
		return false
	}
	rest := b[hl:]
	return len(rest) >= 3 && rest[0] == 0x02 && rest[1] == 0x01 && rest[2] == 0x03
}
