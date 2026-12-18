// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package cbomsheet

import (
	"bytes"
	"encoding/csv"
	"os"
	"strconv"
	"strings"
	"testing"

	"qsafe/job"
	"qsafe/normaliser"
)

func TestMapAlgorithm(t *testing.T) {
	cases := []struct {
		a               Algo
		ctx             Context
		prim, alg, size string
		purpose         string
		inMap           bool
	}{
		{Algo{Name: "AES-256-GCM", Primitive: "ae", ParamSet: "256"}, Context{Protocol: "TLS", Version: "1.3"}, PrimAE, "AES-GCM", "256", PurposeConfidentiality, true},
		{Algo{Name: "AES-128-CBC", Primitive: "block-cipher", ParamSet: "128"}, Context{}, PrimBlockCipher, "AES", "128", PurposeConfidentiality, true},
		{Algo{Name: "ECDH-P256", Primitive: "key-agree", Curve: "P-256", ParamSet: "256"}, Context{Protocol: "TLS"}, PrimAsymmetric, ecdhEE, "P-256", PurposeKeyExchange, true},
		{Algo{Name: "X25519", Primitive: "key-agree", Curve: "Curve25519"}, Context{Protocol: "SSH"}, PrimAsymmetric, ecdhEE, "X25519", PurposeKeyExchange, true},
		{Algo{Name: "DH-2048", Primitive: "key-agree", ParamSet: "2048"}, Context{}, PrimAsymmetric, dhEE, "2048", PurposeKeyExchange, true},
		{Algo{Name: "X25519MLKEM768", Primitive: "kem", ParamSet: "768"}, Context{Protocol: "TLS", Version: "1.3"}, PrimAsymmetric, "ML-KEM", "768", PurposeKeyExchange, true},
		{Algo{Name: "X25519Kyber768Draft00", Primitive: "kem", ParamSet: "768"}, Context{Protocol: "TLS", Version: "1.3"}, PrimAsymmetric, "Kyber", "768", PurposeKeyExchange, false},
		{Algo{Name: "ML-DSA-65", Primitive: "signature"}, Context{}, PrimSignature, "ML-DSA", "65", PurposeAuthentication, true},
		{Algo{Name: "SLH-DSA-SHAKE-128s", Primitive: "signature"}, Context{}, PrimSignature, "SLH-DSA-SHAKE", "128s", PurposeAuthentication, true},
		{Algo{Name: "FN-DSA-512", Primitive: "signature"}, Context{}, PrimSignature, "Falcon", "512", PurposeAuthentication, true},
		{Algo{Name: "RSASSA-PSS-SHA256", Primitive: "signature"}, Context{Role: RoleCertSignature}, PrimSignature, "RSA-PSS (RSA-Probabilistic Signature Scheme)", "", PurposeSignature, true},
		{Algo{Name: "RSA-SHA256", Primitive: "signature"}, Context{Role: RoleCertSignature}, PrimSignature, "RSA PKCS#1 v1.5", "", PurposeSignature, false},
		{Algo{Name: "RSA-2048", Primitive: "signature", ParamSet: "2048"}, Context{Role: RolePublicKey}, PrimSignature, "RSA", "2048", PurposeAuthentication, false},
		{Algo{Name: "RSA", Primitive: "pke"}, Context{Protocol: "TLS", Version: "1.2"}, PrimAsymmetric, "RSA PKCS#1 v1.5", "", PurposeKeyExchange, false},
		{Algo{Name: "ECDSA-P384", Primitive: "signature", Curve: "P-384"}, Context{Role: RolePublicKey}, PrimSignature, "Elliptic Curve Digital Signature Algorithm (ECDSA)", "P-384", PurposeAuthentication, true},
		{Algo{Name: "Ed25519", Primitive: "signature", ParamSet: "256"}, Context{}, PrimSignature, "EdDSA (Ed25519)", "256", PurposeAuthentication, false},
		{Algo{Name: "ChaCha20-Poly1305", Primitive: "ae", ParamSet: "256"}, Context{}, PrimAE, "ChaCha20-Poly1305", "256", PurposeConfidentiality, true},
		{Algo{Name: "HMAC-SHA256", Primitive: "mac"}, Context{Protocol: "SSH"}, PrimMAC, "HMAC", "256", PurposeIntegrity, true},
		{Algo{Name: "HMAC-SHA3256", Primitive: "mac"}, Context{Protocol: "SSH"}, PrimMAC, "HMAC", "256", PurposeIntegrity, true},
		{Algo{Name: "SHA-384", Primitive: "hash", ParamSet: "384"}, Context{Protocol: "TLS", Version: "1.3"}, PrimKDF, "Two Step HMAC-KDF-SHA", "384", PurposeKeyDerivation, true},
		{Algo{Name: "SHA-256", Primitive: "hash", ParamSet: "256"}, Context{Protocol: "TLS", Version: "1.2"}, PrimKDF, "TLS PRF (HMAC-SHA-256)", "256", PurposeKeyDerivation, false},
		{Algo{Name: "SHA-512", Primitive: "hash", ParamSet: "512"}, Context{}, PrimHash, "SHA2", "512", PurposeIntegrity, true},
		{Algo{Name: "SHA-256", Primitive: "hash", ParamSet: "256"}, Context{}, PrimHash, "SHA2", "256", PurposeIntegrity, false},
		{Algo{Name: "SHA3-256", Primitive: "hash", ParamSet: "256"}, Context{}, PrimHash, "SHA3", "256", PurposeIntegrity, true},
		{Algo{Name: "3DES", Primitive: "block-cipher", ParamSet: "168"}, Context{}, PrimBlockCipher, "3DES", "168", PurposeConfidentiality, false},
		{Algo{Name: "AES-256-GCM-SIV", Primitive: "ae", ParamSet: "256"}, Context{}, PrimAE, "AES-GCM-SIV", "256", PurposeConfidentiality, true},
		{Algo{Name: "AES-128-SIV", Primitive: "ae", ParamSet: "128"}, Context{}, PrimAE, "AES-SIV-CMAC", "128", PurposeConfidentiality, true},
		{Algo{Name: "ElGamal-2048", Primitive: "pke", ParamSet: "2048"}, Context{Role: RolePublicKey}, PrimAsymmetric, "ElGamal", "2048", PurposeKeyExchange, false},
		{Algo{Name: "EdDSA", Primitive: "signature"}, Context{}, PrimSignature, "EdDSA", "", PurposeAuthentication, false},
		{Algo{Name: "X25519-FrodoKEM-640-AES", Primitive: "kem", ParamSet: "640"}, Context{Protocol: "TLS"}, PrimAsymmetric, "FrodoKEM", "640", PurposeKeyExchange, true},
		{Algo{Name: "HQC-192", Primitive: "kem", ParamSet: "192"}, Context{}, PrimAsymmetric, "HQC", "192", PurposeKeyExchange, true},
		{Algo{Name: "XMSSMT", Primitive: "signature"}, Context{Role: RoleCertSignature}, PrimSignature, "XMSSMT", "", PurposeSignature, true},
		{Algo{Name: "SM2", Primitive: "signature", ParamSet: "256"}, Context{Role: RoleCertSignature}, PrimSignature, "ShangMi2 (SM2)", "256", PurposeSignature, true},
		{Algo{Name: "RSA-OAEP-3072", Primitive: "pke", ParamSet: "3072"}, Context{}, PrimAsymmetric, "RSA-OAEP", "3072", PurposeKeyExchange, true},
		{Algo{Name: "SM3", Primitive: "hash", ParamSet: "256"}, Context{}, PrimHash, "SM3", "256", PurposeIntegrity, true},
		{Algo{Name: "SHA-512/256", Primitive: "hash", ParamSet: "512/256"}, Context{}, PrimHash, "SHA2", "512/256", PurposeIntegrity, true},
		{Algo{Name: "PBKDF2-HMAC-SHA3256", Primitive: "kdf", ParamSet: "256"}, Context{}, PrimKDF, "PBDKF2-HMAC-SHA3", "256", PurposeKeyDerivation, true},
		{Algo{Name: "PBKDF2-HMAC-SHA1", Primitive: "kdf", ParamSet: "160"}, Context{}, PrimKDF, "PBDKF2-HMAC-SHA", "160", PurposeKeyDerivation, false},
		{Algo{Name: "HMAC-DRBG-SHA-256", Primitive: "drbg", ParamSet: "256"}, Context{}, PrimDRBG, "HMAC-SHA2-DRBG", "256", "", true},
		{Algo{Name: "mystery", Primitive: "unknown"}, Context{}, PrimNA, "mystery", "", "", false},
	}
	for _, c := range cases {
		m := MapAlgorithm(c.a, c.ctx)
		if m.Primitive != c.prim || m.Algorithm != c.alg || m.Size != c.size || m.Purpose != c.purpose || m.InMap != c.inMap {
			t.Errorf("%s: got %+v, want %s / %s / %s / %s / inMap=%v", c.a.Name, m, c.prim, c.alg, c.size, c.purpose, c.inMap)
		}
	}
}

// TestClassifiedNamesReachMap feeds classifier output to MapAlgorithm, so a renamed canonical name cannot fall off the map.
func TestClassifiedNamesReachMap(t *testing.T) {
	cases := []struct {
		raw, hint string
		bits      int
		prim, alg string
		size      string
		inMap     bool
	}{
		{"AES-256-GCM-SIV", normaliser.HintCipher, 0, PrimAE, "AES-GCM-SIV", "256", true},
		{"AES-256-SIV-CMAC", normaliser.HintCipher, 0, PrimAE, "AES-SIV-CMAC", "256", true},
		{"xchacha20-poly1305", normaliser.HintCipher, 0, PrimAE, "XChaCha20-Poly1305", "256", true},
		{"ChaCha20", normaliser.HintCipher, 0, PrimStream, "ChaCha20", "256", true},
		{"ElGamal", normaliser.HintPKE, 2048, PrimAsymmetric, "ElGamal", "2048", false},
		{"EdDSA", normaliser.HintSignature, 0, PrimSignature, "EdDSA", "", false},
		{"SM2", normaliser.HintSignature, 0, PrimSignature, "ShangMi2 (SM2)", "256", true},
		{"SM3", normaliser.HintHash, 0, PrimHash, "SM3", "256", true},
		{"hmac-sm3", normaliser.HintMAC, 0, PrimMAC, "HMAC", "256", true},
		{"SM4-CBC", normaliser.HintCipher, 0, PrimBlockCipher, "SM4", "128", false},
		{"LMS_SHA256_M32_H10", normaliser.HintSignature, 0, PrimSignature, "LMS", "", true},
		{"ssh-xmss@openssh.com", normaliser.HintSignature, 0, PrimSignature, "XMSS", "", true},
		{"XMSS^MT", normaliser.HintSignature, 0, PrimSignature, "XMSSMT", "", true},
		{"RSAES-OAEP", normaliser.HintPKE, 2048, PrimAsymmetric, "RSA-OAEP", "2048", true},
		{"RSA-KEM", normaliser.HintPKE, 2048, PrimAsymmetric, "RSA-KEM", "2048", true},
		{"ECIES P-384", normaliser.HintPKE, 0, PrimAsymmetric, "ECIES-KEM", "P-384", true},
		{"frodo976shake", normaliser.HintKeyAgree, 0, PrimAsymmetric, "FrodoKEM", "976", true},
		{"efrodokem640aes", normaliser.HintKeyAgree, 0, PrimAsymmetric, "eFrodoKEM", "640", true},
		{"hqc256", normaliser.HintKeyAgree, 0, PrimAsymmetric, "HQC", "256", true},
		{"mceliece348864", normaliser.HintKeyAgree, 0, PrimAsymmetric, "mcelience", "348864", true},
		{"ntruhps4096821", normaliser.HintKeyAgree, 0, PrimAsymmetric, "NTRUHPS", "4096-821", true},
		{"ntruhrss701", normaliser.HintKeyAgree, 0, PrimAsymmetric, "NTRUHRSS", "701", true},
		{"SHA-512/224", normaliser.HintHash, 0, PrimHash, "SHA2", "512/224", true},
		{"KMAC128", normaliser.HintMAC, 0, PrimMAC, "KMAC", "128", true},
		{"PBKDF2WithHmacSHA512", normaliser.HintNone, 0, PrimKDF, "PBDKF2-HMAC-SHA", "512", true},
		{"scram-sha-256", normaliser.HintHash, 0, PrimKDF, "PBDKF2-HMAC-SHA", "256", true},
		{"HKDF-SHA256", normaliser.HintNone, 0, PrimKDF, "Two Step HMAC-KDF-SHA", "256", true},
		{"HKDF-SHA3-384", normaliser.HintNone, 0, PrimKDF, "Two Step HMAC-KDF-SHA3", "384", true},
		{"argon2id", normaliser.HintNone, 0, PrimKDF, "Argon", "Argon2id", true},
		{"bcrypt", normaliser.HintNone, 0, PrimKDF, "bcrypt", "", true},
		{"scrypt", normaliser.HintNone, 0, PrimKDF, "scrypt", "", true},
		{"CTR_DRBG AES-128", normaliser.HintNone, 0, PrimDRBG, "AES-CTR-DRBG", "128", true},
		{"HMAC_DRBG SHA-384", normaliser.HintNone, 0, PrimDRBG, "HMAC-SHA2-DRBG", "384", true},
		{"Hash_DRBG SHA-512", normaliser.HintNone, 0, PrimDRBG, "SHA2-DRBG", "512", true},
	}
	for _, c := range cases {
		cl := normaliser.Classify(c.raw, c.hint, c.bits)
		m := MapAlgorithm(Algo{Name: cl.Canonical, Primitive: cl.Primitive, ParamSet: cl.ParamSet, Curve: cl.Curve}, Context{})
		if m.Primitive != c.prim || m.Algorithm != c.alg || m.Size != c.size || m.InMap != c.inMap {
			t.Errorf("%s (%s): got %+v, want %s / %s / %s / inMap=%v", c.raw, cl.Canonical, m, c.prim, c.alg, c.size, c.inMap)
		}
	}
}

func testsslBOM(t *testing.T) *normaliser.BOM {
	t.Helper()
	data, err := os.ReadFile("../../testdata/testssl/app.example.test_443.json")
	if err != nil {
		t.Fatal(err)
	}
	j := &job.ScanJob{
		Schema: job.SchemaVersion,
		Asset:  job.AssetContext{Hostname: "scanner", Application: "portal"},
		ToolOutputs: []job.ToolOutput{
			{Tool: job.ToolTestSSL, Format: job.FormatJSON, Status: job.ToolOK, Data: data},
		},
	}
	b, _, err := normaliser.FromJob(j)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRowsFromTestSSL(t *testing.T) {
	assets := map[string]Asset{"portal": {No: "1.4", Name: "SISTEM PORTAL", Component: "Web Application", Version: "2", SubComponent: "Login", Library: "OpenSSL", LibraryVer: "3.x", ExternalShare: "Ya"}}
	rows := Rows([]*normaliser.BOM{testsslBOM(t)}, assets)
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	var sawAEAD, sawCertKey bool
	for i, r := range rows {
		if r.No != "1.4."+strconv.Itoa(i+1) {
			t.Errorf("row %d numbered %q", i, r.No)
		}
		if r.AssetName != "SISTEM PORTAL" || r.Component != "Web Application" || r.SubComponent != "Login" || r.External != "Ya" {
			t.Errorf("asset columns not applied: %+v", r)
		}
		if r.Library != "OpenSSL" || r.LibraryVersion != "3.x" {
			t.Errorf("library override not applied: %+v", r)
		}
		if r.Size == NA && (r.Algorithm == ecdhEE || r.Algorithm == "RSA") {
			t.Errorf("size-less duplicate kept: %+v", r)
		}
		if r.Algorithm == "ML-KEM" && strings.Contains(r.ProtocolVersion, "1.2") {
			t.Errorf("ML-KEM listed for TLS 1.2: %+v", r)
		}
		if r.Protocol == "TLS" && r.Algorithm == "AES-GCM" && r.Size == "256" {
			sawAEAD = true
			if r.Primitive != PrimAE || r.Purpose != PurposeConfidentiality || r.DataCategory != DataInTransit {
				t.Errorf("AES-256-GCM row: %+v", r)
			}
		}
		if r.Validity != NA && r.Algorithm == "RSA" {
			sawCertKey = true
			if r.ValidAfter2030 != "Tidak" || !strings.Contains(r.Validity, " - ") {
				t.Errorf("certificate validity: %+v", r)
			}
		}
	}
	if !sawAEAD || !sawCertKey {
		t.Errorf("missing rows: aead=%v certKey=%v", sawAEAD, sawCertKey)
	}
}

func TestWriteCSV(t *testing.T) {
	var buf bytes.Buffer
	rows := []Row{
		{No: "1.1.1", AssetName: "SISTEM X", Primitive: PrimAE, Algorithm: "AES-GCM", Note: "a, b"},
		{No: "1.1.2", AssetName: "=HYPERLINK(\"http://x\")", Algorithm: "@SUM(A1)", Note: "-1+1"},
	}
	if err := WriteCSV(&buf, rows); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("\xEF\xBB\xBF")) {
		t.Fatal("missing UTF-8 BOM")
	}
	recs, err := csv.NewReader(bytes.NewReader(buf.Bytes()[3:])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 4 || len(recs[0]) != len(Headers) || recs[1][0] != "Sistem / Aplikasi" || recs[2][0] != "1.1.1" || recs[2][len(Headers)-1] != "a, b" {
		t.Fatalf("unexpected CSV: %q", recs)
	}
	if r := recs[3]; r[1] != `'=HYPERLINK("http://x")` || r[6] != "'@SUM(A1)" || r[len(Headers)-1] != "'-1+1" {
		t.Fatalf("formula not defused: %q", r)
	}
}

func TestCertificateAfter2030(t *testing.T) {
	cp := &normaliser.CertificateProperties{NotValidBefore: "2025-06-01T00:00:00Z", NotValidAfter: "2031-01-01T00:00:00Z"}
	if span, after := certValidity(cp); after != "Ya" || span != "01/06/2025 - 01/01/2031" {
		t.Fatalf("got %q %q", span, after)
	}
	cp.NotValidAfter = "2030-12-31T23:59:59Z"
	if _, after := certValidity(cp); after != "Tidak" {
		t.Fatalf("got %q", after)
	}
}

func TestAssetOrder(t *testing.T) {
	if !lessNo("1.2", "1.10", "a", "b") || lessNo("1.10", "1.2", "a", "b") || !lessNo("1.1", "", "a", "b") {
		t.Fatal("numbering order")
	}
}

func TestAutoNumberSkipsTaken(t *testing.T) {
	named := func(n string) *normaliser.BOM {
		b := testsslBOM(t)
		b.Metadata = &normaliser.Metadata{Component: &normaliser.Component{Name: n}}
		return b
	}
	rows := Rows([]*normaliser.BOM{named("a"), named("b")}, map[string]Asset{"a": {No: "1.1"}})
	prefix := map[string]string{}
	for _, r := range rows {
		p := r.No[:strings.LastIndexByte(r.No, '.')]
		if q, ok := prefix[p]; ok && q != r.AssetName {
			t.Fatalf("prefix %s shared by %s and %s", p, q, r.AssetName)
		}
		prefix[p] = r.AssetName
	}
	if prefix["1.2"] != "b" {
		t.Fatalf("got %v", prefix)
	}
}
