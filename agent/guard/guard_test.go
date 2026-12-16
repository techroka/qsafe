// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package guard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"qsafe/internal/testkeys"
	"qsafe/job"
)

func keys(t *testing.T) *testkeys.Set {
	t.Helper()
	s, err := testkeys.New()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func body(p string) string { // PEM body only (no armour lines)
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(p), "\n") {
		if !strings.HasPrefix(l, "-----") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

func TestGuardRejectsEveryPattern(t *testing.T) {
	k := keys(t)
	rsaDER := x509.MarshalPKCS1PrivateKey(k.RSA)
	ecDER, _ := x509.MarshalECPrivateKey(k.EC)
	edDER, _ := x509.MarshalPKCS8PrivateKey(k.Ed)
	cases := map[string]string{
		"pem rsa pkcs1":        k.RSAPKCS1PEM,
		"pem ec sec1":          k.ECSEC1PEM,
		"pem pkcs8 ed25519":    k.EdPKCS8PEM,
		"pem pkcs8 rsa":        k.RSAPKCS8PEM,
		"pem openssh":          k.OpenSSHPEM,
		"pem encrypted pkcs8":  k.EncryptedPKCS8PEM,
		"pem dsa":              k.DSAPEM,
		"pem marker only":      "-----BEGIN PRIVATE KEY-----",
		"pgp private block":    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
		"ssh2 encrypted":       "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----",
		"putty":                k.PuTTY,
		"putty private lines":  "Private-Lines: 1",
		"wireguard privatekey": "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(k.WGKey) + "\n",
		"wireguard psk":        "PresharedKey=" + base64.StdEncoding.EncodeToString(k.WGPSK),
		"assigned private key": `private_key: "` + base64.StdEncoding.EncodeToString(k.WGKey) + `"`,
		"openssh body b64":     body(k.OpenSSHPEM),
		"openssh raw magic":    "xx openssh-key-v1\x00 yy",
		"pkcs1 der b64":        base64.StdEncoding.EncodeToString(rsaDER),
		"pkcs1 der b64 line":   body(k.RSAPKCS1PEM)[:64],
		"sec1 der b64":         base64.StdEncoding.EncodeToString(ecDER),
		"pkcs8 der b64":        base64.StdEncoding.EncodeToString(edDER),
		"pkcs8 der hex":        hex.EncodeToString(edDER),
		"pkcs8 der raw":        "prefix" + string(edDER),
		"pkcs12 b64":           base64.StdEncoding.EncodeToString(k.PKCS12DER),
		"encrypted pkcs8 b64":  body(k.EncryptedPKCS8PEM),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if err := Check(in); !errors.Is(err, ErrPrivateKeyMaterial) {
				t.Fatalf("not detected: %q", truncate(in))
			}
			if r, hit := Redact(in); !hit || r != Redacted {
				t.Fatalf("not redacted")
			}
		})
	}
}

func TestGuardAllowsPublicMaterial(t *testing.T) {
	k := keys(t)
	pubDER, _ := x509.MarshalPKIXPublicKey(&k.RSA.PublicKey)
	certPEM := selfSignedCert(t)
	ok := map[string]string{
		"ssh rsa pub":     k.RSAPub,
		"ssh ecdsa pub":   k.ECPub,
		"ssh ed25519 pub": k.EdPubLine,
		"spki pem":        string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		"pkcs1 pub der":   base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&k.RSA.PublicKey)),
		"certificate":     certPEM,
		"sha256 fp":       "SHA256:" + base64.RawStdEncoding.EncodeToString(k.WGKey),
		"hex fingerprint": "3F2A7C1D9E8B6A5F4C3D2E1F0A9B8C7D6E5F4A3B2C1D0E9F8A7B6C5D4E3F2A1B",
		"evidence":        "WireGuard config with 1 peer(s); PrivateKey line present (value not read)",
		"sshd line":       "sshd_config:4: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
		"params key":      `{"private_key_present":"true"}`,
		"placeholder":     Redacted,
	}
	for name, in := range ok {
		t.Run(name, func(t *testing.T) {
			if err := Check(in); err != nil {
				t.Fatalf("false positive: %v", err)
			}
		})
	}
}

func TestSanitizeJSONAndJob(t *testing.T) {
	k := keys(t)
	tool := map[string]any{
		"components": []any{
			map[string]any{"name": "RSA-2048", "cryptoProperties": map[string]any{"relatedCryptoMaterialProperties": map[string]any{"type": "private-key", "value": "opaque-value-not-pattern"}}},
			map[string]any{"name": "leak", "description": k.EdPKCS8PEM},
		},
	}
	raw, _ := json.Marshal(tool)
	wg := make([]byte, 32)
	rand.Read(wg) // WireGuard-shaped value generated per run; none is committed
	j := &job.ScanJob{
		Findings:    []job.Finding{{Type: "x", Path: "/p", Evidence: k.RSAPKCS1PEM, Params: map[string]string{"v": "PrivateKey = " + base64.StdEncoding.EncodeToString(wg)}}},
		ToolOutputs: []job.ToolOutput{{Tool: "cbomkit-theia", Status: job.ToolOK, Data: raw, Note: k.OpenSSHPEM}},
		Notes:       []string{k.PuTTY},
	}
	n := SanitizeJob(j)
	if n < 5 {
		t.Fatalf("expected >=5 redactions, got %d", n)
	}
	out, _ := json.Marshal(j)
	if err := CheckBytes(out); err != nil {
		t.Fatalf("sanitised job still contains key material: %v", err)
	}
	if strings.Contains(string(out), "opaque-value-not-pattern") {
		t.Fatal("value of private-key related material was not dropped")
	}
	for _, needle := range k.SecretNeedles() {
		if strings.Contains(string(out), needle) {
			t.Fatalf("needle %q present after sanitising", needle)
		}
	}
}

func TestLooksLikePKCS12Header(t *testing.T) {
	k := keys(t)
	if !LooksLikePKCS12Header(k.PKCS12DER[:16]) {
		t.Fatal("pkcs12 header not recognised")
	}
	if LooksLikePKCS12Header([]byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}) {
		t.Fatal("jks misdetected as pkcs12")
	}
}

func selfSignedCert(t *testing.T) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func truncate(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}
