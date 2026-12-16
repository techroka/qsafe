// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package testssl

import (
	"context"
	"errors"
	"os"
	"testing"

	"qsafe/internal/execx"
)

func TestParseFixture(t *testing.T) {
	data, err := os.ReadFile("../../testdata/testssl/app.example.test_443.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if r.Target != "app.example.test:443" {
		t.Fatalf("target %q", r.Target)
	}
	off := r.OfferedVersions()
	if len(off) != 2 || off[0].Version != "1.2" || off[1].Version != "1.3" {
		t.Fatalf("offered %+v", off)
	}
	if len(r.Ciphers) != 7 {
		t.Fatalf("ciphers %d", len(r.Ciphers))
	}
	c := r.Ciphers[0]
	if c.ProtocolVersion != "1.2" || c.HexCode != "xc030" || c.KeyExchange != "ECDH" || c.KeyExchangeBits != 253 ||
		c.Encryption != "AESGCM" || c.EncryptionBits != 256 || c.IANAName != "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" {
		t.Fatalf("cipher %+v", c)
	}
	rsa := r.Ciphers[3]
	if rsa.KeyExchange != "RSA" || rsa.KeyExchangeBits != 0 || rsa.IANAName != "TLS_RSA_WITH_AES_256_GCM_SHA384" {
		t.Fatalf("rsa kx cipher %+v", rsa)
	}
	if len(r.Groups) != 4 || r.Groups[3] != "X25519MLKEM768" {
		t.Fatalf("groups %v", r.Groups)
	}
	if len(r.Certificates) != 1 {
		t.Fatalf("certs %+v", r.Certificates)
	}
	cert := r.Certificates[0]
	if cert.KeyAlgorithm != "RSA" || cert.KeyBits != 2048 || cert.SignatureAlgorithm != "SHA256 with RSA" || cert.CommonName != "app.example.test" {
		t.Fatalf("cert %+v", cert)
	}
}

func TestParseRejectsPretty(t *testing.T) {
	if _, err := Parse([]byte(`{"scanResult":[]}`)); err == nil {
		t.Fatal("expected error for non-flat JSON")
	}
}

func TestMultiCertAndECKey(t *testing.T) {
	r, err := Parse([]byte(`[{"id":"cert_keySize <cert#1>","finding":"EC 256 bits (curve P-256)"},{"id":"cert_commonName <cert#1>","finding":"a.test"},
	{"id":"cert_keySize <cert#2>","finding":"RSA 4096 bits"},{"id":"cert_commonName <cert#2>","finding":"a.test"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Certificates) != 2 || r.Certificates[0].Curve != "P-256" || r.Certificates[1].KeyBits != 4096 {
		t.Fatalf("%+v", r.Certificates)
	}
}

func TestRunUnavailable(t *testing.T) {
	_, _, err := Run(context.Background(), "127.0.0.1:1", Options{Binary: "/nonexistent/testssl.sh"})
	if !errors.Is(err, execx.ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}
