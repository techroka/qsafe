// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package zeek

import (
	"os"
	"testing"
)

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/zeek/" + p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseSSLTSVAndJSONAgree(t *testing.T) {
	tsv, err := ParseSSL(read(t, "ssl.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tsv) != 4 {
		t.Fatalf("tsv records %d", len(tsv))
	}
	js, err := ParseSSL(read(t, "ssl.json.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(js) != 2 {
		t.Fatalf("json records %d", len(js))
	}
	for i := range js {
		a, b := tsv[i], js[i]
		if a.Cipher != b.Cipher || a.Curve != b.Curve || a.Endpoint() != b.Endpoint() || a.Version != b.Version || a.Established != b.Established || len(a.CertChainFps) != len(b.CertChainFps) {
			t.Fatalf("record %d differs:\n%+v\n%+v", i, a, b)
		}
	}
	r := tsv[2]
	if r.Curve != "X25519MLKEM768" || r.Endpoint() != "192.0.2.30:8443" {
		t.Fatalf("pq record %+v", r)
	}
	if f, v := r.ProtocolVersion(); f != "tls" || v != "1.3" {
		t.Fatalf("version %s %s", f, v)
	}
	if tsv[3].Curve != "" || tsv[3].CertChainFps != nil {
		t.Fatalf("unset fields not cleared: %+v", tsv[3])
	}
	if _, v := tsv[3].ProtocolVersion(); v != "1.0" {
		t.Fatalf("TLSv10 -> %s", v)
	}
}

func TestParseX509(t *testing.T) {
	tsv, err := ParseX509(read(t, "x509.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tsv) != 2 || tsv[0].KeyLength != 2048 || tsv[0].SigAlg != "sha256WithRSAEncryption" || len(tsv[0].SANDNS) != 2 || !tsv[0].HostCert {
		t.Fatalf("%+v", tsv)
	}
	if tsv[1].KeyType != "ecdsa" || tsv[1].Curve != "prime256v1" {
		t.Fatalf("%+v", tsv[1])
	}
	js, err := ParseX509(read(t, "x509.json.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(js) != 1 || js[0].Fingerprint != tsv[0].Fingerprint || js[0].KeyLength != 2048 || js[0].NotAfter != "1798761600.0" {
		t.Fatalf("%+v", js)
	}
}

func TestNoHeaderIsError(t *testing.T) {
	if _, err := ParseSSL([]byte("a\tb\n")); err == nil {
		t.Fatal("expected error")
	}
}
