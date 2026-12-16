// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package dbscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTargetsAreCheckedBeforeAnyConnection(t *testing.T) {
	for _, bad := range []string{"db.example.test", "db.example.test:pg", ""} {
		if _, err := ScanPostgres(context.Background(), bad, PostgresOptions{}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestQuoteKVKeepsValuesInsideTheirQuotes(t *testing.T) {
	for in, want := range map[string]string{"db": "'db'", "o'brien": `'o\'brien'`, `a\b`: `'a\\b'`, "x sslmode=disable": "'x sslmode=disable'"} {
		if got := quoteKV(in); got != want {
			t.Errorf("quoteKV(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestTLSVersionNames(t *testing.T) {
	for v, want := range map[uint16]string{tls.VersionTLS10: "1.0", tls.VersionTLS11: "1.1", tls.VersionTLS12: "1.2", tls.VersionTLS13: "1.3", 0x0300: "0x0300"} {
		if got := tlsVersion(v); got != want {
			t.Errorf("tlsVersion(%#x) = %s", v, got)
		}
	}
}

func TestCertParamsRecordTheKeyButNoSecret(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0xabc), Subject: pkix.Name{CommonName: "db.example.test"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	p := certParams(cert)
	if p["key_algorithm"] != "ECDSA" || p["bits"] != "384" || p["curve"] != "P-384" || p["serial"] != "ABC" ||
		p["signature_algorithm"] != "ECDSA-SHA384" || p["subject"] != "CN=db.example.test" || len(p["fingerprint"]) != 64 {
		t.Fatalf("params %v", p)
	}
}

func TestNoTLSIsRecognised(t *testing.T) {
	if !isNoTLS(errors.New("failed to connect to `user=x database=y`: 127.0.0.1:5432 (127.0.0.1): server refused TLS connection")) {
		t.Fatal("pgx's refusal message was not recognised")
	}
	if isNoTLS(errors.New("password authentication failed")) {
		t.Fatal("an auth failure was taken for a TLS refusal")
	}
}

// TestScanPostgresLive runs against a real server: QSAFE_TEST_PG_TARGET=host:port with a qsafe_scan login that
// holds pg_read_all_settings (password from PGPASSWORD or ~/.pgpass). Skipped otherwise.
func TestScanPostgresLive(t *testing.T) {
	target := os.Getenv("QSAFE_TEST_PG_TARGET")
	if target == "" {
		t.Skip("set QSAFE_TEST_PG_TARGET=host:port to run against a real PostgreSQL server")
	}
	fs, err := ScanPostgres(context.Background(), target, PostgresOptions{User: os.Getenv("QSAFE_TEST_PG_USER")})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]string{}
	for _, f := range fs {
		if f.Collector != Collector || f.Path != "postgres://"+target || f.Params["engine"] != "postgresql" {
			t.Fatalf("finding %+v", f)
		}
		got[f.Type] = f.Params
	}
	if got["db-tls"]["tls"] != "on" || got["db-tls"]["protocol"] == "" || got["db-tls"]["cipher_suite"] == "" {
		t.Fatalf("db-tls %v", got["db-tls"])
	}
	if got["db-tls-certificate"]["fingerprint"] == "" || got["db-tls-config"]["ssl"] != "on" || got["db-password-hash"]["algorithm"] == "" {
		t.Fatalf("findings %v", got)
	}
	for _, f := range fs {
		for k, v := range f.Params {
			if strings.Contains(strings.ToLower(k), "password") && k != "algorithm" || strings.HasPrefix(v, "SCRAM-SHA-256$") || strings.HasPrefix(v, "md5") && len(v) == 35 {
				t.Fatalf("a password or hash leaked into %s: %s=%s", f.Type, k, v)
			}
		}
	}
}
