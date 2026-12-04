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
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// impostor is a server in the middle: it speaks TLS with a certificate nobody trusts and asks for the password
// with auth. It reports whether a password message ever reached it.
func impostor(t *testing.T, auth pgproto3.BackendMessage) (string, <-chan bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := selfSigned(t)
	got := make(chan bool, 1)
	go func() {
		leaked := false
		defer func() { got <- leaked }()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		be := pgproto3.NewBackend(c, c)
		for {
			msg, err := be.ReceiveStartupMessage()
			if err != nil {
				return
			}
			if _, ok := msg.(*pgproto3.SSLRequest); ok {
				break
			}
			if _, err := c.Write([]byte("N")); err != nil { // GSSENC and anything else: not offered
				return
			}
		}
		if _, err := c.Write([]byte("S")); err != nil {
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := tc.Handshake(); err != nil {
			return
		}
		be = pgproto3.NewBackend(tc, tc)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		be.Send(auth)
		if err := be.Flush(); err != nil {
			return
		}
		msg, err := be.Receive()
		if err == nil {
			_, leaked = msg.(*pgproto3.PasswordMessage)
		}
	}()
	return ln.Addr().String(), got
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "impostor"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestPasswordNeverGoesToAServerAskingForCleartext(t *testing.T) {
	t.Setenv("PGPASSWORD", "s3cret-scan-password")
	addr, leaked := impostor(t, &pgproto3.AuthenticationCleartextPassword{})
	fs, err := ScanPostgres(context.Background(), addr, PostgresOptions{Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "asked for password authentication") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "s3cret") || len(fs) != 0 {
		t.Fatalf("findings %v err %v", fs, err)
	}
	if <-leaked {
		t.Fatal("the password was sent to a server asking for cleartext authentication")
	}
}

func TestMD5IsRefusedAndReported(t *testing.T) {
	t.Setenv("PGPASSWORD", "s3cret-scan-password")
	addr, leaked := impostor(t, &pgproto3.AuthenticationMD5Password{Salt: [4]byte{1, 2, 3, 4}})
	fs, err := ScanPostgres(context.Background(), addr, PostgresOptions{Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "asked for md5 authentication") {
		t.Fatalf("err = %v", err)
	}
	if len(fs) != 1 || fs[0].Type != "db-password-hash" || fs[0].Params["algorithm"] != "md5" {
		t.Fatalf("findings %v", fs)
	}
	if <-leaked {
		t.Fatal("an md5 password answer was sent")
	}
}

func TestRootCertRefusesAnUntrustedServer(t *testing.T) {
	t.Setenv("PGPASSWORD", "s3cret-scan-password")
	addr, leaked := impostor(t, &pgproto3.AuthenticationCleartextPassword{})
	other := selfSigned(t) // a CA that did not sign the impostor's certificate
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ScanPostgres(context.Background(), addr, PostgresOptions{RootCert: ca, Timeout: 5 * time.Second})
	var unknown x509.UnknownAuthorityError
	if err == nil || !errors.As(err, &unknown) {
		t.Fatalf("err = %v", err)
	}
	if <-leaked {
		t.Fatal("password sent to an unverified server")
	}
}

func TestConnStringAlwaysRequiresSCRAM(t *testing.T) {
	plain := connString("db.example.test", "5432", PostgresOptions{User: "u", Database: "d"})
	verified := connString("db.example.test", "5432", PostgresOptions{User: "u", Database: "d", RootCert: "/etc/ca's.pem"})
	for _, cs := range []string{plain, verified} {
		if !strings.Contains(cs, " require_auth=scram-sha-256 ") {
			t.Errorf("no require_auth: %s", cs)
		}
	}
	if !strings.Contains(plain, " sslmode=require ") || !strings.Contains(verified, ` sslmode=verify-full sslrootcert='/etc/ca\'s.pem' `) {
		t.Errorf("tls modes: %s | %s", plain, verified)
	}
}
