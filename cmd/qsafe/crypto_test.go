// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestEncryptionDisabledByDefault(t *testing.T) {
	for _, v := range []string{"", "false", "0"} {
		enc, err := encryptionFromEnv(context.Background(), envMap(map[string]string{EnvEncryptionEnabled: v}))
		if err != nil || enc != nil {
			t.Fatalf("%q: want disabled, got %v %v", v, enc, err)
		}
	}
	if _, err := encryptionFromEnv(context.Background(), envMap(map[string]string{EnvEncryptionEnabled: "maybe"})); err == nil {
		t.Fatal("invalid boolean must be refused")
	}
}

// TestStartupFailsClearly: with encryption on, an unusable OpenBao stops
// ingest with an error that names the configured address.
func TestStartupFailsClearly(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"errors":["internal error"]}`))
	}))
	defer failing.Close()
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"errors":["invalid role or secret ID"]}`))
	}))
	defer denied.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	l.Close()

	base := map[string]string{
		EnvEncryptionEnabled:      "true",
		"QSAFE_OPENBAO_ROLE_ID":   "qsafe-test-role-id-not-secret",
		"QSAFE_OPENBAO_SECRET_ID": "qsafe-test-secret-id-not-secret",
	}
	cases := map[string]struct {
		addr string
		want []string
	}{
		"server error": {failing.URL, []string{failing.URL, "HTTP 500"}},
		"unauthorised": {denied.URL, []string{denied.URL, "invalid role or secret ID"}},
		"closed port":  {closed, []string{closed}},
		"missing addr": {"", []string{"QSAFE_OPENBAO_ADDR is required"}},
		"plain http":   {"http://bao.example.test:8200", []string{"refusing plain http"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"QSAFE_OPENBAO_ADDR": c.addr}
			for k, v := range base {
				env[k] = v
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			enc, err := encryptionFromEnv(ctx, envMap(env))
			if err == nil || enc != nil {
				t.Fatal("startup must fail")
			}
			msg := err.Error()
			if !strings.Contains(msg, "OpenBao is not usable") {
				t.Errorf("error lacks context: %s", msg)
			}
			for _, w := range c.want {
				if !strings.Contains(msg, w) {
					t.Errorf("error %q lacks %q", msg, w)
				}
			}
		})
	}
}
