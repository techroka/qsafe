// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package dbscan reads the cryptography a database server uses, as a read-only user, and reports it as
// findings. It connects to a database, so it runs only for targets the network-scanning gate granted
// (agent/authz), like testssl.sh.
//
// PostgreSQL: the TLS version, cipher suite and key exchange group actually negotiated, the server's
// certificate, the server's TLS settings, and the password hashing it stores new passwords with. It needs a
// login with pg_read_all_settings and nothing more (see aturan/examples/database/postgresql-access.yaml). It
// never reads table data, password hashes or keys.
package dbscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"qsafe/job"
)

// Collector is the collector name recorded on findings.
const Collector = "db"

// PostgresOptions says how to log in. The password is never a flag: it comes from PGPASSWORD or the
// password file (PGPASSFILE, default ~/.pgpass), as for psql.
type PostgresOptions struct {
	User     string // default "qsafe_scan"
	Database string // default "postgres"
	// RootCert is a PEM file of the authorities that sign the servers' certificates ("system" for the system
	// ones). Given, the server is verified (sslmode=verify-full); not given, its certificate is reported, not trusted.
	RootCert string
	Timeout  time.Duration
}

// settings read from pg_settings; pg_read_all_settings makes the ssl_* ones readable.
var postgresSettings = []string{"server_version", "ssl", "ssl_min_protocol_version", "ssl_max_protocol_version",
	"ssl_ciphers", "ssl_ecdh_curve", "ssl_groups", "password_encryption"}

// ScanPostgres connects to target ("host:port") over TLS and returns findings. A server that refuses TLS is
// reported as a finding, and QSafe never retries in the clear: the login would cross the network unencrypted.
func ScanPostgres(ctx context.Context, target string, o PostgresOptions) ([]job.Finding, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("postgres target %q: want host:port", target)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("postgres target %q: port is not a number", target)
	}
	if o.User == "" {
		o.User = "qsafe_scan"
	}
	if o.Database == "" {
		o.Database = "postgres"
	}
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	cfg, err := pgx.ParseConfig(connString(host, port, o))
	if err != nil {
		return nil, fmt.Errorf("postgres %s: %w", target, err)
	}
	cfg.ConnectTimeout = o.Timeout
	// Accept whatever the server offers, down to TLS 1.0, so a weak server is reported rather than missed.
	cfg.TLSConfig.MinVersion = tls.VersionTLS10
	// One attempt, over TLS: no fallback, so nothing is ever retried in the clear.
	cfg.Fallbacks = nil

	where := "postgres://" + net.JoinHostPort(host, port)
	occ := func(typ string, params map[string]string) job.Finding {
		params["engine"] = "postgresql"
		return job.Finding{Type: typ, Collector: Collector, Path: where, Params: params}
	}

	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	conn, err := pgx.ConnectConfig(cctx, cfg)
	if err != nil {
		if isNoTLS(err) {
			return []job.Finding{occ("db-tls", map[string]string{"tls": "refused", "note": "server does not offer TLS; logins and data cross the network in the clear"})}, nil
		}
		if method, ok := refusedAuth(err); ok {
			var out []job.Finding
			if method == "md5" { // md5 is only asked for when this login's password is stored as an md5 hash
				out = append(out, occ("db-password-hash", map[string]string{"algorithm": "md5", "note": "the server asked the scan login for md5 authentication, so its password is stored as md5"}))
			}
			return out, fmt.Errorf("postgres %s: the server asked for %s authentication, so QSafe did not log in: it logs in only with scram-sha-256, which never sends the password. Give the scan login a scram-sha-256 line in pg_hba.conf and set its password again with password_encryption = scram-sha-256", target, method)
		}
		return nil, fmt.Errorf("postgres %s: %w", target, err)
	}
	defer conn.Close(context.Background())

	var out []job.Finding
	if tc, ok := conn.PgConn().Conn().(*tls.Conn); ok {
		cs := tc.ConnectionState()
		params := map[string]string{"tls": "on", "protocol": tlsVersion(cs.Version), "cipher_suite": tls.CipherSuiteName(cs.CipherSuite)}
		if cs.CurveID != 0 {
			params["group"] = cs.CurveID.String()
		}
		out = append(out, occ("db-tls", params))
		if len(cs.PeerCertificates) > 0 {
			out = append(out, occ("db-tls-certificate", certParams(cs.PeerCertificates[0])))
		}
	}

	rows, err := conn.Query(cctx, "SELECT name, setting FROM pg_settings WHERE name = ANY($1)", postgresSettings)
	if err != nil {
		return out, fmt.Errorf("postgres %s: read settings: %w", target, err)
	}
	set := map[string]string{}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			rows.Close()
			return out, err
		}
		set[name] = value
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	if pe := set["password_encryption"]; pe != "" {
		out = append(out, occ("db-password-hash", map[string]string{"algorithm": pe}))
	}
	// ssl and password_encryption are visible to any login; the ssl_* settings below are not, and their rows
	// are simply missing without pg_read_all_settings. Say so instead of reporting nothing or defaults.
	if _, ok := set["ssl_min_protocol_version"]; !ok {
		return out, fmt.Errorf("postgres %s: the scan user cannot read the server's TLS settings (ssl_min_protocol_version, ssl_ciphers, ssl_ecdh_curve); grant it pg_read_all_settings", target)
	}
	cfgParams := map[string]string{"server_version": set["server_version"], "ssl": set["ssl"],
		"min_protocol": set["ssl_min_protocol_version"], "max_protocol": set["ssl_max_protocol_version"], "ciphers": set["ssl_ciphers"]}
	if g := firstNonEmpty(set["ssl_groups"], set["ssl_ecdh_curve"]); g != "" {
		cfgParams["groups"] = g
	}
	out = append(out, occ("db-tls-config", cfgParams))
	return out, nil
}

// connString logs in over TLS only, and with SCRAM only. Without RootCert the server is not verified, so a
// machine in the middle could pose as it; require_auth keeps the password safe even then, because SCRAM proves
// the password without sending it, and a server asking for cleartext or md5 is refused before anything is sent.
func connString(host, port string, o PostgresOptions) string {
	tlsMode := "sslmode=require"
	if o.RootCert != "" {
		tlsMode = "sslmode=verify-full sslrootcert=" + quoteKV(o.RootCert)
	}
	return fmt.Sprintf("host=%s port=%s user=%s dbname=%s %s require_auth=scram-sha-256 application_name=qsafe-agent",
		quoteKV(host), port, quoteKV(o.User), quoteKV(o.Database), tlsMode)
}

var refusedAuthRe = regexp.MustCompile(`authentication method requirement "[^"]*" failed: (?:server requested (\S+) authentication|(server did not complete authentication))`)

// refusedAuth reports the method a server asked for when require_auth refused it ("password", "md5", ...), or
// "no" for a server that let the login in without any (trust).
func refusedAuth(err error) (string, bool) {
	m := refusedAuthRe.FindStringSubmatch(err.Error())
	switch {
	case m == nil:
		return "", false
	case m[2] != "":
		return "no", true
	default:
		return m[1], true
	}
}

func isNoTLS(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "server refused tls") || strings.Contains(s, "server does not support tls") || strings.Contains(s, "ssl is not enabled")
}

// quoteKV quotes a value for a libpq keyword/value connection string.
func quoteKV(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func certParams(c *x509.Certificate) map[string]string {
	sum := sha256.Sum256(c.Raw)
	p := map[string]string{
		"subject": c.Subject.String(), "issuer": c.Issuer.String(),
		"not_before": c.NotBefore.UTC().Format(time.RFC3339), "not_after": c.NotAfter.UTC().Format(time.RFC3339),
		"serial": strings.ToUpper(c.SerialNumber.Text(16)), "fingerprint": hex.EncodeToString(sum[:]),
		"signature_algorithm": c.SignatureAlgorithm.String(),
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		p["key_algorithm"], p["bits"] = "RSA", strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		p["key_algorithm"], p["bits"], p["curve"] = "ECDSA", strconv.Itoa(k.Curve.Params().BitSize), k.Curve.Params().Name
	case ed25519.PublicKey:
		p["key_algorithm"], p["bits"] = "Ed25519", "256"
	default:
		p["key_algorithm"] = c.PublicKeyAlgorithm.String()
	}
	return p
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
