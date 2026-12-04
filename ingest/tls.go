// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"qsafe/job"
)

// In mtls mode 'required' an agent proves who it is twice: the TLS handshake shows it holds the private key
// of its client certificate, and that certificate must carry the agent's own Ed25519 identity key, the same key
// the agent signs jobs with and is registered under. So no certificate authority is needed: the registry of
// agent public keys is the trust list, and revoking an agent closes both doors at once.

// ServerCertValidity is how long a generated ingest server certificate is valid.
const ServerCertValidity = 2 * 365 * 24 * time.Hour

// TLSFiles names the server certificate and key. Both empty means "generate one in Dir on first start".
type TLSFiles struct {
	Cert, Key string
	Dir       string   // where a generated certificate is kept
	Hosts     []string // DNS names and IP addresses the generated certificate is valid for
}

// DefaultTLSDir is outside any repository: <user config dir>/qsafe/ingest-tls.
func DefaultTLSDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = filepath.Join(os.TempDir(), "qsafe-config")
	}
	return filepath.Join(dir, "qsafe", "ingest-tls")
}

// ServerTLS loads the configured certificate, or the generated one in f.Dir, creating it on first start.
// It returns the TLS config, the SHA-256 fingerprint of the certificate (for agents to pin) and whether it
// was just generated.
func ServerTLS(f TLSFiles) (*tls.Config, string, bool, error) {
	certFile, keyFile, created := f.Cert, f.Key, false
	if (certFile == "") != (keyFile == "") {
		return nil, "", false, errors.New("give both -tls-cert and -tls-key, or neither to use a generated certificate")
	}
	if certFile == "" {
		certFile, keyFile = filepath.Join(f.Dir, "server.crt"), filepath.Join(f.Dir, "server.key")
		if _, err := os.Stat(certFile); errors.Is(err, os.ErrNotExist) {
			if err := generateServerCert(certFile, keyFile, f.Hosts); err != nil {
				return nil, "", false, fmt.Errorf("generate server certificate: %w", err)
			}
			created = true
		}
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, "", false, fmt.Errorf("load server certificate: %w", err)
	}
	if f.Cert == "" && !created {
		if err := coversHosts(pair.Certificate[0], f.Hosts); err != nil {
			return nil, "", false, fmt.Errorf("%w; delete %s and %s to generate a new one (agents then need the new -ingest-pin)", err, certFile, keyFile)
		}
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		// Asked for, not required, at the TLS layer: the dashboard reads over the same listener without one.
		// Job submission refuses any request without a valid agent certificate (AgentFromClientCert).
		ClientAuth: tls.RequestClientCert,
	}
	return cfg, Fingerprint(pair.Certificate[0]), created, nil
}

// Fingerprint is the pin form of a DER certificate: "sha256:" + lowercase hex.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// coversHosts reports the first of hosts a kept, generated certificate is not valid for: -tls-hosts only
// shapes a certificate when it is generated, so a later change must not be ignored without a word.
func coversHosts(der []byte, hosts []string) error {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if h = strings.TrimSpace(h); h != "" && leaf.VerifyHostname(h) != nil {
			return fmt.Errorf("the generated server certificate is not valid for %q from -tls-hosts", h)
		}
	}
	return nil
}

func generateServerCert(certFile, keyFile string, hosts []string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "qsafe ingest"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(ServerCertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range append([]string{"localhost", "127.0.0.1", "::1"}, hosts...) {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	// The certificate is written last: its presence is what marks a finished generation, so a key left by an
	// interrupted start is simply replaced on the next one.
	if err := writeAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return writeAtomic(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// AgentFromClientCert returns the agent id proven by the request's TLS client certificate: a self-signed,
// currently valid certificate over an Ed25519 key. The handshake has already shown the client holds that key.
func AgentFromClientCert(r *http.Request, now time.Time) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", errors.New("no client certificate: agents must connect with their identity certificate")
	}
	cert := r.TLS.PeerCertificates[0]
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("client certificate is not over an Ed25519 agent identity key")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", errors.New("client certificate is expired or not yet valid")
	}
	// CheckSignatureFrom would demand a CA certificate; an agent certificate is a self-signed leaf.
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return "", fmt.Errorf("client certificate is not self-signed by its key: %w", err)
	}
	return job.AgentIDFromPublicKey(pub), nil
}
