// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package testkeys generates real private keys in the formats QSafe must never
// leak, for use by tests only.
package testkeys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
)

// Set holds generated keys and their encodings.
type Set struct {
	RSA                                                         *rsa.PrivateKey
	EC                                                          *ecdsa.PrivateKey
	Ed                                                          ed25519.PrivateKey
	EdPub                                                       ed25519.PublicKey
	WGKey                                                       []byte // 32 random bytes (WireGuard private key)
	WGPSK                                                       []byte
	RSAPKCS1PEM, ECSEC1PEM, EdPKCS8PEM, RSAPKCS8PEM, OpenSSHPEM string
	EncryptedPKCS8PEM, DSAPEM, PuTTY                            string
	PKCS12DER                                                   []byte
	RSAPub, ECPub, EdPubLine                                    string // OpenSSH public key lines
}

// New generates a fresh set.
func New() (*Set, error) {
	s := &Set{}
	var err error
	if s.RSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	if s.EC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	if s.EdPub, s.Ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	s.WGKey, s.WGPSK = randBytes(32), randBytes(32)
	s.RSAPKCS1PEM = pemStr("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(s.RSA))
	ecDER, _ := x509.MarshalECPrivateKey(s.EC)
	s.ECSEC1PEM = pemStr("EC PRIVATE KEY", ecDER)
	edDER, _ := x509.MarshalPKCS8PrivateKey(s.Ed)
	s.EdPKCS8PEM = pemStr("PRIVATE KEY", edDER)
	rsa8, _ := x509.MarshalPKCS8PrivateKey(s.RSA)
	s.RSAPKCS8PEM = pemStr("PRIVATE KEY", rsa8)
	s.OpenSSHPEM = openSSHEd25519(s.Ed, s.EdPub)
	// Shape of an encrypted PKCS#8 (PBES2 OID) - content is random.
	enc := append([]byte{0x30, 0x82, 0x01, 0x40, 0x30, 0x4e, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d}, randBytes(300)...)
	s.EncryptedPKCS8PEM = pemStr("ENCRYPTED PRIVATE KEY", enc)
	s.DSAPEM = pemStr("DSA PRIVATE KEY", append([]byte{0x30, 0x82, 0x01, 0xbb, 0x02, 0x01, 0x00, 0x02, 0x81, 0x81}, randBytes(200)...))
	s.PuTTY = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\nPublic-Lines: 2\n" +
		base64.StdEncoding.EncodeToString(randBytes(51)) + "\nPrivate-Lines: 1\n" + base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 32}, s.Ed.Seed()...)) +
		"\nPrivate-MAC: " + hex.EncodeToString(randBytes(32)) + "\n"
	// PKCS#12-like: PFX header (version 3, pkcs7-data) followed by a PKCS#8 key.
	pfx := []byte{0x30, 0x82, 0x0a, 0x00, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xc6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	s.PKCS12DER = append(pfx, rsa8...)
	s.RSAPub = "ssh-rsa " + b64(wireStr("ssh-rsa"), mpint(big.NewInt(int64(s.RSA.E))), mpint(s.RSA.N)) + " root@test"
	ecdhPub, _ := s.EC.PublicKey.ECDH()
	s.ECPub = "ecdsa-sha2-nistp256 " + b64(wireStr("ecdsa-sha2-nistp256"), wireStr("nistp256"), wireBytes(ecdhPub.Bytes())) + " root@test"
	s.EdPubLine = "ssh-ed25519 " + b64(wireStr("ssh-ed25519"), wireBytes(s.EdPub)) + " root@test"
	return s, nil
}

// SecretNeedles returns substrings that must never appear in any output:
// PEM armour markers, the first body line of every private PEM, the private
// scalars in base64 (all three alignments) and hex, WireGuard keys, and the
// PKCS#12 bytes.
func (s *Set) SecretNeedles() []string {
	n := []string{"PRIVATE KEY", "PuTTY-User-Key-File", "Private-Lines", "openssh-key-v1", "b3BlbnNzaC1rZXktdjE"} // gitleaks:allow (detection needles)
	for _, p := range []string{s.RSAPKCS1PEM, s.ECSEC1PEM, s.EdPKCS8PEM, s.RSAPKCS8PEM, s.OpenSSHPEM, s.EncryptedPKCS8PEM, s.DSAPEM} {
		lines := strings.Split(p, "\n")
		if len(lines) > 1 {
			n = append(n, lines[1])
		}
	}
	scalars := [][]byte{s.RSA.D.Bytes(), s.RSA.Primes[0].Bytes(), s.RSA.Primes[1].Bytes(), s.Ed.Seed(), s.WGKey, s.WGPSK}
	if ecd, err := s.EC.Bytes(); err == nil {
		scalars = append(scalars, ecd)
	}
	for _, sc := range scalars {
		n = append(n, Needles(sc)...)
	}
	n = append(n, base64.StdEncoding.EncodeToString(s.WGKey), base64.StdEncoding.EncodeToString(s.WGPSK))
	n = append(n, base64.StdEncoding.EncodeToString(s.PKCS12DER)[:40])
	return n
}

// Needles returns base64 fragments of b at all three byte alignments plus hex.
func Needles(b []byte) []string {
	var out []string
	for off := 0; off < 3 && off+18 <= len(b); off++ {
		out = append(out, base64.StdEncoding.EncodeToString(b[off:off+18])) // 24 chars, no padding
		out = append(out, base64.RawURLEncoding.EncodeToString(b[off:off+18]))
	}
	if len(b) >= 16 {
		out = append(out, hex.EncodeToString(b[:16]))
	}
	return out
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func pemStr(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func wireStr(s string) []byte { return wireBytes([]byte(s)) }

func wireBytes(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

func mpint(i *big.Int) []byte {
	b := i.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return wireBytes(b)
}

func b64(parts ...[]byte) string {
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	return base64.StdEncoding.EncodeToString(all)
}

func openSSHEd25519(priv ed25519.PrivateKey, pub ed25519.PublicKey) string {
	pubBlob := append(wireStr("ssh-ed25519"), wireBytes(pub)...)
	check := randBytes(4)
	var sec []byte
	sec = append(sec, check...)
	sec = append(sec, check...)
	sec = append(sec, wireStr("ssh-ed25519")...)
	sec = append(sec, wireBytes(pub)...)
	sec = append(sec, wireBytes(priv)...)
	sec = append(sec, wireStr("test")...)
	for i := byte(1); len(sec)%8 != 0; i++ {
		sec = append(sec, i)
	}
	var blob []byte
	blob = append(blob, []byte("openssh-key-v1\x00")...)
	blob = append(blob, wireStr("none")...)
	blob = append(blob, wireStr("none")...)
	blob = append(blob, wireStr("")...)
	blob = append(blob, 0, 0, 0, 1)
	blob = append(blob, wireBytes(pubBlob)...)
	blob = append(blob, wireBytes(sec)...)
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n") // gitleaks:allow (test key generator)
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n-----END OPENSSH PRIVATE KEY-----\n")
	return b.String()
}
