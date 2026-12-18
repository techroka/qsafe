// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package collectors

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"

	"qsafe/internal/testkeys"
	"qsafe/job"
)

const pgpCreated = 0x66000000

var (
	oidP256       = []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	oidEd25519Leg = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}
	oidCv25519Leg = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
)

func pgpMPI(b []byte) []byte {
	b = bytes.TrimLeft(b, "\x00")
	n := new(big.Int).SetBytes(b).BitLen()
	return append([]byte{byte(n >> 8), byte(n)}, b...)
}

func pgpOID(oid []byte) []byte { return append([]byte{byte(len(oid))}, oid...) }

func pgpKeyV4(alg byte, material ...[]byte) []byte {
	b := []byte{4, 0, 0, 0, 0, alg}
	binary.BigEndian.PutUint32(b[1:], pgpCreated)
	return append(b, bytes.Join(material, nil)...)
}

func pgpKeyV6(alg byte, material []byte) []byte {
	b := []byte{6, 0, 0, 0, 0, alg, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], pgpCreated)
	binary.BigEndian.PutUint32(b[6:], uint32(len(material)))
	return append(b, material...)
}

func pgpNew(tag byte, body []byte) []byte {
	h := []byte{0xc0 | tag}
	switch n := len(body); {
	case n < 192:
		h = append(h, byte(n))
	case n < 8384:
		h = append(h, byte((n-192)>>8)+192, byte(n-192))
	default:
		h = append(h, 0xff, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(h, body...)
}

func pgpOld(tag byte, body []byte) []byte {
	return append([]byte{0x80 | tag<<2 | 1, byte(len(body) >> 8), byte(len(body))}, body...)
}

func fprV4(body []byte) string {
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	h.Write(body)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func fprV6(body []byte) string {
	h := sha256.New()
	h.Write([]byte{0x9b, byte(len(body) >> 24), byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))})
	h.Write(body)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func crc24(b []byte) uint32 {
	crc := uint32(0xb704ce)
	for _, c := range b {
		crc ^= uint32(c) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864cfb
			}
		}
	}
	return crc & 0xffffff
}

func armor(label string, data []byte) string {
	var sb strings.Builder
	sb.WriteString("-----BEGIN PGP " + label + "-----\nComment: qsafe test\n\n")
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 64 {
		sb.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	c := crc24(data)
	sb.WriteString(enc + "\n=" + base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)}) + "\n")
	sb.WriteString("-----END PGP " + label + "-----\n")
	return sb.String()
}

type pgpFixture struct {
	k                              *testkeys.Set
	certA, certB, certC            []byte
	rsaFpr, ecFpr, edFpr           string
	legFpr, cvFpr, v6Fpr, v6SubFpr string
}

func newPGPFixture(t *testing.T) *pgpFixture {
	t.Helper()
	k, err := testkeys.New()
	if err != nil {
		t.Fatal(err)
	}
	f := &pgpFixture{k: k}
	ecPub, _ := k.EC.PublicKey.ECDH()

	rsaBody := pgpKeyV4(1, pgpMPI(k.RSA.N.Bytes()), pgpMPI(big.NewInt(int64(k.RSA.E)).Bytes()))
	ecBody := pgpKeyV4(19, pgpOID(oidP256), pgpMPI(ecPub.Bytes()))
	edBody := pgpKeyV4(27, k.EdPub)
	f.rsaFpr, f.ecFpr, f.edFpr = fprV4(rsaBody), fprV4(ecBody), fprV4(edBody)
	f.certA = bytes.Join([][]byte{
		pgpOld(6, rsaBody),
		pgpNew(13, []byte("Test Archive Signing Key <archive@example.test>")),
		pgpNew(2, []byte{4, 0x13, 1, 8, 0, 0, 0, 0}),
		pgpNew(13, []byte("Second UID <second@example.test>")),
		pgpNew(14, ecBody),
		pgpNew(14, edBody),
	}, nil)

	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legBody := pgpKeyV4(22, pgpOID(oidEd25519Leg), pgpMPI(append([]byte{0x40}, k.EdPub...)))
	cvBody := pgpKeyV4(18, pgpOID(oidCv25519Leg), pgpMPI(append([]byte{0x40}, x.PublicKey().Bytes()...)), []byte{3, 1, 8, 7})
	f.legFpr, f.cvFpr = fprV4(legBody), fprV4(cvBody)
	f.certB = bytes.Join([][]byte{pgpOld(6, legBody), pgpNew(13, []byte("Legacy <legacy@example.test>")), pgpNew(14, cvBody)}, nil)

	v6Body := pgpKeyV6(27, k.EdPub)
	v6Sub := pgpKeyV6(25, x.PublicKey().Bytes())
	f.v6Fpr, f.v6SubFpr = fprV6(v6Body), fprV6(v6Sub)
	f.certC = bytes.Join([][]byte{pgpNew(6, v6Body), pgpNew(13, []byte("V6 <v6@example.test>")), pgpNew(14, v6Sub)}, nil)
	return f
}

func byPath(fs []job.Finding, p string) []job.Finding {
	var out []job.Finding
	for _, f := range fs {
		if f.Path == p {
			out = append(out, f)
		}
	}
	return out
}

func wantKey(t *testing.T, f job.Finding, alg, bits, curve, fpr, role, primary string) {
	t.Helper()
	p := f.Params
	if f.Type != TypeOpenPGPPublicKey || f.Collector != "openpgp" || f.Algorithm != alg || p["bits"] != bits || p["curve"] != curve ||
		p["fingerprint"] != fpr || p["role"] != role || p["primary_fingerprint"] != primary {
		t.Fatalf("%s: want %s/%s/%s %s %s (primary %s), got %s %+v", f.Path, alg, bits, curve, role, fpr, primary, f.Algorithm, p)
	}
}

func TestOpenPGPKeyrings(t *testing.T) {
	f := newPGPFixture(t)
	dir := t.TempDir()
	put(t, dir, "etc/apt/trusted.gpg.d/test-archive.gpg", string(f.certA))
	put(t, dir, "etc/apt/trusted.gpg.d/test-archive.asc", armor("PUBLIC KEY BLOCK", f.certA))
	put(t, dir, "usr/share/keyrings/multi.asc", armor("PUBLIC KEY BLOCK", f.certB)+"\n"+armor("PUBLIC KEY BLOCK", f.certC))
	put(t, dir, "etc/pki/rpm-gpg/RPM-GPG-KEY-test", armor("PUBLIC KEY BLOCK", f.certB))
	put(t, dir, "etc/apt/trusted.gpg", string(f.certC))
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedPrivateKey != 0 {
		t.Fatalf("public keyrings must not be skipped, notes %v", res.Notes)
	}
	for _, p := range []string{"/etc/apt/trusted.gpg.d/test-archive.gpg", "/etc/apt/trusted.gpg.d/test-archive.asc"} {
		got := byPath(res.Findings, p)
		if len(got) != 3 {
			t.Fatalf("%s: want 3 keys, got %+v", p, got)
		}
		wantKey(t, got[0], "RSA", "2048", "", f.rsaFpr, "primary", f.rsaFpr)
		wantKey(t, got[1], "ECDSA", "256", "P-256", f.ecFpr, "subkey", f.rsaFpr)
		wantKey(t, got[2], "Ed25519", "256", "", f.edFpr, "subkey", f.rsaFpr)
		for _, k := range got {
			if k.Params["user_id"] != "Test Archive Signing Key <archive@example.test>" || k.Params["version"] != "4" || k.Params["created"] != "2024-03-24" {
				t.Fatalf("%s: user id/version/created %+v", p, k.Params)
			}
		}
		if got[0].Params["usage"] != "" || got[1].Params["usage"] != "signature" {
			t.Fatalf("usage %+v", got)
		}
	}
	if s := byPath(res.Findings, "/etc/apt/trusted.gpg.d/test-archive.asc")[0].Params["source"]; s != "OpenPGP keyring (armored)" {
		t.Fatalf("source %q", s)
	}
	multi := byPath(res.Findings, "/usr/share/keyrings/multi.asc")
	if len(multi) != 4 {
		t.Fatalf("multi-block armor: want 4 keys, got %+v", multi)
	}
	wantKey(t, multi[0], "Ed25519", "256", "Ed25519Legacy", f.legFpr, "primary", f.legFpr)
	wantKey(t, multi[1], "ECDH", "256", "Curve25519Legacy", f.cvFpr, "subkey", f.legFpr)
	wantKey(t, multi[2], "Ed25519", "256", "", f.v6Fpr, "primary", f.v6Fpr)
	wantKey(t, multi[3], "X25519", "256", "", f.v6SubFpr, "subkey", f.v6Fpr)
	if multi[1].Params["usage"] != "encryption" || multi[2].Params["version"] != "6" || multi[3].Params["user_id"] != "V6 <v6@example.test>" {
		t.Fatalf("multi params %+v", multi)
	}
	if rpm := byPath(res.Findings, "/etc/pki/rpm-gpg/RPM-GPG-KEY-test"); len(rpm) != 2 {
		t.Fatalf("rpm-gpg key: %+v", rpm)
	}
	if tg := byPath(res.Findings, "/etc/apt/trusted.gpg"); len(tg) != 2 || tg[0].Params["fingerprint"] != f.v6Fpr {
		t.Fatalf("/etc/apt/trusted.gpg: %+v", tg)
	}
}

func TestOpenPGPStaysSkippedOutsideKeyringDirs(t *testing.T) {
	f := newPGPFixture(t)
	dir := t.TempDir()
	put(t, dir, "root/.gnupg/pubring.gpg", string(f.certA))
	put(t, dir, "root/.gnupg/trustdb.gpg", "\x01gpg\x03\x03\x01\x05\x01\x00\x00\x00")
	put(t, dir, "usr/src/php.tar.xz.asc", armor("SIGNATURE", []byte{0x88, 0x01, 0x04}))
	put(t, dir, "home/u/usr/share/keyrings/nested.gpg", string(f.certA))
	put(t, dir, "usr/share/keyrings/server.key", "not opened")
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedPrivateKey != 5 || len(res.Findings) != 0 {
		t.Fatalf("want 5 skipped and no findings, got %d skipped, findings %+v", res.SkippedPrivateKey, res.Findings)
	}
}

func TestOpenPGPSecretKeyPacketYieldsNothing(t *testing.T) {
	f := newPGPFixture(t)
	dir := t.TempDir()
	secret := append(pgpKeyV4(27, f.k.EdPub), 0)
	secret = append(secret, f.k.Ed.Seed()...)
	secret = append(secret, 0x12, 0x34)
	put(t, dir, "usr/share/keyrings/leaky.gpg", string(append(append([]byte{}, f.certA...), pgpNew(7, secret)...)))
	put(t, dir, "usr/share/keyrings/leaky-primary.gpg", string(pgpOld(5, secret)))
	put(t, dir, "etc/apt/keyrings/private.asc", armor("PRIVATE KEY BLOCK", pgpOld(5, secret)))
	put(t, dir, "usr/share/keyrings/keybox.gpg", "\x00\x00\x00\x20\x01\x01\x00\x00KBXf\x00\x00\x00\x00")
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("keyrings with secret material must yield no findings, got %+v", res.Findings)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{
		"/usr/share/keyrings/leaky.gpg: skipped, contains secret key packet",
		"/usr/share/keyrings/leaky-primary.gpg: skipped, contains secret key packet",
		"/etc/apt/keyrings/private.asc: skipped, file contains private key material",
		"/usr/share/keyrings/keybox.gpg: skipped, GnuPG keybox format is not parsed",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("missing note %q in:\n%s", want, notes)
		}
	}
	out, _ := json.Marshal(res)
	for _, needle := range append(testkeys.Needles(f.k.Ed.Seed()), base64.StdEncoding.EncodeToString(f.k.Ed.Seed())) {
		if bytes.Contains(out, []byte(needle)) {
			t.Fatalf("secret key bytes leaked: %q", needle)
		}
	}
}

func TestOpenPGPMalformed(t *testing.T) {
	f := newPGPFixture(t)
	dir := t.TempDir()
	put(t, dir, "usr/share/keyrings/partial.gpg", string(append([]byte{0xc6, 0xe0}, f.certA[3:40]...)))
	put(t, dir, "usr/share/keyrings/truncated.gpg", string(f.certA[:len(f.certA)-5]))
	put(t, dir, "usr/share/keyrings/unknown-alg.gpg", string(pgpNew(6, pgpKeyV4(99, []byte{1, 2, 3}))))
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"partial.gpg: skipped, malformed OpenPGP data: partial body length", "truncated.gpg: skipped, malformed OpenPGP data"} {
		if !strings.Contains(notes, want) {
			t.Errorf("missing note %q in:\n%s", want, notes)
		}
	}
	if len(res.Findings) != 1 || res.Findings[0].Algorithm != "OpenPGP algorithm 99" {
		t.Fatalf("want only the unknown-algorithm key, got %+v", res.Findings)
	}
}

func TestPEMPublicKey(t *testing.T) {
	k, err := testkeys.New()
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKIXPublicKey(&k.RSA.PublicKey)
	ecDER, _ := x509.MarshalPKIXPublicKey(&k.EC.PublicKey)
	edDER, _ := x509.MarshalPKIXPublicKey(k.EdPub)
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	dir := t.TempDir()
	put(t, dir, "etc/apk/keys/alpine-devel@example.test-1234.rsa.pub", pemOf("PUBLIC KEY", rsaDER))
	put(t, dir, "etc/keys/multi.pub", pemOf("PUBLIC KEY", ecDER)+pemOf("PUBLIC KEY", edDER)+pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&k.RSA.PublicKey)))
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	fp := func(der []byte) string {
		s := sha256.Sum256(der)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
	}
	apk := byPath(res.Findings, "/etc/apk/keys/alpine-devel@example.test-1234.rsa.pub")
	if len(apk) != 1 || apk[0].Type != TypePEMPublicKey || apk[0].Algorithm != "RSA" || apk[0].Params["bits"] != "2048" || apk[0].Params["fingerprint"] != fp(rsaDER) {
		t.Fatalf("apk key %+v", apk)
	}
	multi := byPath(res.Findings, "/etc/keys/multi.pub")
	if len(multi) != 3 {
		t.Fatalf("multi %+v", multi)
	}
	if multi[0].Algorithm != "ECDSA" || multi[0].Params["curve"] != "P-256" || multi[0].Params["bits"] != "256" || multi[0].Params["fingerprint"] != fp(ecDER) {
		t.Fatalf("ecdsa %+v", multi[0])
	}
	if multi[1].Algorithm != "Ed25519" || multi[1].Params["bits"] != "256" {
		t.Fatalf("ed25519 %+v", multi[1])
	}
	if multi[2].Algorithm != "RSA" || multi[2].Params["format"] != "PKCS#1" {
		t.Fatalf("pkcs1 %+v", multi[2])
	}
	if strings.Contains(strings.Join(res.Notes, "\n"), "not a parseable OpenSSH public key") {
		t.Fatalf("PEM keys must not fall through to the OpenSSH parser: %v", res.Notes)
	}
}

func TestPublicKeyringPathAllowList(t *testing.T) {
	allow := []string{"/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc", "/etc/apt/keyrings/docker.gpg",
		"/usr/share/keyrings/nginx-archive-keyring.gpg", "/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc", "/usr/share/gnupg/distsigkey.gpg",
		"/etc/pki/rpm-gpg/RPM-GPG-KEY-test.gpg"}
	deny := []string{"/root/.gnupg/pubring.gpg", "/root/.gnupg/trustdb.gpg", "/usr/src/php.tar.xz.asc", "/home/u/usr/share/keyrings/x.gpg",
		"/usr/share/keyrings/server.key", "/usr/share/keyrings/x.pem", "/etc/apt/trusted.gpg.bak", "/etc/apt/trusted.gpg~"}
	for _, p := range allow {
		if !IsPublicKeyringPath(p) {
			t.Errorf("%s should be exempt", p)
		}
	}
	for _, p := range deny {
		if IsPublicKeyringPath(p) {
			t.Errorf("%s must not be exempt", p)
		}
	}
}
