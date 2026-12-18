// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package collectors

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"qsafe/agent/guard"
	"qsafe/job"
)

// TypeOpenPGPPublicKey is emitted per primary key and subkey in a public keyring.
const TypeOpenPGPPublicKey = "openpgp-public-key"

const MaxKeyringFileSize = 4 << 20

// publicKeyringDirs hold only public package-manager keyrings (root-relative).
var publicKeyringDirs = []string{
	"/etc/apt/trusted.gpg.d/",
	"/etc/apt/keyrings/",
	"/usr/share/keyrings/",
	"/usr/share/postgresql-common/pgdg/",
	"/usr/share/gnupg/",
	"/etc/pki/rpm-gpg/",
}

// IsPublicKeyringPath reports whether a root-relative path is exempt from the private-key skip.
func IsPublicKeyringPath(rel string) bool {
	if rel == "/etc/apt/trusted.gpg" {
		return true
	}
	if !isKeyringExt(rel) {
		return false
	}
	for _, d := range publicKeyringDirs {
		if strings.HasPrefix(rel, d) {
			return true
		}
	}
	return false
}

func isKeyringExt(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext == ".gpg" || ext == ".asc"
}

// OpenPGP reports keyring public keys; any secret key packet drops the whole file.
type OpenPGP struct{}

func (OpenPGP) Name() string { return "openpgp" }

// Match relies on the walker having skipped .gpg/.asc outside public keyring dirs.
func (OpenPGP) Match(p string, info fs.FileInfo) bool {
	sp := filepath.ToSlash(p)
	return isKeyringExt(sp) || strings.HasSuffix(path.Dir(sp), "/etc/pki/rpm-gpg")
}

func (OpenPGP) Collect(p string, info fs.FileInfo) ([]job.Finding, []string, error) {
	if info.Size() > MaxKeyringFileSize {
		return nil, []string{fmt.Sprintf("%s: skipped, larger than %d bytes", p, MaxKeyringFileSize)}, nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxKeyringFileSize))
	if err != nil {
		return nil, nil, err
	}
	skip := func(why string) ([]job.Finding, []string, error) {
		return nil, []string{p + ": skipped, " + why}, nil
	}
	if len(data) == 0 {
		return nil, nil, nil
	}
	if len(data) >= 12 && string(data[8:12]) == "KBXf" {
		return skip("GnuPG keybox format is not parsed")
	}
	if guard.CheckBytes(data) != nil {
		return skip("file contains private key material (content not read into findings)")
	}
	raw, format := data, "binary"
	if data[0]&0x80 == 0 {
		raw, err = dearmorPublicKeys(string(data))
		if err != nil {
			return skip(err.Error())
		}
		format = "armored"
	}
	packets, err := splitPGPPackets(raw)
	if err != nil {
		return skip(err.Error())
	}
	for _, pk := range packets {
		if pk.tag == pgpTagSecretKey || pk.tag == pgpTagSecretSubkey {
			return skip("contains secret key packet")
		}
	}
	keys, notes := pgpKeys(packets)
	if len(keys) == 0 && len(notes) == 0 {
		return skip("no OpenPGP public key packets")
	}
	var out []job.Finding
	for _, k := range keys {
		params := map[string]string{
			"role":                k.role,
			"version":             strconv.Itoa(k.version),
			"pgp_algorithm_id":    strconv.Itoa(k.algID),
			"pgp_algorithm":       k.pgpName,
			"fingerprint":         k.fingerprint,
			"primary_fingerprint": k.primary,
			"created":             k.created.UTC().Format("2006-01-02"),
			"source":              "OpenPGP keyring (" + format + ")",
		}
		if k.bits > 0 {
			params["bits"] = strconv.Itoa(k.bits)
		}
		if k.curve != "" {
			params["curve"] = k.curve
		}
		if k.usage != "" {
			params["usage"] = k.usage
		}
		if k.userID != "" {
			params["user_id"] = k.userID
		}
		ev := fmt.Sprintf("OpenPGP v%d %s key %s %s", k.version, k.role, k.algorithm, k.fingerprint)
		if k.bits > 0 {
			ev = fmt.Sprintf("OpenPGP v%d %s key %s %d-bit %s", k.version, k.role, k.algorithm, k.bits, k.fingerprint)
		}
		out = append(out, job.Finding{Type: TypeOpenPGPPublicKey, Path: p, Algorithm: k.algorithm, Params: params, Evidence: ev})
	}
	for i := range notes {
		notes[i] = p + ": " + notes[i]
	}
	return out, notes, nil
}

func dearmorPublicKeys(text string) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []byte
	blocks := 0
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "-----BEGIN PGP PUBLIC KEY BLOCK-----" {
			continue
		}
		i++
		for ; i < len(lines) && strings.Contains(lines[i], ":"); i++ {
		}
		var body strings.Builder
		ended := false
		for ; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if l == "-----END PGP PUBLIC KEY BLOCK-----" {
				ended = true
				break
			}
			if l == "" || (strings.HasPrefix(l, "=") && len(l) == 5) {
				continue
			}
			if strings.HasPrefix(l, "-----") {
				break
			}
			body.WriteString(l)
		}
		if !ended {
			return nil, errors.New("unterminated PGP PUBLIC KEY BLOCK")
		}
		b, err := base64.StdEncoding.DecodeString(body.String())
		if err != nil {
			return nil, errors.New("invalid base64 in PGP PUBLIC KEY BLOCK")
		}
		out = append(out, b...)
		blocks++
	}
	if blocks == 0 {
		return nil, errors.New("no PGP PUBLIC KEY BLOCK found")
	}
	return out, nil
}

const (
	pgpTagSecretKey    = 5
	pgpTagPublicKey    = 6
	pgpTagSecretSubkey = 7
	pgpTagUserID       = 13
	pgpTagPublicSubkey = 14
)

type pgpPacket struct {
	tag  int
	body []byte
}

// splitPGPPackets errors name offsets and tags only, never packet contents.
func splitPGPPackets(b []byte) ([]pgpPacket, error) {
	var out []pgpPacket
	for off := 0; off < len(b); {
		h := b[off]
		if h&0x80 == 0 {
			return nil, fmt.Errorf("malformed OpenPGP data: invalid packet header at offset %d", off)
		}
		var tag, hl int
		var n uint64
		short := fmt.Errorf("malformed OpenPGP data: truncated packet header at offset %d", off)
		if h&0x40 != 0 {
			tag = int(h & 0x3f)
			if off+1 >= len(b) {
				return nil, short
			}
			switch o1 := b[off+1]; {
			case o1 < 192:
				n, hl = uint64(o1), 2
			case o1 < 224:
				if off+2 >= len(b) {
					return nil, short
				}
				n, hl = (uint64(o1)-192)<<8+uint64(b[off+2])+192, 3
			case o1 == 255:
				if off+5 >= len(b) {
					return nil, short
				}
				n, hl = uint64(binary.BigEndian.Uint32(b[off+2:])), 6
			default:
				return nil, fmt.Errorf("malformed OpenPGP data: partial body length in packet tag %d at offset %d", tag, off)
			}
		} else {
			tag = int(h>>2) & 0x0f
			switch h & 3 {
			case 0:
				if off+1 >= len(b) {
					return nil, short
				}
				n, hl = uint64(b[off+1]), 2
			case 1:
				if off+2 >= len(b) {
					return nil, short
				}
				n, hl = uint64(binary.BigEndian.Uint16(b[off+1:])), 3
			case 2:
				if off+4 >= len(b) {
					return nil, short
				}
				n, hl = uint64(binary.BigEndian.Uint32(b[off+1:])), 5
			case 3:
				n, hl = uint64(len(b)-off-1), 1
			}
		}
		if n > uint64(len(b)-off-hl) {
			return nil, fmt.Errorf("malformed OpenPGP data: packet tag %d at offset %d overruns the data", tag, off)
		}
		out = append(out, pgpPacket{tag: tag, body: b[off+hl : off+hl+int(n)]})
		off += hl + int(n)
	}
	return out, nil
}

type pgpKey struct {
	role, algorithm, pgpName, curve, usage string
	version, algID, bits                   int
	created                                time.Time
	fingerprint, primary, userID           string
}

func pgpKeys(packets []pgpPacket) ([]pgpKey, []string) {
	var keys, cert []pgpKey
	var notes []string
	primary, uid := "", ""
	flush := func() {
		for i := range cert {
			cert[i].userID = uid
		}
		keys = append(keys, cert...)
		cert, uid = nil, ""
	}
	for i, pk := range packets {
		switch pk.tag {
		case pgpTagPublicKey, pgpTagPublicSubkey:
			role := "primary"
			if pk.tag == pgpTagPublicSubkey {
				role = "subkey"
			} else {
				flush()
				primary = ""
			}
			k, err := parsePGPKey(pk.body)
			if err != nil {
				notes = append(notes, fmt.Sprintf("%s key packet %d not parsed: %v", role, i, err))
				continue
			}
			k.role = role
			if role == "primary" {
				primary = k.fingerprint
			}
			k.primary = primary
			cert = append(cert, k)
		case pgpTagUserID:
			if uid == "" {
				uid = cleanUserID(pk.body)
			}
		}
	}
	flush()
	return keys, notes
}

func cleanUserID(b []byte) string {
	if !utf8.Valid(b) {
		return ""
	}
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, string(b))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return strings.TrimSpace(s)
}

var pgpAlgorithms = map[int]struct{ algorithm, name, usage string }{
	1:  {"RSA", "RSA (Encrypt or Sign)", ""},
	2:  {"RSA", "RSA Encrypt-Only", "encryption"},
	3:  {"RSA", "RSA Sign-Only", "signature"},
	16: {"ElGamal", "Elgamal (Encrypt-Only)", "encryption"},
	17: {"DSA", "DSA", "signature"},
	18: {"ECDH", "ECDH", "encryption"},
	19: {"ECDSA", "ECDSA", "signature"},
	22: {"EdDSA", "EdDSALegacy", "signature"},
	25: {"X25519", "X25519", "encryption"},
	26: {"X448", "X448", "encryption"},
	27: {"Ed25519", "Ed25519", "signature"},
	28: {"Ed448", "Ed448", "signature"},
}

var pgpCurves = map[string]struct {
	name string
	bits int
}{
	"2a8648ce3d030107":     {"P-256", 256},
	"2b81040022":           {"P-384", 384},
	"2b81040023":           {"P-521", 521},
	"2b2403030208010107":   {"brainpoolP256r1", 256},
	"2b240303020801010b":   {"brainpoolP384r1", 384},
	"2b240303020801010d":   {"brainpoolP512r1", 512},
	"2b06010401da470f01":   {"Ed25519Legacy", 256},
	"2b060104019755010501": {"Curve25519Legacy", 256},
}

// parsePGPKey handles v4/v6 (RFC 9580), v5 (LibrePGP) and legacy v2/v3 RSA keys.
func parsePGPKey(body []byte) (pgpKey, error) {
	var k pgpKey
	if len(body) < 6 {
		return k, errors.New("short key packet")
	}
	k.version = int(body[0])
	k.created = time.Unix(int64(binary.BigEndian.Uint32(body[1:5])), 0)
	var material []byte
	var h hash.Hash
	switch k.version {
	case 4:
		if len(body) > 0xffff {
			return k, errors.New("key packet too large")
		}
		k.algID, material = int(body[5]), body[6:]
		h = sha1.New()
		h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	case 5, 6:
		if len(body) < 10 {
			return k, errors.New("short key packet")
		}
		n := binary.BigEndian.Uint32(body[6:10])
		if uint64(n) != uint64(len(body)-10) {
			return k, errors.New("key material length mismatch")
		}
		k.algID, material = int(body[5]), body[10:]
		h = sha256.New()
		prefix := byte(0x9B)
		if k.version == 5 {
			prefix = 0x9A
		}
		h.Write([]byte{prefix})
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(body)))
		h.Write(l[:])
	case 2, 3:
		if len(body) < 8 {
			return k, errors.New("short key packet")
		}
		k.algID, material = int(body[7]), body[8:]
	default:
		return k, fmt.Errorf("unsupported key version %d", k.version)
	}
	if k.version < 4 && k.algID > 3 {
		return k, fmt.Errorf("v%d key with non-RSA algorithm %d", k.version, k.algID)
	}
	a, known := pgpAlgorithms[k.algID]
	if !known {
		a.algorithm = "OpenPGP algorithm " + strconv.Itoa(k.algID)
		a.name = a.algorithm
	}
	k.algorithm, k.pgpName, k.usage = a.algorithm, a.name, a.usage
	r := &mpiReader{b: material}
	switch k.algID {
	case 1, 2, 3:
		n, e := r.mpi(), r.mpi()
		if r.err != nil {
			return k, r.err
		}
		k.bits = new(big.Int).SetBytes(n).BitLen()
		if k.version < 4 {
			sum := md5.Sum(append(append([]byte{}, n...), e...))
			k.fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
		}
	case 16, 17:
		p := r.mpi()
		if r.err != nil {
			return k, r.err
		}
		k.bits = new(big.Int).SetBytes(p).BitLen()
	case 18, 19, 22:
		oid := r.oid()
		r.mpi()
		if r.err != nil {
			return k, r.err
		}
		if c, ok := pgpCurves[hex.EncodeToString(oid)]; ok {
			k.curve, k.bits = c.name, c.bits
		} else {
			k.curve = "OID " + oidString(oid)
		}
		if k.algID == 22 && k.curve == "Ed25519Legacy" {
			k.algorithm = "Ed25519"
		}
	case 25, 27:
		k.bits = 256
	case 26, 28:
		k.bits = 448
	}
	if h != nil {
		h.Write(body)
		k.fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	}
	return k, nil
}

type mpiReader struct {
	b   []byte
	err error
}

func (r *mpiReader) mpi() []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < 2 {
		r.err = errors.New("truncated MPI")
		return nil
	}
	n := (int(binary.BigEndian.Uint16(r.b)) + 7) / 8
	if len(r.b)-2 < n {
		r.err = errors.New("truncated MPI")
		return nil
	}
	v := r.b[2 : 2+n]
	r.b = r.b[2+n:]
	return v
}

func (r *mpiReader) oid() []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < 1 || r.b[0] == 0 || r.b[0] == 0xff || len(r.b)-1 < int(r.b[0]) {
		r.err = errors.New("invalid curve OID")
		return nil
	}
	n := int(r.b[0])
	v := r.b[1 : 1+n]
	r.b = r.b[1+n:]
	return v
}

func oidString(oid []byte) string {
	var id asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(append([]byte{0x06, byte(len(oid))}, oid...), &id); err != nil {
		return "unknown"
	}
	return id.String()
}
