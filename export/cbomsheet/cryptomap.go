// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package cbomsheet

import (
	"regexp"
	"strings"
)

// Primitive names exactly as Ruj_CryptoMap spells them.
const (
	PrimBlockCipher = "Block Cipher"
	PrimStream      = "Stream Cipher"
	PrimHash        = "Cryptographic Hash Function"
	PrimAsymmetric  = "Asymmetric Encryption"
	PrimSignature   = "Digital Signature Scheme"
	PrimDRBG        = "Deterministic Random Bit Generator (DRBG)"
	PrimMAC         = "Message Authentication Code (MAC)"
	PrimKDF         = "Key Derivation Function (KDF)"
	PrimAE          = "Authenticated Encryption (AE)"
	PrimNA          = "n/a"
)

// Purposes (Tujuan / Penggunaan Kriptografi). The first two match the template's sample rows.
const (
	PurposeConfidentiality = "Kerahsiaan (Confidentiality)"
	PurposeKeyExchange     = "Pertukaran/Persetujuan Kunci (Key Exchange/Key Agreement)"
	PurposeIntegrity       = "Integriti (Integrity)"
	PurposeAuthentication  = "Pengesahan (Authentication)"
	PurposeSignature       = "Tandatangan Digital (Digital Signature)"
	PurposeKeyDerivation   = "Terbitan Kunci (Key Derivation)"
)

// Role is how an algorithm is used where it was found.
type Role int

const (
	RoleNone          Role = iota
	RoleCertSignature      // signature algorithm of a certificate (the issuer's signature)
	RolePublicKey          // a certificate's or host's own public key
)

// Algo is the part of a CBOM algorithm component the map needs.
type Algo struct {
	Name      string // QSafe canonical name, e.g. AES-256-GCM, ECDH-P256, RSA-SHA256
	Primitive string
	ParamSet  string
	Curve     string
}

// Containers of a public key (Context.KeyFormat), as the CBOM names its key material format.
const (
	FormatX509    = "X.509"
	FormatOpenPGP = "OpenPGP"
	FormatOpenSSH = "OpenSSH"
	FormatPEM     = "PEM"
)

// Context is the protocol an algorithm was found in ("" when none).
type Context struct {
	Protocol  string // TLS, SSH, IKEv2, ...
	Version   string
	Role      Role
	KeyFormat string // container of the key or certificate, e.g. FormatOpenPGP
}

var keyFormatNotes = map[string]string{
	FormatOpenPGP: "OpenPGP public key (package signing)",
	FormatOpenSSH: "SSH public key",
	FormatPEM:     "PEM public key",
}

// Mapped is one algorithm placed on Ruj_CryptoMap.
type Mapped struct {
	Primitive string
	Algorithm string
	Size      string
	Purpose   string
	// InMap is false when the algorithm, or its size, is not listed in Ruj_CryptoMap.
	InMap bool
	Note  string
}

var (
	reSLH      = regexp.MustCompile(`^SLH-DSA-(?:(SHA2|SHAKE)-)?(\d+[sf])$`)
	reHashBits = regexp.MustCompile(`SHA-?(\d+)`)
	reSHA3     = regexp.MustCompile(`SHA3-?(224|256|384|512)`)
	reKEMSize  = regexp.MustCompile(`(?:MLKEM|KYBER)-?(512|768|1024)`)
)

var (
	sha2Sizes  = set("384", "512", "512/224", "512/256")
	sha3Sizes  = set("224", "256", "384", "512")
	kdfSizes   = set("224", "256", "384", "512", "512/224", "512/256")
	aesSizes   = set("128", "192", "256")
	mlkemSizes = set("512", "768", "1024")
	mldsaSizes = set("44", "65", "87")
	slhSizes   = set("128s", "192s", "256s", "128f", "192f", "256f")
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// MapAlgorithm places a QSafe algorithm on Ruj_CryptoMap. Algorithms the map does
// not list keep their real name under the closest primitive, with InMap false.
func MapAlgorithm(a Algo, ctx Context) Mapped {
	n := a.Name
	u := strings.ToUpper(n)
	m := map1(a, ctx, n, u)
	if f := keyFormatNotes[ctx.KeyFormat]; f != "" && ctx.Role == RolePublicKey {
		m.Note = strings.TrimSuffix(f+"; "+m.Note, "; ")
	}
	if m.Purpose == "" {
		m.Purpose = purpose(m.Primitive, ctx.Role)
	}
	return m
}

func map1(a Algo, ctx Context, n, u string) Mapped {
	tls := strings.EqualFold(ctx.Protocol, "TLS")
	switch {
	// Post-quantum and hybrid key establishment
	case strings.Contains(u, "KYBER"):
		return Mapped{PrimAsymmetric, "Kyber", kemSize(u, a.ParamSet), PurposeKeyExchange, false, "hibrid " + n + ": Kyber versi draf (sebelum piawaian ML-KEM) digabungkan dengan ECDH klasik"}
	case strings.Contains(u, "MLKEM"):
		size := kemSize(u, a.ParamSet)
		return Mapped{PrimAsymmetric, "ML-KEM", size, PurposeKeyExchange, mlkemSizes[size], "hibrid " + n + ": ML-KEM digabungkan dengan ECDH klasik"}
	case strings.HasPrefix(u, "ML-KEM-"):
		size := strings.TrimPrefix(n, "ML-KEM-")
		return Mapped{PrimAsymmetric, "ML-KEM", size, PurposeKeyExchange, mlkemSizes[size], ""}
	case strings.Contains(u, "SNTRUP761"):
		return Mapped{PrimAsymmetric, n, "", PurposeKeyExchange, false, "hibrid NTRU Prime digabungkan dengan X25519"}
	case strings.Contains(u, "FRODOKEM-"):
		alg := "FrodoKEM"
		if strings.Contains(u, "EFRODOKEM-") {
			alg = "eFrodoKEM"
		}
		return pqKEM(alg, a.ParamSet, n, true)
	case strings.Contains(u, "HQC-"):
		return pqKEM("HQC", a.ParamSet, n, aesSizes[a.ParamSet])
	case strings.Contains(u, "MCELIECE-"):
		m := pqKEM("mcelience", a.ParamSet, n, true)
		if m.Note == "" {
			m.Note = "Classic McEliece (ejaan mengikut Ruj_CryptoMap)"
		}
		return m
	case strings.Contains(u, "NTRU-HPS-"):
		return pqKEM("NTRUHPS", a.ParamSet, n, true)
	case strings.Contains(u, "NTRU-HRSS-"):
		return pqKEM("NTRUHRSS", a.ParamSet, n, true)

	// Post-quantum signatures
	case strings.HasPrefix(u, "ML-DSA-"):
		size := strings.TrimPrefix(n, "ML-DSA-")
		return Mapped{PrimSignature, "ML-DSA", size, "", mldsaSizes[size], ""}
	case reSLH.MatchString(n):
		s := reSLH.FindStringSubmatch(n)
		if s[1] == "" {
			return Mapped{PrimSignature, "SLH-DSA", s[2], "", false, "varian hash (SHA2 atau SHAKE) tidak dapat dikenal pasti"}
		}
		return Mapped{PrimSignature, "SLH-DSA-" + s[1], s[2], "", slhSizes[s[2]], ""}
	case strings.HasPrefix(u, "FN-DSA-"):
		size := strings.TrimPrefix(n, "FN-DSA-")
		return Mapped{PrimSignature, "Falcon", size, "", size == "512" || size == "1024", ""}

	case u == "LMS" || u == "XMSS" || u == "XMSSMT":
		return Mapped{PrimSignature, n, a.ParamSet, "", true, ""}

	// Classical public key
	case u == "SM2":
		if a.Primitive == "signature" || a.Primitive == "" {
			return Mapped{PrimSignature, "ShangMi2 (SM2)", a.ParamSet, "", true, ""}
		}
		return Mapped{PrimAsymmetric, "ShangMi2 (SM2)", a.ParamSet, PurposeKeyExchange, false, "SM2 digunakan untuk " + primitiveTerm(a.Primitive) + "; Ruj_CryptoMap hanya menyenaraikan SM2 sebagai digital signature"}
	case strings.HasPrefix(u, "ECIES"):
		return Mapped{PrimAsymmetric, "ECIES-KEM", curveSize(a), PurposeKeyExchange, true, ""}
	case strings.HasPrefix(u, "ELGAMAL"):
		return Mapped{PrimAsymmetric, "ElGamal", a.ParamSet, "", false, "ElGamal klasik; Ruj_CryptoMap hanya menyenaraikan Exponential ElGamal Encryption"}
	case u == "EDDSA":
		return Mapped{PrimSignature, "EdDSA", a.ParamSet, "", false, ""}
	case u == "ED25519" || u == "ED448":
		return Mapped{PrimSignature, "EdDSA (" + n + ")", a.ParamSet, "", false, ""}
	case u == "X25519" || u == "X448":
		return Mapped{PrimAsymmetric, ecdhEE, n, PurposeKeyExchange, true, ""}
	case u == "ECDHE" || strings.HasPrefix(u, "ECDH-"):
		return Mapped{PrimAsymmetric, ecdhEE, curveSize(a), PurposeKeyExchange, true, ""}
	case u == "DH" || u == "DH-GEX" || strings.HasPrefix(u, "DH-"):
		return Mapped{PrimAsymmetric, dhEE, a.ParamSet, PurposeKeyExchange, true, ""}
	case strings.HasPrefix(u, "ECDSA"):
		m := Mapped{PrimSignature, "Elliptic Curve Digital Signature Algorithm (ECDSA)", curveSize(a), "", true, ""}
		if h := hashName(n); h != "" {
			m.Note = "menggunakan " + h
		}
		return m
	case strings.HasPrefix(u, "RSASSA-PSS"):
		m := Mapped{PrimSignature, "RSA-PSS (RSA-Probabilistic Signature Scheme)", "", "", true, ""}
		if h := hashName(n); h != "" {
			m.Note = "menggunakan " + h
		}
		return m
	case strings.HasPrefix(u, "RSA-OAEP"):
		return Mapped{PrimAsymmetric, "RSA-OAEP", a.ParamSet, PurposeKeyExchange, true, ""}
	case strings.HasPrefix(u, "RSA-KEM"):
		return Mapped{PrimAsymmetric, "RSA-KEM", a.ParamSet, PurposeKeyExchange, true, ""}
	case strings.HasPrefix(u, "RSA-SHA"):
		return Mapped{PrimSignature, "RSA PKCS#1 v1.5", "", "", false, "menggunakan " + hashName(n)}
	case u == "RSA" || strings.HasPrefix(u, "RSA-"):
		size := a.ParamSet
		if a.Primitive == "pke" && ctx.Role != RolePublicKey {
			return Mapped{PrimAsymmetric, "RSA PKCS#1 v1.5", size, PurposeKeyExchange, false, "RSA key transport, tanpa forward secrecy"}
		}
		m := Mapped{PrimSignature, "RSA", size, "", false, ""}
		if ctx.Role == RolePublicKey && (ctx.KeyFormat == FormatX509 || strings.EqualFold(ctx.Protocol, "TLS")) {
			m.Note = "RSA public key; untuk TLS 1.3, handshake signature menggunakan RSA-PSS"
		}
		return m
	case u == "DSA" || strings.HasPrefix(u, "DSA-"):
		return Mapped{PrimSignature, "DSA", a.ParamSet, "", false, "usang"}

	// Random bit generators and key derivation
	case strings.Contains(u, "DRBG"):
		return mapDRBG(a, u)
	case strings.HasPrefix(u, "PBKDF2") || strings.HasPrefix(u, "SCRAM-"):
		m := Mapped{PrimKDF, "PBDKF2-HMAC-SHA", a.ParamSet, "", kdfSizes[a.ParamSet] && !strings.Contains(u, "SHA3"), ""}
		if strings.Contains(u, "SHA3") {
			m.Algorithm, m.InMap = "PBDKF2-HMAC-SHA3", sha3Sizes[a.ParamSet]
		}
		if strings.HasPrefix(u, "SCRAM-") {
			m.Note = n + ": kata laluan disimpan menggunakan PBKDF2-HMAC"
		}
		return m
	case strings.HasPrefix(u, "HKDF"):
		m := Mapped{PrimKDF, "Two Step HMAC-KDF-SHA", a.ParamSet, "", kdfSizes[a.ParamSet] && !strings.Contains(u, "SHA3"), "HKDF (RFC 5869)"}
		if strings.Contains(u, "SHA3") {
			m.Algorithm, m.InMap = "Two Step HMAC-KDF-SHA3", sha3Sizes[a.ParamSet]
		}
		return m
	case strings.HasPrefix(u, "ARGON2"):
		return Mapped{PrimKDF, "Argon", n, "", true, ""}
	case u == "BCRYPT" || u == "SCRYPT":
		return Mapped{PrimKDF, n, "", "", true, ""}

	// Symmetric ciphers
	case u == "CHACHA20-POLY1305":
		return Mapped{PrimAE, "ChaCha20-Poly1305", "256", "", true, ""}
	case u == "XCHACHA20-POLY1305":
		return Mapped{PrimAE, "XChaCha20-Poly1305", "256", "", true, ""}
	case u == "CHACHA20":
		return Mapped{PrimStream, "ChaCha20", "256", "", true, ""}
	case u == "XCHACHA20":
		return Mapped{PrimStream, "XChaCha20", "256", "", false, ""}
	case u == "AES-CMAC":
		return Mapped{PrimMAC, "CMAC", "", "", true, ""}
	case u == "AES-GMAC":
		return Mapped{PrimMAC, "GMAC", "", "", true, ""}
	case u == "AES-XCBC":
		return Mapped{PrimMAC, "XCBC-MAC", "", "", true, ""}
	case strings.HasPrefix(u, "AES"):
		size, mode := a.ParamSet, modeOf(u)
		switch mode {
		case "GCM":
			return Mapped{PrimAE, "AES-GCM", size, "", aesSizes[size], ""}
		case "CCM":
			return Mapped{PrimAE, "AES-CCM", size, "", aesSizes[size], ""}
		case "XTS":
			return Mapped{PrimBlockCipher, "XTS-AES", size, "", size == "128" || size == "256", ""}
		case "GCM-SIV":
			return Mapped{PrimAE, "AES-GCM-SIV", size, "", size == "128" || size == "256", ""}
		case "SIV":
			return Mapped{PrimAE, "AES-SIV-CMAC", size, "", true, ""}
		case "OCB":
			return Mapped{PrimAE, "AES-OCB", size, "", false, ""}
		}
		m := Mapped{PrimBlockCipher, "AES", size, "", aesSizes[size], ""}
		if mode != "" {
			m.Note = "mod operasi " + mode
		}
		return m
	case strings.HasPrefix(u, "CAMELLIA"):
		size, mode := a.ParamSet, modeOf(u)
		if mode == "GCM" {
			return Mapped{PrimAE, "Camellia-GCM", size, "", false, ""}
		}
		return Mapped{PrimBlockCipher, "Camellia", size, "", aesSizes[size], ""}
	case strings.HasPrefix(u, "SM4"):
		m := Mapped{PrimBlockCipher, "SM4", "128", "", false, ""}
		if mode := modeOf(u); mode != "" {
			m.Note = "mod operasi " + mode
			if mode == "GCM" || mode == "CCM" {
				m.Primitive = PrimAE
			}
		}
		return m
	case u == "3DES" || u == "DES" || u == "BLOWFISH":
		return Mapped{PrimBlockCipher, n, a.ParamSet, "", false, "usang"}
	case u == "RC4":
		return Mapped{PrimStream, "RC4", "", "", false, "telah dipecahkan secara klasik"}

	// MACs and KDFs
	case strings.HasPrefix(u, "PRF-HMAC-"):
		return Mapped{PrimKDF, "PRF " + strings.TrimPrefix(n, "PRF-"), hashBits(n), "", false, "PRF bagi IKE"}
	case strings.HasPrefix(u, "HMAC-"):
		m := Mapped{PrimMAC, "HMAC", hashBits(n), "", true, "menggunakan " + hashName(n)}
		if strings.Contains(u, "MD5") || strings.Contains(u, "SHA1") {
			m.Note += " (usang)"
		}
		return m
	case strings.HasPrefix(u, "KMAC"):
		return Mapped{PrimMAC, "KMAC", strings.TrimPrefix(u, "KMAC"), "", true, ""}
	case strings.HasPrefix(u, "UMAC-"):
		return Mapped{PrimMAC, "UMAC", strings.TrimPrefix(n, "UMAC-"), "", true, ""}
	case u == "POLY1305":
		return Mapped{PrimMAC, "Poly1305", "", "", true, ""}

	// Hashes. In a TLS suite the hash drives the key schedule, so it is a KDF there.
	case a.Primitive == "hash" && tls && strings.HasPrefix(u, "SHA-"):
		size := strings.TrimPrefix(n, "SHA-")
		if ctx.Version == "1.3" {
			return Mapped{PrimKDF, "Two Step HMAC-KDF-SHA", size, "", kdfSizes[size], "HKDF dalam key schedule TLS 1.3"}
		}
		return Mapped{PrimKDF, "TLS PRF (HMAC-" + n + ")", size, "", false, "PRF bagi TLS " + ctx.Version}
	case strings.HasPrefix(u, "SHA3-"):
		size := strings.TrimPrefix(n, "SHA3-")
		return Mapped{PrimHash, "SHA3", size, "", sha3Sizes[size], ""}
	case u == "SM3":
		return Mapped{PrimHash, "SM3", "256", "", true, ""}
	case u == "SHA-1" || u == "MD5":
		return Mapped{PrimHash, n, a.ParamSet, "", false, "telah dipecahkan secara klasik"}
	case strings.HasPrefix(u, "SHA-"):
		size := strings.TrimPrefix(n, "SHA-")
		m := Mapped{PrimHash, "SHA2", size, "", sha2Sizes[size], ""}
		if !m.InMap {
			m.Note = "saiz " + size + " tidak tersenarai dalam Ruj_CryptoMap"
		}
		return m
	case strings.HasPrefix(u, "BLAKE2"):
		return Mapped{PrimHash, n, a.ParamSet, "", false, ""}
	}
	return Mapped{PrimNA, n, a.ParamSet, "", false, "algoritma tidak dapat dikenal pasti; sila semak secara manual"}
}

const (
	ecdhEE = "ECDH Ephemeral-Ephemeral (C(2e, 0s))"
	dhEE   = "DH Ephemeral-Ephemeral (C(2e, 0s))"
)

func primitiveTerm(p string) string {
	switch p {
	case "key-agree":
		return "key agreement"
	case "pke":
		return "public key encryption"
	}
	return p
}

func pqKEM(alg, size, name string, inMap bool) Mapped {
	m := Mapped{PrimAsymmetric, alg, size, PurposeKeyExchange, inMap, ""}
	for _, p := range []string{"X25519-", "X448-", "P256-", "P384-", "P521-"} {
		if strings.HasPrefix(strings.ToUpper(name), p) {
			m.Note = "hibrid " + name + ": " + alg + " digabungkan dengan ECDH klasik"
		}
	}
	return m
}

func mapDRBG(a Algo, u string) Mapped {
	size := a.ParamSet
	switch {
	case strings.HasPrefix(u, "AES"):
		return Mapped{PrimDRBG, "AES-CTR-DRBG", size, "", aesSizes[size], ""}
	case strings.HasPrefix(u, "HMAC-DRBG"):
		return Mapped{PrimDRBG, "HMAC-SHA2-DRBG", size, "", kdfSizes[size] && !strings.Contains(u, "SHA3"), ""}
	}
	return Mapped{PrimDRBG, "SHA2-DRBG", size, "", kdfSizes[size] && !strings.Contains(u, "SHA3"), ""}
}

func purpose(prim string, role Role) string {
	switch prim {
	case PrimBlockCipher, PrimStream, PrimAE:
		return PurposeConfidentiality
	case PrimAsymmetric:
		return PurposeKeyExchange
	case PrimSignature:
		if role == RoleCertSignature {
			return PurposeSignature
		}
		return PurposeAuthentication
	case PrimMAC, PrimHash:
		return PurposeIntegrity
	case PrimKDF:
		return PurposeKeyDerivation
	}
	return ""
}

func curveSize(a Algo) string {
	if a.Curve != "" {
		return a.Curve
	}
	return a.ParamSet
}

func kemSize(u, paramSet string) string {
	if m := reKEMSize.FindStringSubmatch(u); m != nil {
		return m[1]
	}
	return paramSet
}

func modeOf(u string) string {
	for _, m := range []string{"GCM-SIV", "GCM", "CCM", "XTS", "OCB", "SIV", "CBC", "CTR", "CFB", "OFB", "ECB"} {
		if strings.HasSuffix(u, "-"+m) {
			return m
		}
	}
	return ""
}

// hashName turns RSA-SHA256 / HMAC-SHA512 / ECDSA-SHA384 into SHA-256 style names.
func hashName(n string) string {
	u := strings.ToUpper(n)
	switch {
	case strings.Contains(u, "MD5"):
		return "MD5"
	case strings.Contains(u, "SM3"):
		return "SM3"
	case strings.HasSuffix(u, "SHA1"):
		return "SHA-1"
	}
	if m := reSHA3.FindStringSubmatch(u); m != nil {
		return "SHA3-" + m[1]
	}
	if m := reHashBits.FindStringSubmatch(u); m != nil {
		return "SHA-" + m[1]
	}
	return ""
}

func hashBits(n string) string {
	h := hashName(n)
	switch h {
	case "SHA-1":
		return "160"
	case "MD5":
		return "128"
	case "SM3":
		return "256"
	}
	if i := strings.IndexByte(h, '-'); i >= 0 {
		return h[i+1:]
	}
	return h
}
