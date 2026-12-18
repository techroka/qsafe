// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import (
	"regexp"
	"strconv"
	"strings"
)

// Quantum risk classes (property qsafe:quantum-risk).
const (
	RiskVulnerable = "quantum-vulnerable" // broken by Shor (RSA, ECC, DH, DSA, EdDSA, X25519)
	RiskWeakened   = "quantum-weakened"   // security margin reduced by Grover/BHT (AES-128, SHA-256)
	RiskResistant  = "quantum-resistant"  // symmetric/hash with adequate margin (AES-256, SHA-384+)
	RiskPQC        = "pqc"                // NIST post-quantum (ML-KEM, ML-DSA, SLH-DSA, FN-DSA)
	RiskPQCHybrid  = "pqc-hybrid"         // classical + PQC hybrid (X25519MLKEM768)
	RiskUnknown    = "unknown"
)

// Classical status (property qsafe:classical-status).
const (
	ClassicalDeprecated = "deprecated"
	ClassicalBroken     = "broken"
)

// riskRank orders risks from best (0) to worst.
var riskRank = map[string]int{RiskPQC: 0, RiskResistant: 1, RiskPQCHybrid: 2, RiskUnknown: 3, RiskWeakened: 4, RiskVulnerable: 5}

// WorseRisk returns the worse of two risk classes.
func WorseRisk(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if riskRank[b] > riskRank[a] {
		return b
	}
	return a
}

// Hints tell the classifier how an ambiguous name is used.
const (
	HintNone      = ""
	HintCipher    = "cipher"
	HintMAC       = "mac"
	HintHash      = "hash"
	HintKeyAgree  = "key-agree"
	HintSignature = "signature"
	HintPKE       = "pke"
	HintIKE       = "ike-transform"
)

// Classification is the normalised identity and quantum risk of an algorithm.
type Classification struct {
	Canonical       string
	Primitive       string // CycloneDX algorithmProperties.primitive
	ParamSet        string
	Curve           string
	Mode            string
	Family          string
	Risk            string
	Reason          string
	NISTLevel       *int
	ClassicalStatus string
}

func lvl(n int) *int { return &n }

var (
	reNum       = regexp.MustCompile(`\d+`)
	reMLKEM     = regexp.MustCompile(`(?:mlkem|kyber)(512|768|1024)`)
	reMLDSA     = regexp.MustCompile(`(?:mldsa)(44|65|87)|dilithium([235])`)
	reSLH       = regexp.MustCompile(`(?:slhdsa|sphincs\+?)(sha2|shake)?(128|192|256)([sf])?`)
	reFNDSA     = regexp.MustCompile(`(?:fndsa|falcon)(512|1024)`)
	reCurve     = regexp.MustCompile(`(?:nistp|secp|p|ecp|prime)(256|384|521|224|192)(?:r1|v1)?`)
	reBrainpool = regexp.MustCompile(`brainpoolp(256|384|512)r1`)
	reDHGroup   = regexp.MustCompile(`diffiehellmangroup(\d+)`)
	reModp      = regexp.MustCompile(`(?:modp|ffdhe)(\d+)`)
	reAES       = regexp.MustCompile(`aes(128|192|256)`)
	reCamellia  = regexp.MustCompile(`camellia(128|192|256)`)
	reHashSHA2  = regexp.MustCompile(`sha2?(224|256|384|512)`)
	reHashSHA3  = regexp.MustCompile(`sha3(224|256|384|512)`)
	reSHA512t   = regexp.MustCompile(`sha2?512(224|256)`)
	reFrodo     = regexp.MustCompile(`(e?)frodo(?:kem)?(640|976|1344)(aes|shake)?`)
	reHQC       = regexp.MustCompile(`hqc(?:kem)?(128|192|256)`)
	reMcEliece  = regexp.MustCompile(`mceliece(348864|460896|6688128|6960119|8192128)(f?)`)
	reNTRU      = regexp.MustCompile(`ntru(hps2048509|hps2048677|hps4096821|hrss701|hrss1373)`)
	reKMAC      = regexp.MustCompile(`kmac(128|256)`)
	reArgon2    = regexp.MustCompile(`argon2(id|i|d)?`)
	reSigHash   = regexp.MustCompile(`sha(1|224|256|384|512)withrsa|rsasha2?(1|256|384|512)|rsapss(?:sha)?(256|384|512)?|sha(1|224|256|384|512)rsa`)
	reECDSAHash = regexp.MustCompile(`ecdsawithsha(1|224|256|384|512)|sha(1|224|256|384|512)withecdsa|ecdsasha(1|256|384|512)`)
)

var dhGroupBits = map[string]int{"1": 1024, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}

var ntruSets = map[string]struct {
	name, param string
	level       int
}{
	"hps2048509": {"NTRU-HPS-2048-509", "2048-509", 1}, "hps2048677": {"NTRU-HPS-2048-677", "2048-677", 3},
	"hps4096821": {"NTRU-HPS-4096-821", "4096-821", 5}, "hrss701": {"NTRU-HRSS-701", "701", 3}, "hrss1373": {"NTRU-HRSS-1373", "1373", 5},
}

var mcElieceLevels = map[string]int{"348864": 1, "460896": 3, "6688128": 5, "6960119": 5, "8192128": 5}

var curveNames = map[string]string{"256": "P-256", "384": "P-384", "521": "P-521", "224": "P-224", "192": "P-192"}

func compact(s string) string {
	s = strings.ToLower(s)
	if i := strings.IndexByte(s, '@'); i > 0 {
		s = s[:i]
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Classify normalises an algorithm name and assigns its quantum risk. bits is
// the key/parameter size when known (0 otherwise).
func Classify(raw, hint string, bits int) Classification {
	c := compact(raw)
	switch {
	case c == "":
		return Classification{Canonical: strings.TrimSpace(raw), Risk: RiskUnknown, Primitive: "unknown"}

	// --- Post-quantum and hybrids ------------------------------------------
	case strings.Contains(c, "sntrup761"):
		return Classification{Canonical: "sntrup761x25519-sha512", Primitive: "kem", Family: "NTRU Prime", Risk: RiskPQCHybrid,
			Reason: "hybrid of Streamlined NTRU Prime (not NIST standardised) with X25519"}
	case reMLKEM.MatchString(c) && (strings.Contains(c, "x25519") || strings.Contains(c, "secp") || strings.Contains(c, "curve25519") || strings.Contains(c, "p256") || strings.Contains(c, "p384")):
		n := reMLKEM.FindStringSubmatch(c)[1]
		name := "X25519MLKEM" + n
		switch {
		case strings.Contains(c, "secp256r1") || strings.Contains(c, "p256"):
			name = "SecP256r1MLKEM" + n
		case strings.Contains(c, "secp384r1") || strings.Contains(c, "p384"):
			name = "SecP384r1MLKEM" + n
		}
		if strings.Contains(c, "kyber") {
			name = "X25519Kyber" + n + "Draft00"
		}
		return Classification{Canonical: name, Primitive: "kem", ParamSet: n, Family: "ML-KEM", Risk: RiskPQCHybrid,
			Reason: "hybrid key exchange: ML-KEM-" + n + " (FIPS 203) combined with classical ECDH", NISTLevel: mlkemLevel(n)}
	case reMLKEM.MatchString(c):
		n := reMLKEM.FindStringSubmatch(c)[1]
		return Classification{Canonical: "ML-KEM-" + n, Primitive: "kem", ParamSet: n, Family: "ML-KEM", Risk: RiskPQC,
			Reason: "NIST FIPS 203 post-quantum KEM", NISTLevel: mlkemLevel(n)}
	case reMLDSA.MatchString(c):
		m := reMLDSA.FindStringSubmatch(c)
		n := m[1]
		if n == "" {
			n = map[string]string{"2": "44", "3": "65", "5": "87"}[m[2]]
		}
		return Classification{Canonical: "ML-DSA-" + n, Primitive: "signature", ParamSet: n, Family: "ML-DSA", Risk: RiskPQC,
			Reason: "NIST FIPS 204 post-quantum signature", NISTLevel: lvl(map[string]int{"44": 2, "65": 3, "87": 5}[n])}
	case reSLH.MatchString(c):
		m := reSLH.FindStringSubmatch(c)
		name := "SLH-DSA-"
		if m[1] != "" {
			name += strings.ToUpper(m[1]) + "-"
		}
		name += m[2] + m[3]
		return Classification{Canonical: name, Primitive: "signature", ParamSet: m[2] + m[3], Family: "SLH-DSA", Risk: RiskPQC,
			Reason: "NIST FIPS 205 post-quantum hash-based signature", NISTLevel: lvl(map[string]int{"128": 1, "192": 3, "256": 5}[m[2]])}
	case reFNDSA.MatchString(c):
		n := reFNDSA.FindStringSubmatch(c)[1]
		return Classification{Canonical: "FN-DSA-" + n, Primitive: "signature", ParamSet: n, Family: "FN-DSA", Risk: RiskPQC,
			Reason: "NIST post-quantum signature (Falcon)", NISTLevel: lvl(map[string]int{"512": 1, "1024": 5}[n])}
	case reFrodo.MatchString(c):
		m := reFrodo.FindStringSubmatch(c)
		name := m[1] + "FrodoKEM-" + m[2]
		if m[3] != "" {
			name += "-" + strings.ToUpper(m[3])
		}
		return pqKEM(c, name, m[2], "FrodoKEM", "post-quantum KEM based on plain LWE (ISO/IEC candidate, not NIST standardised)",
			map[string]int{"640": 1, "976": 3, "1344": 5}[m[2]])
	case reHQC.MatchString(c):
		n := reHQC.FindStringSubmatch(c)[1]
		return pqKEM(c, "HQC-"+n, n, "HQC", "code-based post-quantum KEM selected by NIST in 2025 (standard pending)",
			map[string]int{"128": 1, "192": 3, "256": 5}[n])
	case reMcEliece.MatchString(c):
		m := reMcEliece.FindStringSubmatch(c)
		return pqKEM(c, "Classic-McEliece-"+m[1]+m[2], m[1]+m[2], "Classic McEliece",
			"code-based post-quantum KEM (ISO/IEC candidate, not NIST standardised)", mcElieceLevels[m[1]])
	case reNTRU.MatchString(c):
		set := ntruSets[reNTRU.FindStringSubmatch(c)[1]]
		return pqKEM(c, set.name, set.param, "NTRU", "lattice-based post-quantum KEM (NIST round 3 finalist, not standardised)", set.level)
	case strings.Contains(c, "xmssmt"):
		return statefulHBS("XMSSMT")
	case strings.Contains(c, "xmss"):
		return statefulHBS("XMSS")
	case strings.HasPrefix(c, "lms") || strings.Contains(c, "hsslms"):
		return statefulHBS("LMS")

	// --- Key derivation and password hashing -------------------------------
	case strings.Contains(c, "pbkdf2") || strings.HasPrefix(c, "scram"):
		h := hashOf(c)
		name := "PBKDF2"
		if h.Canonical != "" {
			name += "-HMAC-" + strings.ReplaceAll(h.Canonical, "-", "")
		}
		if strings.HasPrefix(c, "scram") {
			name = strings.TrimSuffix("SCRAM-"+h.Canonical, "-")
		}
		return passwordKDF(name, "PBKDF2", h.ParamSet)
	case strings.HasPrefix(c, "scrypt"):
		return passwordKDF("scrypt", "scrypt", "")
	case strings.HasPrefix(c, "bcrypt"):
		return passwordKDF("bcrypt", "bcrypt", "")
	case reArgon2.MatchString(c):
		return passwordKDF("Argon2"+reArgon2.FindStringSubmatch(c)[1], "Argon2", "")
	case strings.Contains(c, "hkdf"):
		h := hashOf(c)
		name := "HKDF"
		if h.Canonical != "" {
			name += "-" + strings.ReplaceAll(h.Canonical, "-", "")
		}
		return Classification{Canonical: name, Primitive: "kdf", ParamSet: h.ParamSet, Family: "HKDF", Risk: RiskResistant,
			Reason: "HMAC-based KDF: Grover only halves key search"}
	case strings.Contains(c, "drbg"):
		return drbg(c)

	// --- Classical public-key: broken by Shor -----------------------------
	case strings.Contains(c, "sm2"):
		cl := Classification{Canonical: "SM2", Primitive: "signature", Curve: "SM2", ParamSet: "256", Family: "SM2"}
		switch hint {
		case HintKeyAgree:
			cl.Primitive = "key-agree"
		case HintPKE:
			cl.Primitive = "pke"
		}
		return shor(cl)
	case strings.Contains(c, "ecies"):
		cl := Classification{Canonical: "ECIES", Primitive: "pke", Family: "ECIES"}
		if curve := curveOf(c, bits); curve != "" {
			cl.Canonical, cl.Curve, cl.ParamSet = "ECIES-"+strings.ReplaceAll(curve, "-", ""), curve, strings.TrimPrefix(curve, "P-")
		}
		return shor(cl)
	case strings.Contains(c, "ed25519"):
		return shor(Classification{Canonical: "Ed25519", Primitive: "signature", Curve: "Curve25519", ParamSet: "256", Family: "EdDSA"})
	case strings.Contains(c, "ed448"):
		return shor(Classification{Canonical: "Ed448", Primitive: "signature", Curve: "Curve448", ParamSet: "448", Family: "EdDSA"})
	case strings.Contains(c, "x25519") || strings.Contains(c, "curve25519"):
		return shor(Classification{Canonical: "X25519", Primitive: "key-agree", Curve: "Curve25519", ParamSet: "256", Family: "ECDH"})
	case strings.Contains(c, "x448") || strings.Contains(c, "curve448"):
		return shor(Classification{Canonical: "X448", Primitive: "key-agree", Curve: "Curve448", ParamSet: "448", Family: "ECDH"})
	case strings.Contains(c, "ecdsa") || (strings.Contains(c, "idecpublickey") && hint != HintKeyAgree) || (hint == HintSignature && c == "ec"):
		cl := Classification{Canonical: "ECDSA", Primitive: "signature", Family: "ECDSA"}
		if m := reBrainpool.FindStringSubmatch(c); m != nil {
			cl.Canonical, cl.Curve, cl.ParamSet = "ECDSA-brainpoolP"+m[1]+"r1", "brainpoolP"+m[1]+"r1", m[1]
		} else if m := reECDSAHash.FindStringSubmatch(c); m != nil {
			h := firstNonEmpty(m[1:]...)
			cl.Canonical = "ECDSA-SHA" + h
			if h == "1" {
				cl.Canonical = "ECDSA-SHA1"
				cl.ClassicalStatus = ClassicalDeprecated
			}
		} else if curve := curveOf(c, bits); curve != "" {
			cl.Canonical, cl.Curve, cl.ParamSet = "ECDSA-"+strings.ReplaceAll(curve, "-", ""), curve, strings.TrimPrefix(curve, "P-")
		}
		return shor(cl)
	case strings.Contains(c, "ecdh") || strings.HasPrefix(c, "ecp") || reBrainpool.MatchString(c) ||
		((hint == HintKeyAgree || hint == HintIKE) && reCurve.MatchString(c)) || c == "secp256r1" || c == "secp384r1" || c == "secp521r1" || c == "prime256v1":
		cl := Classification{Canonical: "ECDHE", Primitive: "key-agree", Family: "ECDH"}
		if m := reBrainpool.FindStringSubmatch(c); m != nil {
			cl.Canonical, cl.Curve, cl.ParamSet = "ECDH-brainpoolP"+m[1]+"r1", "brainpoolP"+m[1]+"r1", m[1]
		} else if curve := curveOf(c, bits); curve != "" {
			cl.Canonical, cl.Curve, cl.ParamSet = "ECDH-"+strings.ReplaceAll(curve, "-", ""), curve, strings.TrimPrefix(curve, "P-")
		}
		return shor(cl)
	case strings.Contains(c, "diffiehellman") || reModp.MatchString(c) || c == "dhe" || c == "dh" || c == "edh" || strings.HasPrefix(c, "dhe") && hint == HintKeyAgree:
		cl := Classification{Canonical: "DH", Primitive: "key-agree", Family: "FFDH"}
		b := bits
		if m := reDHGroup.FindStringSubmatch(c); m != nil {
			b = dhGroupBits[m[1]]
		} else if m := reModp.FindStringSubmatch(c); m != nil {
			b, _ = strconv.Atoi(m[1])
		}
		if strings.Contains(c, "groupexchange") {
			cl.Canonical = "DH-GEX"
		}
		if b > 0 {
			cl.Canonical, cl.ParamSet = "DH-"+strconv.Itoa(b), strconv.Itoa(b)
			if b < 2048 {
				cl.ClassicalStatus = ClassicalDeprecated
			}
		}
		if strings.Contains(c, "sha1") || strings.HasSuffix(c, "group1") {
			cl.ClassicalStatus = ClassicalDeprecated
		}
		return shor(cl)
	case strings.Contains(c, "elgamal"):
		cl := Classification{Canonical: "ElGamal", Primitive: "pke", Family: "ElGamal"}
		if bits > 0 {
			cl.Canonical, cl.ParamSet = "ElGamal-"+strconv.Itoa(bits), strconv.Itoa(bits)
			if bits < 2048 {
				cl.ClassicalStatus = ClassicalDeprecated
			}
		}
		return shor(cl)
	case strings.Contains(c, "eddsa"):
		return shor(Classification{Canonical: "EdDSA", Primitive: "signature", Family: "EdDSA"})
	case strings.Contains(c, "rsa") && (strings.Contains(c, "oaep") || strings.Contains(c, "rsakem")):
		cl := Classification{Canonical: "RSA-OAEP", Primitive: "pke", Family: "RSA"}
		if strings.Contains(c, "rsakem") {
			cl.Canonical, cl.Primitive = "RSA-KEM", "kem"
		}
		if bits > 0 {
			cl.Canonical, cl.ParamSet = cl.Canonical+"-"+strconv.Itoa(bits), strconv.Itoa(bits)
			if bits < 2048 {
				cl.ClassicalStatus = ClassicalDeprecated
			}
		}
		return shor(cl)
	case strings.Contains(c, "rsa"):
		cl := Classification{Canonical: "RSA", Primitive: "pke", Family: "RSA"}
		if m := reSigHash.FindStringSubmatch(c); m != nil {
			h := firstNonEmpty(m[1:]...)
			cl.Primitive = "signature"
			if strings.Contains(c, "pss") {
				cl.Canonical = "RSASSA-PSS"
				if h != "" {
					cl.Canonical += "-SHA" + h
				}
			} else {
				cl.Canonical = "RSA-SHA" + h
			}
			if h == "1" {
				cl.Canonical = "RSA-SHA1"
				cl.ClassicalStatus = ClassicalDeprecated
			}
		} else if c == "sshrsa" {
			cl.Canonical, cl.Primitive, cl.ClassicalStatus = "RSA-SHA1", "signature", ClassicalDeprecated
		} else if bits > 0 {
			cl.Canonical = "RSA-" + strconv.Itoa(bits)
		} else if m := reNum.FindString(c); m != "" && len(m) >= 4 {
			bits, _ = strconv.Atoi(m)
			cl.Canonical = "RSA-" + m
		}
		if hint == HintSignature && cl.Primitive == "pke" && bits == 0 {
			cl.Primitive = "signature"
		}
		if bits > 0 {
			cl.ParamSet = strconv.Itoa(bits)
			if bits < 2048 {
				cl.ClassicalStatus = ClassicalDeprecated
			}
		}
		return shor(cl)
	case strings.Contains(c, "dsa") || c == "sshdss" || c == "dss":
		cl := Classification{Canonical: "DSA", Primitive: "signature", Family: "DSA", ClassicalStatus: ClassicalDeprecated}
		if bits > 0 {
			cl.Canonical, cl.ParamSet = "DSA-"+strconv.Itoa(bits), strconv.Itoa(bits)
		}
		return shor(cl)

	// --- Symmetric ciphers -------------------------------------------------
	case strings.Contains(c, "chacha20"):
		name, prim := "ChaCha20", "stream-cipher"
		if strings.Contains(c, "xchacha20") {
			name = "XChaCha20"
		}
		if strings.Contains(c, "poly1305") {
			name, prim = name+"-Poly1305", "ae"
		}
		return Classification{Canonical: name, Primitive: prim, ParamSet: "256", Family: "ChaCha20", Risk: RiskResistant,
			Reason: "256-bit symmetric key keeps ~128-bit security against Grover", NISTLevel: lvl(5)}
	case reAES.MatchString(c) || (strings.HasPrefix(c, "aes") && bits > 0 && hint != HintMAC) || strings.Contains(c, "aessiv"):
		size := bits
		if m := reAES.FindStringSubmatch(c); m != nil {
			size, _ = strconv.Atoi(m[1])
		}
		if strings.Contains(c, "siv") {
			return symmetric("AES", size, modeOf(c), hint)
		}
		if strings.Contains(c, "xcbc") || strings.Contains(c, "cmac") || strings.Contains(c, "gmac") {
			return Classification{Canonical: "AES-" + strings.ToUpper(modeOf(c)), Primitive: "mac", Family: "AES", Risk: RiskResistant, Reason: "symmetric MAC"}
		}
		return symmetric("AES", size, modeOf(c), hint)
	case reCamellia.MatchString(c):
		size, _ := strconv.Atoi(reCamellia.FindStringSubmatch(c)[1])
		return symmetric("Camellia", size, modeOf(c), hint)
	case strings.Contains(c, "sm4"):
		return symmetric("SM4", 128, modeOf(c), hint)
	case strings.Contains(c, "3des") || strings.Contains(c, "desede") || strings.Contains(c, "descbc3") || strings.Contains(c, "tripledes"):
		return Classification{Canonical: "3DES", Primitive: "block-cipher", ParamSet: "168", Family: "DES", Risk: RiskWeakened,
			Reason: "64-bit block, ~112-bit classical security; Grover reduces further", ClassicalStatus: ClassicalDeprecated}
	case c == "des" || strings.HasPrefix(c, "descbc") || c == "des56":
		return Classification{Canonical: "DES", Primitive: "block-cipher", ParamSet: "56", Family: "DES", Risk: RiskWeakened,
			Reason: "56-bit key", ClassicalStatus: ClassicalBroken}
	case strings.Contains(c, "rc4") || strings.Contains(c, "arcfour"):
		return Classification{Canonical: "RC4", Primitive: "stream-cipher", Family: "RC4", Risk: RiskWeakened,
			Reason: "classically broken stream cipher", ClassicalStatus: ClassicalBroken}
	case strings.HasPrefix(c, "bf") && strings.Contains(c, "cbc") || strings.Contains(c, "blowfish"):
		return Classification{Canonical: "Blowfish", Primitive: "block-cipher", Family: "Blowfish", Risk: RiskWeakened,
			Reason: "64-bit block cipher", ClassicalStatus: ClassicalDeprecated}

	// --- MACs / PRFs -----------------------------------------------------
	case reKMAC.MatchString(c):
		n := reKMAC.FindStringSubmatch(c)[1]
		return Classification{Canonical: "KMAC" + n, Primitive: "mac", ParamSet: n, Family: "KMAC", Risk: RiskResistant, Reason: "keyed MAC based on SHA-3"}
	case strings.HasPrefix(c, "umac"):
		n := reNum.FindString(c)
		cl := Classification{Canonical: "UMAC-" + n, Primitive: "mac", ParamSet: n, Family: "UMAC", Risk: RiskResistant, Reason: "symmetric MAC"}
		if n == "64" {
			cl.Risk, cl.Reason = RiskWeakened, "64-bit tag"
		}
		return cl
	case strings.Contains(c, "poly1305"):
		return Classification{Canonical: "Poly1305", Primitive: "mac", Family: "Poly1305", Risk: RiskResistant, Reason: "symmetric one-time MAC"}
	case strings.HasPrefix(c, "hmac") || strings.HasPrefix(c, "prf") || hint == HintMAC:
		h := hashOf(c)
		if h.Canonical == "" {
			return Classification{Canonical: strings.TrimSpace(raw), Primitive: "mac", Risk: RiskUnknown, Reason: "unrecognised MAC"}
		}
		prefix, prim := "HMAC-", "mac"
		if strings.HasPrefix(c, "prf") {
			prefix, prim = "PRF-HMAC-", "kdf"
		}
		cl := Classification{Canonical: prefix + strings.ReplaceAll(h.Canonical, "-", ""), Primitive: prim, Family: "HMAC",
			Risk: RiskResistant, Reason: "keyed MAC: Grover only halves key search, tag forgery remains infeasible", ClassicalStatus: h.ClassicalStatus}
		if h.Canonical == "MD5" {
			cl.ClassicalStatus = ClassicalDeprecated
		} else if h.Canonical == "SHA-1" {
			cl.ClassicalStatus = ""
		}
		return cl
	}

	// --- Hashes ------------------------------------------------------------
	if h := hashOf(c); h.Canonical != "" {
		return h
	}
	return Classification{Canonical: strings.TrimSpace(raw), Primitive: "unknown", Risk: RiskUnknown, Reason: "algorithm not recognised by QSafe classifier"}
}

func shor(c Classification) Classification {
	c.Risk = RiskVulnerable
	c.Reason = "public-key algorithm broken by Shor's algorithm on a cryptographically relevant quantum computer"
	c.NISTLevel = lvl(0)
	return c
}

func pqKEM(c, name, param, family, reason string, level int) Classification {
	cl := Classification{Canonical: name, Primitive: "kem", ParamSet: param, Family: family, Risk: RiskPQC, Reason: reason, NISTLevel: lvl(level)}
	for _, h := range []struct{ match, name string }{{"x25519", "X25519"}, {"x448", "X448"}, {"p256", "P256"}, {"p384", "P384"}, {"p521", "P521"}} {
		if strings.Contains(c, h.match) {
			cl.Canonical, cl.Risk, cl.Reason = h.name+"-"+name, RiskPQCHybrid, "hybrid key exchange: "+name+" combined with classical "+h.name
			break
		}
	}
	return cl
}

func statefulHBS(name string) Classification {
	return Classification{Canonical: name, Primitive: "signature", Family: name, Risk: RiskPQC,
		Reason: "stateful hash-based signature (NIST SP 800-208); secure only while no one-time key is reused"}
}

func passwordKDF(name, family, param string) Classification {
	return Classification{Canonical: name, Primitive: "kdf", ParamSet: param, Family: family, Risk: RiskWeakened,
		Reason: "password-based: Grover speeds up password guessing; strength rests on password entropy and work factor"}
}

func drbg(c string) Classification {
	if strings.Contains(c, "ctr") || strings.Contains(c, "aes") {
		size := 0
		if m := reAES.FindStringSubmatch(c); m != nil {
			size, _ = strconv.Atoi(m[1])
		}
		cl := Classification{Canonical: "AES-CTR-DRBG", Primitive: "drbg", Family: "CTR_DRBG"}
		if size > 0 {
			cl.Canonical, cl.ParamSet = "AES-"+strconv.Itoa(size)+"-CTR-DRBG", strconv.Itoa(size)
		}
		cl.Risk, cl.Reason, cl.NISTLevel = symmetricRisk(size)
		return cl
	}
	h := hashOf(c)
	cl := Classification{Canonical: "Hash-DRBG", Primitive: "drbg", ParamSet: h.ParamSet, Family: "Hash_DRBG", Risk: h.Risk, Reason: h.Reason}
	if strings.Contains(c, "hmac") {
		cl.Canonical, cl.Family, cl.Risk, cl.Reason = "HMAC-DRBG", "HMAC_DRBG", RiskResistant, "HMAC-based DRBG: Grover only halves key search"
	}
	if h.Canonical != "" {
		cl.Canonical += "-" + h.Canonical
	}
	if cl.Risk == "" {
		cl.Risk = RiskUnknown
	}
	return cl
}

func symmetric(family string, size int, mode, hint string) Classification {
	if mode == "" && hint == HintIKE {
		mode = "cbc"
	}
	name := family + "-" + strconv.Itoa(size)
	if size == 0 {
		name = family
	}
	prim := "block-cipher"
	switch mode {
	case "gcm", "ccm", "ocb", "siv", "gcm-siv":
		prim = "ae"
	}
	if mode != "" {
		name += "-" + strings.ToUpper(mode)
	}
	c := Classification{Canonical: name, Primitive: prim, Mode: cdxMode(mode), Family: family}
	if size > 0 {
		c.ParamSet = strconv.Itoa(size)
	}
	c.Risk, c.Reason, c.NISTLevel = symmetricRisk(size)
	return c
}

func symmetricRisk(size int) (string, string, *int) {
	switch {
	case size >= 256:
		return RiskResistant, "256-bit key keeps ~128-bit security against Grover", lvl(5)
	case size >= 192:
		return RiskWeakened, "Grover reduces 192-bit key to ~96-bit security", lvl(3)
	case size >= 128:
		return RiskWeakened, "Grover reduces 128-bit key to ~64-bit security", lvl(1)
	}
	return RiskUnknown, "key size unknown", nil
}

// cdxMode keeps a mode only when CycloneDX 1.6 lists it.
func cdxMode(mode string) string {
	switch mode {
	case "", "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr":
		return mode
	}
	return "other"
}

func modeOf(c string) string {
	if strings.Contains(c, "gcmsiv") {
		return "gcm-siv"
	}
	for _, m := range []string{"gcm", "ccm", "ctr", "cbc", "ocb", "xts", "cfb", "ofb", "siv", "xcbc", "cmac", "gmac", "ecb"} {
		if strings.Contains(c, m) {
			return m
		}
	}
	return ""
}

func hashOf(c string) Classification {
	switch {
	case reHashSHA3.MatchString(c):
		n := reHashSHA3.FindStringSubmatch(c)[1]
		return hashClass("SHA3-"+n, n, n)
	case reSHA512t.MatchString(c) && !strings.Contains(c, "hmac"): // HMAC_SHA2_512_256 is a truncated HMAC-SHA-512
		n := reSHA512t.FindStringSubmatch(c)[1]
		return hashClass("SHA-512/"+n, "512/"+n, n)
	case reHashSHA2.MatchString(c):
		n := reHashSHA2.FindStringSubmatch(c)[1]
		return hashClass("SHA-"+n, n, n)
	case strings.Contains(c, "sm3"):
		return hashClass("SM3", "256", "256")
	case strings.Contains(c, "blake2s"):
		return hashClass("BLAKE2s", "256", "256")
	case strings.Contains(c, "blake2b"):
		return hashClass("BLAKE2b", "512", "512")
	case strings.Contains(c, "sha1") || c == "sha" || strings.HasSuffix(c, "sha"):
		return Classification{Canonical: "SHA-1", Primitive: "hash", ParamSet: "160", Family: "SHA-1", Risk: RiskWeakened,
			Reason: "collision resistance broken classically", ClassicalStatus: ClassicalBroken}
	case strings.Contains(c, "md5"):
		return Classification{Canonical: "MD5", Primitive: "hash", ParamSet: "128", Family: "MD5", Risk: RiskWeakened,
			Reason: "collision resistance broken classically", ClassicalStatus: ClassicalBroken}
	}
	return Classification{}
}

// hashClass classifies a hash by its output size out (param is the parameter set, e.g. 512/256).
func hashClass(name, param, out string) Classification {
	c := Classification{Canonical: name, Primitive: "hash", ParamSet: param, Family: strings.Split(name, "-")[0]}
	switch out {
	case "384", "512":
		c.Risk, c.Reason = RiskResistant, "384-bit+ digest keeps adequate collision/preimage margin (CNSA 2.0)"
		c.NISTLevel = lvl(map[string]int{"384": 4, "512": 5}[out])
	default:
		c.Risk, c.Reason = RiskWeakened, "Grover/BHT reduce the security margin; CNSA 2.0 requires SHA-384+"
		c.NISTLevel = lvl(2)
		if out == "224" {
			c.NISTLevel = lvl(1)
		}
	}
	return c
}

func mlkemLevel(n string) *int {
	return lvl(map[string]int{"512": 1, "768": 3, "1024": 5}[n])
}

func curveOf(c string, bits int) string {
	if strings.Contains(c, "prime256v1") {
		return "P-256"
	}
	if m := reCurve.FindStringSubmatch(c); m != nil {
		return curveNames[m[1]]
	}
	if bits > 0 {
		return curveNames[strconv.Itoa(bits)]
	}
	return ""
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
