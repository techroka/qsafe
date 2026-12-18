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
	reSigHash   = regexp.MustCompile(`sha(1|224|256|384|512)withrsa|rsasha2?(1|256|384|512)|rsapss(?:sha)?(256|384|512)?|sha(1|224|256|384|512)rsa`)
	reECDSAHash = regexp.MustCompile(`ecdsawithsha(1|224|256|384|512)|sha(1|224|256|384|512)withecdsa|ecdsasha(1|256|384|512)`)
)

var dhGroupBits = map[string]int{"1": 1024, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}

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

	// --- Classical public-key: broken by Shor -----------------------------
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
		return Classification{Canonical: "ChaCha20-Poly1305", Primitive: "ae", ParamSet: "256", Family: "ChaCha20", Risk: RiskResistant,
			Reason: "256-bit symmetric key keeps ~128-bit security against Grover", NISTLevel: lvl(5)}
	case reAES.MatchString(c) || (strings.HasPrefix(c, "aes") && bits > 0 && hint != HintMAC):
		size := bits
		if m := reAES.FindStringSubmatch(c); m != nil {
			size, _ = strconv.Atoi(m[1])
		}
		if strings.Contains(c, "xcbc") || strings.Contains(c, "cmac") || strings.Contains(c, "gmac") {
			return Classification{Canonical: "AES-" + strings.ToUpper(modeOf(c)), Primitive: "mac", Family: "AES", Risk: RiskResistant, Reason: "symmetric MAC"}
		}
		return symmetric("AES", size, modeOf(c), hint)
	case reCamellia.MatchString(c):
		size, _ := strconv.Atoi(reCamellia.FindStringSubmatch(c)[1])
		return symmetric("Camellia", size, modeOf(c), hint)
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
	case "gcm", "ccm", "ocb", "siv":
		prim = "ae"
	}
	if mode != "" {
		name += "-" + strings.ToUpper(mode)
	}
	c := Classification{Canonical: name, Primitive: prim, ParamSet: strconv.Itoa(size), Mode: mode, Family: family}
	switch {
	case size >= 256:
		c.Risk, c.Reason, c.NISTLevel = RiskResistant, "256-bit key keeps ~128-bit security against Grover", lvl(5)
	case size >= 192:
		c.Risk, c.Reason, c.NISTLevel = RiskWeakened, "Grover reduces 192-bit key to ~96-bit security", lvl(3)
	case size >= 128:
		c.Risk, c.Reason, c.NISTLevel = RiskWeakened, "Grover reduces 128-bit key to ~64-bit security", lvl(1)
	default:
		c.Risk, c.Reason = RiskUnknown, "key size unknown"
	}
	return c
}

func modeOf(c string) string {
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
		return hashClass("SHA3-"+n, n)
	case reHashSHA2.MatchString(c):
		n := reHashSHA2.FindStringSubmatch(c)[1]
		return hashClass("SHA-"+n, n)
	case strings.Contains(c, "blake2s"):
		return hashClass("BLAKE2s", "256")
	case strings.Contains(c, "blake2b"):
		return hashClass("BLAKE2b", "512")
	case strings.Contains(c, "sha1") || c == "sha" || strings.HasSuffix(c, "sha"):
		return Classification{Canonical: "SHA-1", Primitive: "hash", ParamSet: "160", Family: "SHA-1", Risk: RiskWeakened,
			Reason: "collision resistance broken classically", ClassicalStatus: ClassicalBroken}
	case strings.Contains(c, "md5"):
		return Classification{Canonical: "MD5", Primitive: "hash", ParamSet: "128", Family: "MD5", Risk: RiskWeakened,
			Reason: "collision resistance broken classically", ClassicalStatus: ClassicalBroken}
	}
	return Classification{}
}

func hashClass(name, n string) Classification {
	c := Classification{Canonical: name, Primitive: "hash", ParamSet: n, Family: strings.Split(name, "-")[0]}
	switch n {
	case "384", "512":
		c.Risk, c.Reason = RiskResistant, "384-bit+ digest keeps adequate collision/preimage margin (CNSA 2.0)"
		c.NISTLevel = lvl(map[string]int{"384": 4, "512": 5}[n])
	default:
		c.Risk, c.Reason = RiskWeakened, "Grover/BHT reduce the security margin; CNSA 2.0 requires SHA-384+"
		c.NISTLevel = lvl(2)
		if n == "224" {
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
