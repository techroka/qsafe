// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		raw, hint string
		bits      int
		canon     string
		risk      string
		level     int // -1 = don't check
	}{
		{"RSA", HintPKE, 2048, "RSA-2048", RiskVulnerable, 0},
		{"rsaEncryption", HintSignature, 4096, "RSA-4096", RiskVulnerable, 0},
		{"sha256WithRSAEncryption", HintSignature, 0, "RSA-SHA256", RiskVulnerable, 0},
		{"rsa-sha2-512", HintSignature, 0, "RSA-SHA512", RiskVulnerable, 0},
		{"ssh-rsa", HintSignature, 0, "RSA-SHA1", RiskVulnerable, 0},
		{"ecdsa-sha2-nistp384", HintSignature, 0, "ECDSA-P384", RiskVulnerable, 0},
		{"ecdsa-with-SHA384", HintSignature, 0, "ECDSA-SHA384", RiskVulnerable, 0},
		{"ecdh-sha2-nistp521", HintKeyAgree, 0, "ECDH-P521", RiskVulnerable, 0},
		{"secp256r1", HintKeyAgree, 0, "ECDH-P256", RiskVulnerable, 0},
		{"ECDHE", HintKeyAgree, 0, "ECDHE", RiskVulnerable, 0},
		{"diffie-hellman-group16-sha512", HintKeyAgree, 0, "DH-4096", RiskVulnerable, 0},
		{"ffdhe3072", HintKeyAgree, 0, "DH-3072", RiskVulnerable, 0},
		{"modp1024", HintIKE, 0, "DH-1024", RiskVulnerable, 0},
		{"ssh-dss", HintSignature, 0, "DSA", RiskVulnerable, 0},
		{"ssh-ed25519", HintSignature, 0, "Ed25519", RiskVulnerable, 0},
		{"Ed448", HintSignature, 0, "Ed448", RiskVulnerable, 0},
		{"curve25519-sha256@libssh.org", HintKeyAgree, 0, "X25519", RiskVulnerable, 0},
		{"X448", HintKeyAgree, 0, "X448", RiskVulnerable, 0},
		{"ECDSA P-256", HintSignature, 256, "ECDSA-P256", RiskVulnerable, 0},
		{"ECDSA brainpoolP384r1", HintSignature, 384, "ECDSA-brainpoolP384r1", RiskVulnerable, 0},
		{"ECDH brainpoolP256r1", HintKeyAgree, 256, "ECDH-brainpoolP256r1", RiskVulnerable, 0},
		{"ECDH Curve25519Legacy", HintKeyAgree, 256, "X25519", RiskVulnerable, 0},
		{"Ed25519 Ed25519Legacy", HintSignature, 256, "Ed25519", RiskVulnerable, 0},
		{"EdDSA OID 1.2.3", HintSignature, 0, "EdDSA", RiskVulnerable, 0},
		{"ElGamal", HintPKE, 3072, "ElGamal-3072", RiskVulnerable, 0},
		{"OpenPGP algorithm 99", HintSignature, 0, "OpenPGP algorithm 99", RiskUnknown, -1},
		{"AES-128-GCM", HintCipher, 0, "AES-128-GCM", RiskWeakened, 1},
		{"aes192-ctr", HintCipher, 0, "AES-192-CTR", RiskWeakened, 3},
		{"AES_256_CBC", HintCipher, 0, "AES-256-CBC", RiskResistant, 5},
		{"aes256gcm16", HintIKE, 0, "AES-256-GCM", RiskResistant, 5},
		{"aes128", HintIKE, 0, "AES-128-CBC", RiskWeakened, 1},
		{"AESGCM", HintCipher, 256, "AES-256-GCM", RiskResistant, 5},
		{"chacha20-poly1305@openssh.com", HintCipher, 0, "ChaCha20-Poly1305", RiskResistant, 5},
		{"SHA-256", HintHash, 0, "SHA-256", RiskWeakened, 2},
		{"SHA384", HintHash, 0, "SHA-384", RiskResistant, 4},
		{"sha512", HintHash, 0, "SHA-512", RiskResistant, 5},
		{"SHA3-512", HintHash, 0, "SHA3-512", RiskResistant, 5},
		{"SHA1", HintHash, 0, "SHA-1", RiskWeakened, -1},
		{"MD5", HintHash, 0, "MD5", RiskWeakened, -1},
		{"hmac-sha2-512-etm@openssh.com", HintMAC, 0, "HMAC-SHA512", RiskResistant, -1},
		{"SHA256", HintMAC, 0, "HMAC-SHA256", RiskResistant, -1},
		{"umac-64@openssh.com", HintMAC, 0, "UMAC-64", RiskWeakened, -1},
		{"prfsha256", HintIKE, 0, "PRF-HMAC-SHA256", RiskResistant, -1},
		{"3DES_EDE_CBC", HintCipher, 0, "3DES", RiskWeakened, -1},
		{"RC4_128", HintCipher, 0, "RC4", RiskWeakened, -1},
		{"ML-KEM-512", HintKeyAgree, 0, "ML-KEM-512", RiskPQC, 1},
		{"mlkem1024", HintIKE, 0, "ML-KEM-1024", RiskPQC, 5},
		{"Kyber768", HintKeyAgree, 0, "ML-KEM-768", RiskPQC, 3},
		{"ML-DSA-65", HintSignature, 0, "ML-DSA-65", RiskPQC, 3},
		{"ML-DSA-87", HintSignature, 0, "ML-DSA-87", RiskPQC, 5},
		{"SLH-DSA-SHA2-128s", HintSignature, 0, "SLH-DSA-SHA2-128s", RiskPQC, 1},
		{"SLH-DSA-SHAKE-256f", HintSignature, 0, "SLH-DSA-SHAKE-256f", RiskPQC, 5},
		{"Falcon-512", HintSignature, 0, "FN-DSA-512", RiskPQC, 1},
		{"X25519MLKEM768", HintKeyAgree, 0, "X25519MLKEM768", RiskPQCHybrid, 3},
		{"mlkem768x25519-sha256", HintKeyAgree, 0, "X25519MLKEM768", RiskPQCHybrid, 3},
		{"SecP384r1MLKEM1024", HintKeyAgree, 0, "SecP384r1MLKEM1024", RiskPQCHybrid, 5},
		{"sntrup761x25519-sha512@openssh.com", HintKeyAgree, 0, "sntrup761x25519-sha512", RiskPQCHybrid, -1},
		{"FrodoKEM-640-AES", HintKeyAgree, 0, "FrodoKEM-640-AES", RiskPQC, 1},
		{"efrodokem976shake", HintKeyAgree, 0, "eFrodoKEM-976-SHAKE", RiskPQC, 3},
		{"x25519_frodo640aes", HintKeyAgree, 0, "X25519-FrodoKEM-640-AES", RiskPQCHybrid, 1},
		{"hqc192", HintKeyAgree, 0, "HQC-192", RiskPQC, 3},
		{"p384_hqc192", HintKeyAgree, 0, "P384-HQC-192", RiskPQCHybrid, 3},
		{"mceliece6960119f", HintKeyAgree, 0, "Classic-McEliece-6960119f", RiskPQC, 5},
		{"ntruhps2048677", HintKeyAgree, 0, "NTRU-HPS-2048-677", RiskPQC, 3},
		{"NTRU-HRSS-701", HintKeyAgree, 0, "NTRU-HRSS-701", RiskPQC, 3},
		{"LMS_SHA256_M32_H10", HintSignature, 0, "LMS", RiskPQC, -1},
		{"id-alg-hss-lms-hashsig", HintSignature, 0, "LMS", RiskPQC, -1},
		{"ssh-xmss@openssh.com", HintSignature, 0, "XMSS", RiskPQC, -1},
		{"XMSS^MT", HintSignature, 0, "XMSSMT", RiskPQC, -1},
		{"SM2", HintSignature, 0, "SM2", RiskVulnerable, 0},
		{"sm2sig_sm3", HintSignature, 0, "SM2", RiskVulnerable, 0},
		{"ECIES P-256", HintPKE, 0, "ECIES-P256", RiskVulnerable, 0},
		{"RSA-OAEP", HintPKE, 3072, "RSA-OAEP-3072", RiskVulnerable, 0},
		{"RSAES-OAEP-SHA256", HintPKE, 0, "RSA-OAEP", RiskVulnerable, 0},
		{"RSA-KEM", HintPKE, 2048, "RSA-KEM-2048", RiskVulnerable, 0},
		{"SM3", HintHash, 0, "SM3", RiskWeakened, 2},
		{"SHA-512/256", HintHash, 0, "SHA-512/256", RiskWeakened, 2},
		{"sha512_224", HintHash, 0, "SHA-512/224", RiskWeakened, 1},
		{"hmac-sm3", HintMAC, 0, "HMAC-SM3", RiskResistant, -1},
		{"AUTH_HMAC_SHA2_512_256", HintMAC, 0, "HMAC-SHA512", RiskResistant, -1},
		{"SM4-GCM", HintCipher, 0, "SM4-128-GCM", RiskWeakened, 1},
		{"xchacha20-poly1305", HintCipher, 0, "XChaCha20-Poly1305", RiskResistant, 5},
		{"ChaCha20", HintCipher, 0, "ChaCha20", RiskResistant, 5},
		{"AES-256-GCM-SIV", HintCipher, 0, "AES-256-GCM-SIV", RiskResistant, 5},
		{"AES-128-SIV-CMAC", HintCipher, 0, "AES-128-SIV", RiskWeakened, 1},
		{"AEAD_AES_SIV_CMAC_256", HintCipher, 0, "AES-SIV", RiskUnknown, -1},
		{"KMAC256", HintMAC, 0, "KMAC256", RiskResistant, -1},
		{"PBKDF2WithHmacSHA256", HintNone, 0, "PBKDF2-HMAC-SHA256", RiskWeakened, -1},
		{"PBKDF2", HintNone, 0, "PBKDF2", RiskWeakened, -1},
		{"scram-sha-256", HintHash, 0, "SCRAM-SHA-256", RiskWeakened, -1},
		{"scrypt", HintNone, 0, "scrypt", RiskWeakened, -1},
		{"bcrypt", HintNone, 0, "bcrypt", RiskWeakened, -1},
		{"argon2id", HintNone, 0, "Argon2id", RiskWeakened, -1},
		{"HKDF-SHA384", HintNone, 0, "HKDF-SHA384", RiskResistant, -1},
		{"CTR_DRBG AES-256", HintNone, 0, "AES-256-CTR-DRBG", RiskResistant, 5},
		{"HMAC_DRBG SHA-512", HintNone, 0, "HMAC-DRBG-SHA-512", RiskResistant, -1},
		{"Hash_DRBG SHA-256", HintNone, 0, "Hash-DRBG-SHA-256", RiskWeakened, -1},
		{"FooCipher9000", HintNone, 0, "FooCipher9000", RiskUnknown, -1},
	}
	for _, c := range cases {
		got := Classify(c.raw, c.hint, c.bits)
		if got.Canonical != c.canon || got.Risk != c.risk {
			t.Errorf("Classify(%q,%q,%d) = %s/%s, want %s/%s", c.raw, c.hint, c.bits, got.Canonical, got.Risk, c.canon, c.risk)
			continue
		}
		if c.level >= 0 && (got.NISTLevel == nil || *got.NISTLevel != c.level) {
			t.Errorf("Classify(%q) nist level %v, want %d", c.raw, got.NISTLevel, c.level)
		}
	}
	if Classify("RSA", HintPKE, 1024).ClassicalStatus != ClassicalDeprecated {
		t.Error("RSA-1024 should be classically deprecated")
	}
	if Classify("SHA1", HintHash, 0).ClassicalStatus != ClassicalBroken {
		t.Error("SHA-1 should be classically broken")
	}
}

func TestClassifyPrimitiveAndMode(t *testing.T) {
	cases := []struct{ raw, hint, prim, mode, param string }{
		{"AES-256-GCM-SIV", HintCipher, "ae", "other", "256"},
		{"AES-128-SIV-CMAC", HintCipher, "ae", "other", "128"},
		{"aes256-xts", HintCipher, "block-cipher", "other", "256"},
		{"AES-128-GCM", HintCipher, "ae", "gcm", "128"},
		{"AEAD_AES_SIV_CMAC_256", HintCipher, "ae", "other", ""},
		{"ChaCha20", HintCipher, "stream-cipher", "", "256"},
		{"CTR_DRBG", HintNone, "drbg", "", ""},
		{"HMAC_DRBG SHA-256", HintNone, "drbg", "", "256"},
		{"PBKDF2WithHmacSHA512", HintNone, "kdf", "", "512"},
		{"HKDF-SHA3-256", HintNone, "kdf", "", "256"},
		{"FrodoKEM-1344-SHAKE", HintKeyAgree, "kem", "", "1344"},
		{"RSA-KEM", HintPKE, "kem", "", ""},
		{"SM2", HintKeyAgree, "key-agree", "", "256"},
		{"KMAC128", HintMAC, "mac", "", "128"},
		{"SHA-512/256", HintHash, "hash", "", "512/256"},
	}
	for _, c := range cases {
		got := Classify(c.raw, c.hint, 0)
		if got.Primitive != c.prim || got.Mode != c.mode || got.ParamSet != c.param {
			t.Errorf("Classify(%q) = %s/%q/%q, want %s/%q/%q", c.raw, got.Primitive, got.Mode, got.ParamSet, c.prim, c.mode, c.param)
		}
	}
}

func TestParseSuite(t *testing.T) {
	cases := []struct {
		in                    string
		kx, auth, cipher, hsh string
		tls13                 bool
	}{
		{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE", "RSA", "AES_128_GCM", "SHA256", false},
		{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", "RSA", "3DES_EDE_CBC", "SHA", false},
		{"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", "ECDSA", "CHACHA20_POLY1305", "SHA256", false},
		{"TLS_AES_256_GCM_SHA384", "", "", "AES_256_GCM", "SHA384", true},
		{"TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384", "ECDHE", "RSA", "AES_256_GCM", "SHA384", false},
		{"ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "RSA", "AES128_GCM", "SHA256", false},
		{"AES256-GCM-SHA384", "RSA", "RSA", "AES256_GCM", "SHA384", false},
		{"DHE-RSA-AES256-SHA", "DHE", "RSA", "AES256", "SHA", false},
	}
	for _, c := range cases {
		p, ok := ParseSuite(c.in)
		if !ok || p.KeyExchange != c.kx || p.Authentication != c.auth || p.Cipher != c.cipher || p.Hash != c.hsh || p.TLS13 != c.tls13 {
			t.Errorf("ParseSuite(%q) = %+v ok=%v", c.in, p, ok)
		}
	}
}
