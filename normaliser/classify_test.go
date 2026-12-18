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
