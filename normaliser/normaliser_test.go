// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"qsafe/job"
	"qsafe/scanners/grype"
	"qsafe/scanners/testssl"
	"qsafe/scanners/zeek"
)

func find(bom *BOM, assetType, name string) *Component {
	for i := range bom.Components {
		c := &bom.Components[i]
		if (assetType == "" || c.AssetType() == assetType || (assetType == TypeLibrary && c.Type == TypeLibrary)) && c.Name == name {
			return c
		}
	}
	return nil
}

func mustFind(t *testing.T, bom *BOM, assetType, name string) *Component {
	t.Helper()
	c := find(bom, assetType, name)
	if c == nil {
		var names []string
		for _, c := range bom.Components {
			names = append(names, c.AssetType()+":"+c.Name)
		}
		t.Fatalf("component %s %q not found in %v", assetType, name, names)
	}
	return c
}

func risk(c *Component) string { return c.Prop(PropQuantumRisk) }

func occLocations(c *Component) []string {
	var out []string
	if c.Evidence != nil {
		for _, o := range c.Evidence.Occurrences {
			out = append(out, o.Location)
		}
	}
	return out
}

func checkEnvelope(t *testing.T, bom *BOM) {
	t.Helper()
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Fatalf("envelope %s %s", bom.BOMFormat, bom.SpecVersion)
	}
	raw, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	if generic["specVersion"] != "1.6" {
		t.Fatal("specVersion not serialised as \"1.6\"")
	}
	for _, c := range bom.Components {
		if c.Type == TypeCryptoAsset {
			if c.CryptoProperties == nil || c.CryptoProperties.AssetType == "" {
				t.Fatalf("crypto asset %s without assetType", c.Name)
			}
			if risk(&c) == "" {
				t.Fatalf("crypto asset %s without quantum risk", c.Name)
			}
		}
		if c.Prop(PropDedupeKey) == "" {
			t.Fatalf("%s missing dedupe key", c.Name)
		}
	}
}

func TestSyftFixture(t *testing.T) {
	b := NewBuilder(testAsset)
	if err := b.AddSyft(fixture(t, "syft/cyclonedx.json")); err != nil {
		t.Fatal(err)
	}
	bom := b.BOM()
	checkEnvelope(t, bom)
	libs := 0
	for _, c := range bom.Components {
		if c.Type == TypeLibrary {
			libs++
		}
		if c.Type == "file" {
			t.Fatal("file components must not be imported")
		}
	}
	if libs != 3 {
		t.Fatalf("want 3 libraries, got %d", libs)
	}
	c := mustFind(t, bom, TypeLibrary, "cryptography")
	if c.PURL != "pkg:pypi/cryptography@41.0.0" || c.Prop(PropCryptoLibrary) != "true" || occLocations(c)[0] != "/app/requirements.txt" {
		t.Fatalf("cryptography lib %+v", c)
	}
	if mustFind(t, bom, TypeLibrary, "requests").Prop(PropCryptoLibrary) != "" {
		t.Fatal("requests is not a crypto library")
	}
}

func TestCBOMKitFixture(t *testing.T) {
	b := NewBuilder(testAsset)
	if err := b.AddCBOMKit(fixture(t, "cbomkit/cbom.json")); err != nil {
		t.Fatal(err)
	}
	bom := b.BOM()
	checkEnvelope(t, bom)
	if c := mustFind(t, bom, AssetAlgorithm, "ML-KEM-768"); risk(c) != RiskPQC || *c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 || c.CryptoProperties.AlgorithmProperties.Primitive != "kem" {
		t.Fatalf("ml-kem %+v", c.CryptoProperties.AlgorithmProperties)
	}
	if c := mustFind(t, bom, AssetAlgorithm, "AES-256-GCM"); risk(c) != RiskResistant || occLocations(c)[0] != "/etc/nginx/nginx.conf" || c.Evidence.Occurrences[0].Line != 31 {
		t.Fatalf("aes %+v", c)
	}
	cert := mustFind(t, bom, AssetCertificate, "CN=app.example.test")
	cp := cert.CryptoProperties.CertificateProperties
	sig := find(bom, AssetAlgorithm, "RSA-SHA256")
	if sig == nil || cp.SignatureAlgorithmRef != sig.BOMRef || cp.SubjectPublicKeyRef == "" || cp.IssuerName != "CN=Example Test CA" {
		t.Fatalf("certificate refs %+v", cp)
	}
	if risk(cert) != RiskVulnerable {
		t.Fatalf("certificate risk %s", risk(cert))
	}
	priv := mustFind(t, bom, AssetRelated, "RSA-2048 private-key")
	if priv.CryptoProperties.RelatedCryptoMaterialProperties.Size != 2048 || occLocations(priv)[0] != "/etc/ssl/private/app.key" {
		t.Fatalf("private key existence %+v", priv)
	}
	raw, _ := json.Marshal(bom)
	var generic struct {
		Components []struct {
			CryptoProperties struct {
				Related map[string]any `json:"relatedCryptoMaterialProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	_ = json.Unmarshal(raw, &generic)
	for _, c := range generic.Components {
		if _, has := c.CryptoProperties.Related["value"]; has {
			t.Fatal("CBOM must never contain key values")
		}
	}
}

func TestTestSSLFixture(t *testing.T) {
	r, err := testssl.Parse(fixture(t, "testssl/app.example.test_443.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(testAsset)
	b.AddTestSSL(r)
	bom := b.BOM()
	checkEnvelope(t, bom)
	tls12 := mustFind(t, bom, AssetProtocol, "TLS 1.2")
	pp := tls12.CryptoProperties.ProtocolProperties
	if pp.Type != "tls" || pp.Version != "1.2" || len(pp.CipherSuites) != 4 {
		t.Fatalf("tls1.2 %+v", pp)
	}
	if s := pp.CipherSuites[0]; s.Name != "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" || strings.Join(s.Identifiers, ",") != "0xC0,0x30" || len(s.Algorithms) < 4 {
		t.Fatalf("suite %+v", s)
	}
	tls13 := mustFind(t, bom, AssetProtocol, "TLS 1.3")
	if len(tls13.CryptoProperties.ProtocolProperties.CipherSuites) != 3 || risk(tls13) != RiskVulnerable {
		t.Fatalf("tls1.3 %+v risk %s", tls13.CryptoProperties.ProtocolProperties, risk(tls13))
	}
	if find(bom, AssetProtocol, "TLS 1.1") != nil || find(bom, AssetProtocol, "SSL 3.0") != nil {
		t.Fatal("not-offered protocols must not become components")
	}
	if c := mustFind(t, bom, AssetAlgorithm, "X25519MLKEM768"); risk(c) != RiskPQCHybrid {
		t.Fatalf("hybrid risk %s", risk(c))
	}
	if c := mustFind(t, bom, AssetAlgorithm, "AES-128-GCM"); risk(c) != RiskWeakened {
		t.Fatal("AES-128 must be quantum-weakened (Grover)")
	}
	mustFind(t, bom, AssetAlgorithm, "RSA-2048")
	cert := mustFind(t, bom, AssetCertificate, "CN=app.example.test")
	if cert.CryptoProperties.CertificateProperties.NotValidAfter != "2027-01-01T00:00:00Z" {
		t.Fatalf("notAfter %s", cert.CryptoProperties.CertificateProperties.NotValidAfter)
	}
}

func TestZeekFixtures(t *testing.T) {
	ssl, err := zeek.ParseSSL(fixture(t, "zeek/ssl.log"))
	if err != nil {
		t.Fatal(err)
	}
	x, err := zeek.ParseX509(fixture(t, "zeek/x509.log"))
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(testAsset)
	b.AddZeekSSL(ssl)
	b.AddZeekX509(x)
	bom := b.BOM()
	checkEnvelope(t, bom)
	tls10 := mustFind(t, bom, AssetProtocol, "TLS 1.0")
	if occLocations(tls10)[0] != "192.0.2.40:443" {
		t.Fatalf("occurrence %v", occLocations(tls10))
	}
	des := mustFind(t, bom, AssetAlgorithm, "3DES")
	if des.Prop(PropClassicalStatus) != ClassicalDeprecated || risk(des) != RiskWeakened {
		t.Fatalf("3des %s %s", des.Prop(PropClassicalStatus), risk(des))
	}
	tls13 := mustFind(t, bom, AssetProtocol, "TLS 1.3")
	if got := len(occLocations(tls13)); got != 2 {
		t.Fatalf("TLS 1.3 should have 2 endpoint occurrences, got %d", got)
	}
	mustFind(t, bom, AssetCertificate, "CN=legacy.example.test")
	if c := mustFind(t, bom, AssetAlgorithm, "ECDSA-SHA256"); risk(c) != RiskVulnerable {
		t.Fatal("ecdsa must be vulnerable")
	}
	// JSON log format produces the same protocol set as TSV for the same connections.
	sslJSON, _ := zeek.ParseSSL(fixture(t, "zeek/ssl.json.log"))
	b2 := NewBuilder(testAsset)
	b2.AddZeekSSL(sslJSON)
	mustFind(t, b2.BOM(), AssetAlgorithm, "AES-128-GCM")
}

func TestGrypeFixture(t *testing.T) {
	g, err := grype.Parse(fixture(t, "grype/grype.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(testAsset)
	if err := b.AddSyft(fixture(t, "syft/cyclonedx.json")); err != nil {
		t.Fatal(err)
	}
	b.AddGrype(g)
	bom := b.BOM()
	checkEnvelope(t, bom)
	if len(bom.Vulnerabilities) != 3 {
		t.Fatalf("vulns %d", len(bom.Vulnerabilities))
	}
	lib := mustFind(t, bom, TypeLibrary, "cryptography")
	v := bom.Vulnerabilities[0]
	if v.ID != "GHSA-3ww4-gg4f-jr7f" || v.Affects[0].Ref != lib.BOMRef || v.Ratings[0].Severity != "high" || !strings.Contains(v.Recommendation, "42.0.0") {
		t.Fatalf("vuln %+v", v)
	}
	// Package missing from the SBOM is added as a library.
	mustFind(t, bom, TypeLibrary, "examplelib")
}

func TestAgentFindings(t *testing.T) {
	b := NewBuilder(testAsset)
	b.AddFindings(agentFindings())
	bom := b.BOM()
	checkEnvelope(t, bom)
	ssh := mustFind(t, bom, AssetProtocol, "SSH 2.0")
	if ssh.CryptoProperties.ProtocolProperties.Type != "ssh" || len(ssh.CryptoProperties.ProtocolProperties.CryptoRefArray) != 7 || risk(ssh) != RiskVulnerable {
		t.Fatalf("ssh %+v %s", ssh.CryptoProperties.ProtocolProperties, risk(ssh))
	}
	if c := mustFind(t, bom, AssetAlgorithm, "DH-2048"); c.Prop(PropClassicalStatus) != ClassicalDeprecated {
		t.Fatal("group14-sha1 should be classically deprecated")
	}
	key := mustFind(t, bom, AssetRelated, "RSA-3072 public-key")
	if key.CryptoProperties.RelatedCryptoMaterialProperties.Size != 3072 || risk(key) != RiskVulnerable {
		t.Fatalf("host key %+v", key)
	}
	mustFind(t, bom, AssetAlgorithm, "HMAC-SHA256")
	wg := mustFind(t, bom, AssetProtocol, "WireGuard")
	if !strings.Contains(propsOf(wg), "PresharedKey configured") {
		t.Fatal("wireguard PSK note missing")
	}
	mustFind(t, bom, AssetAlgorithm, "ML-KEM-768")
	mustFind(t, bom, AssetAlgorithm, "PRF-HMAC-SHA384")
	mustFind(t, bom, AssetAlgorithm, "ECDH-P384")
	if c := mustFind(t, bom, AssetRelated, "PKCS12 other"); risk(c) != RiskUnknown {
		t.Fatal("keystore contents are not inspected, risk must be unknown")
	}
}

func propsOf(c *Component) string {
	b, _ := json.Marshal(c.Properties)
	return string(b)
}

// TestDedupeAcrossInputs: the same algorithm reported by different tools is
// one component with occurrences from each location/source.
func TestDedupeAcrossInputs(t *testing.T) {
	bom := allFixtures(t).BOM()
	checkEnvelope(t, bom)
	count := map[string]int{}
	for _, c := range bom.Components {
		count[c.Prop(PropDedupeKey)]++
	}
	for k, n := range count {
		if n > 1 {
			t.Fatalf("dedupe key %s appears %d times", k, n)
		}
	}
	aes := mustFind(t, bom, AssetAlgorithm, "AES-256-GCM")
	src := aes.Prop(PropSources)
	for _, want := range []string{"cbomkit-theia", "testssl", "zeek-ssl", "qsafe-agent/vpn", "qsafe-agent/ssh"} {
		if !strings.Contains(src, want) {
			t.Fatalf("AES-256-GCM sources %q missing %s", src, want)
		}
	}
	locs := strings.Join(occLocations(aes), "|")
	for _, want := range []string{"/etc/nginx/nginx.conf", "app.example.test:443", "192.0.2.10:443", "/etc/openvpn/client.ovpn", "/etc/ssh/sshd_config"} {
		if !strings.Contains(locs, want) {
			t.Fatalf("AES-256-GCM occurrences %q missing %s", locs, want)
		}
	}
	// RSA-SHA256 named three different ways by three tools.
	sig := mustFind(t, bom, AssetAlgorithm, "RSA-SHA256")
	if !strings.Contains(sig.Prop(PropAliases), "SHA256withRSA") || !strings.Contains(sig.Prop(PropAliases), "sha256WithRSAEncryption") {
		t.Fatalf("aliases %s", sig.Prop(PropAliases))
	}
	// One certificate from CBOMkit, testssl and Zeek.
	n := 0
	for _, c := range bom.Components {
		if c.AssetType() == AssetCertificate && strings.Contains(c.Name, "app.example.test") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("app.example.test certificate appears %d times", n)
	}
	// X25519 from SSH (curve25519-sha256), testssl, Zeek and WireGuard.
	if x := mustFind(t, bom, AssetAlgorithm, "X25519"); len(occLocations(x)) < 4 {
		t.Fatalf("x25519 occurrences %v", occLocations(x))
	}
}

func TestAssetOwnerLinking(t *testing.T) {
	bom := allFixtures(t).BOM()
	mc := bom.Metadata.Component
	if mc.Type != "application" || mc.Name != "payments-api" || mc.Prop(PropHost) != "web-01" || mc.Prop(PropOwner) != "payments-team" {
		t.Fatalf("metadata component %+v", mc)
	}
	for _, c := range bom.Components {
		if c.Prop(PropHost) != "web-01" || c.Prop(PropApplication) != "payments-api" || c.Prop(PropOwner) != "payments-team" || c.Prop(PropOrganisation) != "Example Org" {
			t.Fatalf("component %s not linked to asset/owner: %+v", c.Name, c.Properties)
		}
	}
	host := NewBuilder(job.AssetContext{Hostname: "db-01"}).BOM().Metadata.Component
	if host.Type != "device" || host.Name != "db-01" {
		t.Fatalf("host-only asset %+v", host)
	}
}

func TestFromJob(t *testing.T) {
	sslRaw, _ := json.Marshal(string(fixture(t, "zeek/ssl.log"))) // raw log text form
	x509, _ := zeek.ParseX509(fixture(t, "zeek/x509.log"))
	x509Recs, _ := json.Marshal(x509) // parsed records form
	j := &job.ScanJob{
		Schema: job.SchemaVersion, JobID: "job_1", AgentID: "ag_1", CreatedAt: time.Now(), Asset: testAsset,
		Findings: agentFindings(),
		ToolOutputs: []job.ToolOutput{
			{Tool: job.ToolSyft, Status: job.ToolOK, Data: fixture(t, "syft/cyclonedx.json")},
			{Tool: job.ToolCBOMKit, Status: job.ToolUnavailable, Note: "not installed"},
			{Tool: job.ToolTestSSL, Status: job.ToolOK, Data: fixture(t, "testssl/app.example.test_443.json")},
			{Tool: job.ToolZeekSSL, Status: job.ToolOK, Data: sslRaw},
			{Tool: job.ToolZeekX509, Status: job.ToolOK, Format: job.FormatRecords, Data: x509Recs},
			{Tool: job.ToolGrype, Status: job.ToolOK, Data: fixture(t, "grype/grype.json")},
			{Tool: "mystery", Status: job.ToolOK, Data: []byte(`{}`)},
		},
	}
	bom, notes, err := FromJob(j)
	if err != nil {
		t.Fatal(err)
	}
	checkEnvelope(t, bom)
	mustFind(t, bom, AssetProtocol, "TLS 1.0")                   // zeek raw log
	mustFind(t, bom, AssetCertificate, "CN=legacy.example.test") // zeek records
	mustFind(t, bom, AssetProtocol, "SSH 2.0")
	if len(bom.Vulnerabilities) == 0 {
		t.Fatal("grype vulnerabilities missing")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "mystery") {
		t.Fatalf("notes %v", notes)
	}
}

func TestFindingRisk(t *testing.T) {
	f := agentFindings()
	if r, _ := FindingRisk(f[0]); r != RiskVulnerable {
		t.Fatalf("kex risk %s", r)
	}
	if r, _ := FindingRisk(f[5]); r != RiskResistant {
		t.Fatalf("openvpn aes-256 risk %s", r)
	}
	if r, _ := FindingRisk(job.Finding{Type: "ssh-config", Params: map[string]string{"directive": "KexAlgorithms", "algorithms": "mlkem768x25519-sha256"}}); r != RiskPQCHybrid {
		t.Fatalf("hybrid kex risk %s", r)
	}
}

func TestPublicKeyFindings(t *testing.T) {
	pgp := func(alg, bits, curve, usage, fpr, role string) job.Finding {
		p := map[string]string{"bits": bits, "fingerprint": fpr, "role": role, "user_id": "Archive Key <archive@example.test>"}
		if curve != "" {
			p["curve"] = curve
		}
		if usage != "" {
			p["usage"] = usage
		}
		return job.Finding{Type: "openpgp-public-key", Collector: "openpgp", Path: "/etc/apt/trusted.gpg.d/archive.asc", Algorithm: alg, Params: p}
	}
	fs := []job.Finding{
		pgp("RSA", "4096", "", "", "AAAA", "primary"),
		pgp("ECDSA", "256", "P-256", "signature", "BBBB", "subkey"),
		pgp("Ed25519", "256", "Ed25519Legacy", "signature", "CCCC", "primary"),
		pgp("ECDH", "256", "Curve25519Legacy", "encryption", "DDDD", "subkey"),
		pgp("ElGamal", "2048", "", "encryption", "EEEE", "subkey"),
		{Type: "pem-public-key", Collector: "ssh", Path: "/etc/apk/keys/a.rsa.pub", Algorithm: "RSA", Params: map[string]string{"bits": "4096", "fingerprint": "SHA256:pem"}},
	}
	b := NewBuilder(testAsset)
	b.AddFindings(fs)
	bom := b.BOM()
	checkEnvelope(t, bom)
	for _, want := range []struct{ name, format string }{
		{"RSA-4096 public-key", "OpenPGP"}, {"ECDSA-P256 public-key", "OpenPGP"}, {"Ed25519 public-key", "OpenPGP"},
		{"X25519 public-key", "OpenPGP"}, {"ElGamal-2048 public-key", "OpenPGP"},
	} {
		c := mustFind(t, bom, AssetRelated, want.name)
		rp := c.CryptoProperties.RelatedCryptoMaterialProperties
		if rp.Type != "public-key" || rp.Format != want.format || risk(c) != RiskVulnerable {
			t.Fatalf("%s: %+v risk %s", want.name, rp, risk(c))
		}
	}
	var pemKey *Component
	for i := range bom.Components {
		c := &bom.Components[i]
		if c.AssetType() == AssetRelated && c.CryptoProperties.RelatedCryptoMaterialProperties.Format == "PEM" {
			pemKey = c
		}
	}
	if pemKey == nil || pemKey.Name != "RSA-4096 public-key" || risk(pemKey) != RiskVulnerable {
		t.Fatalf("PEM key component %+v", pemKey)
	}
	if c := mustFind(t, bom, AssetAlgorithm, "X25519"); c.CryptoProperties.AlgorithmProperties.Primitive != "key-agree" {
		t.Fatalf("ECDH subkey primitive %s", c.CryptoProperties.AlgorithmProperties.Primitive)
	}
	if c := mustFind(t, bom, AssetAlgorithm, "ElGamal-2048"); c.CryptoProperties.AlgorithmProperties.Primitive != "pke" {
		t.Fatalf("ElGamal primitive %s", c.CryptoProperties.AlgorithmProperties.Primitive)
	}
	if c := mustFind(t, bom, AssetAlgorithm, "RSA-4096"); !strings.Contains(strings.Join(occLocations(c), ","), "/etc/apk/keys/a.rsa.pub") {
		t.Fatalf("RSA-4096 occurrences %v", occLocations(c))
	}
	for _, f := range fs {
		if r, reason := FindingRisk(f); r != RiskVulnerable {
			t.Errorf("FindingRisk(%s %s) = %s (%s), want %s", f.Type, f.Algorithm, r, reason, RiskVulnerable)
		}
	}
}
