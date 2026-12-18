// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"qsafe/job"
	"qsafe/scanners/grype"
	"qsafe/scanners/testssl"
	"qsafe/scanners/zeek"
)

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ---- Syft (CycloneDX SBOM) and CBOMkit-theia (CycloneDX CBOM) -------------

type inBOM struct {
	Components []inComponent `json:"components"`
}

type inComponent struct {
	BOMRef           string            `json:"bom-ref"`
	Type             string            `json:"type"`
	Name             string            `json:"name"`
	Version          string            `json:"version"`
	PURL             string            `json:"purl"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties"`
	Evidence         *Evidence         `json:"evidence"`
	Properties       []Property        `json:"properties"`
	Components       []inComponent     `json:"components"`
}

// AddSyft imports library components from a Syft CycloneDX JSON SBOM. Any
// cryptographic-asset components it contains are imported too.
func (b *Builder) AddSyft(data []byte) error {
	b.markTool(job.ToolSyft)
	return b.addCycloneDX(data, job.ToolSyft)
}

// AddCBOMKit imports a CBOMkit-theia CycloneDX CBOM.
func (b *Builder) AddCBOMKit(data []byte) error {
	b.markTool(job.ToolCBOMKit)
	return b.addCycloneDX(data, job.ToolCBOMKit)
}

func (b *Builder) addCycloneDX(data []byte, source string) error {
	var in inBOM
	if err := json.Unmarshal(data, &in); err != nil {
		return fmt.Errorf("%s: invalid CycloneDX JSON: %w", source, err)
	}
	comps := flatten(in.Components)
	byRef := map[string]inComponent{}
	for _, c := range comps {
		if c.BOMRef != "" {
			byRef[c.BOMRef] = c
		}
	}
	refMap := map[string]string{} // input bom-ref -> our bom-ref
	// Algorithms first so certificates/keys can reference them.
	for _, pass := range []string{AssetAlgorithm, AssetRelated, AssetCertificate, AssetProtocol, ""} {
		for _, c := range comps {
			at := ""
			if c.CryptoProperties != nil {
				at = c.CryptoProperties.AssetType
			}
			if at != pass {
				continue
			}
			occs := occurrencesOf(c)
			switch {
			case c.Type == TypeLibrary || c.Type == "framework":
				if pass == "" {
					loc := ""
					for _, p := range c.Properties {
						if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
							loc = p.Value
							break
						}
					}
					refMap[c.BOMRef] = b.AddLibrary(c.Name, c.Version, c.PURL, loc, source)
				}
			case c.Type == TypeCryptoAsset && c.CryptoProperties != nil:
				for _, o := range occs {
					refMap[c.BOMRef] = b.addCryptoComponent(c, o, refMap, byRef, source)
				}
			}
		}
	}
	return nil
}

func flatten(cs []inComponent) []inComponent {
	var out []inComponent
	for _, c := range cs {
		out = append(out, c)
		out = append(out, flatten(c.Components)...)
	}
	return out
}

func occurrencesOf(c inComponent) []Occurrence {
	if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
		return c.Evidence.Occurrences
	}
	return []Occurrence{{}}
}

func (b *Builder) addCryptoComponent(c inComponent, occ Occurrence, refMap map[string]string, byRef map[string]inComponent, source string) string {
	cp := c.CryptoProperties
	switch cp.AssetType {
	case AssetAlgorithm:
		hint, bits := HintNone, 0
		if ap := cp.AlgorithmProperties; ap != nil {
			hint = primitiveHint(ap.Primitive)
			bits, _ = strconv.Atoi(ap.ParameterSetIdentifier)
		}
		return b.AddAlgorithm(c.Name, hint, bits, occ, source)
	case AssetRelated:
		rp := cp.RelatedCryptoMaterialProperties
		if rp == nil {
			rp = &RelatedCryptoMaterialProperties{Type: "unknown"}
		}
		algRef := refMap[rp.AlgorithmRef]
		if algRef == "" {
			algRef = b.AddAlgorithm(c.Name, HintNone, rp.Size, occ, source)
		}
		// Only type/size/format are imported; any "value" is never read.
		return b.AddKeyMaterial(rp.Type, algRef, rp.Size, rp.Format, occ.Location, occ, source)
	case AssetCertificate:
		ci := CertInfo{Subject: c.Name}
		if p := cp.CertificateProperties; p != nil {
			ci.Subject = firstNonEmpty(p.SubjectName, c.Name)
			ci.Issuer, ci.NotBefore, ci.NotAfter = p.IssuerName, p.NotValidBefore, p.NotValidAfter
			ci.Format, ci.Extension = p.CertificateFormat, p.CertificateExtension
			if s, ok := byRef[p.SignatureAlgorithmRef]; ok {
				ci.SignatureAlgorithm = s.Name
			}
			if k, ok := byRef[p.SubjectPublicKeyRef]; ok {
				ci.KeyAlgorithm = k.Name
				if k.CryptoProperties != nil && k.CryptoProperties.RelatedCryptoMaterialProperties != nil {
					ci.KeyBits = k.CryptoProperties.RelatedCryptoMaterialProperties.Size
				}
			}
		}
		return b.AddCertificate(ci, occ, source)
	case AssetProtocol:
		pp := cp.ProtocolProperties
		if pp == nil {
			pp = &ProtocolProperties{Type: "unknown"}
		}
		var suites []CipherSuite
		for _, s := range pp.CipherSuites {
			suites = append(suites, b.suite(s.Name, s.Identifiers, occ, source))
		}
		var refs []string
		for _, r := range pp.CryptoRefArray {
			if m := refMap[r]; m != "" {
				refs = append(refs, m)
			}
		}
		return b.AddProtocol(pp.Type, pp.Version, c.Name, suites, refs, occ, source)
	}
	return ""
}

func primitiveHint(p string) string {
	switch p {
	case "signature":
		return HintSignature
	case "key-agree", "kem":
		return HintKeyAgree
	case "mac":
		return HintMAC
	case "hash":
		return HintHash
	case "pke":
		return HintPKE
	case "ae", "block-cipher", "stream-cipher":
		return HintCipher
	}
	return HintNone
}

// suite decomposes a cipher suite into algorithm components.
func (b *Builder) suite(name string, ids []string, occ Occurrence, source string) CipherSuite {
	cs := CipherSuite{Name: name, Identifiers: ids}
	p, ok := ParseSuite(name)
	if !ok {
		cs.Algorithms = []string{b.AddAlgorithm(name, HintNone, 0, occ, source)}
		return cs
	}
	if p.KeyExchange != "" {
		kx := p.KeyExchange
		if kx == "RSA" {
			cs.Algorithms = append(cs.Algorithms, b.AddAlgorithm("RSA", HintPKE, 0, occ, source))
		} else if kx != "PSK" {
			cs.Algorithms = append(cs.Algorithms, b.AddAlgorithm(kx, HintKeyAgree, 0, occ, source))
		}
	}
	if a := p.Authentication; a != "" && a != "anon" && a != "PSK" && !(a == "RSA" && p.KeyExchange == "RSA") {
		if a == "DSS" {
			a = "DSA"
		}
		cs.Algorithms = append(cs.Algorithms, b.AddAlgorithm(a, HintSignature, 0, occ, source))
	}
	if p.Cipher != "" && !strings.EqualFold(p.Cipher, "NULL") {
		cs.Algorithms = append(cs.Algorithms, b.AddAlgorithm(p.Cipher, HintCipher, 0, occ, source))
	}
	if p.Hash != "" {
		h := p.Hash
		if h == "SHA" {
			h = "SHA1"
		}
		hint := HintMAC
		if p.IsAEAD() {
			hint = HintHash
		}
		cs.Algorithms = append(cs.Algorithms, b.AddAlgorithm(h, hint, 0, occ, source))
	}
	return cs
}

func hexIdentifiers(hex string) []string {
	h := strings.TrimPrefix(strings.ToLower(hex), "x")
	for len(h) < 4 {
		h = "0" + h
	}
	if len(h) != 4 {
		return []string{"0x" + strings.ToUpper(h)}
	}
	return []string{"0x" + strings.ToUpper(h[:2]), "0x" + strings.ToUpper(h[2:])}
}

// ---- testssl.sh -------------------------------------------------------------

// AddTestSSL imports a parsed testssl.sh result.
func (b *Builder) AddTestSSL(r *testssl.Result) {
	b.markTool(job.ToolTestSSL)
	target := firstNonEmpty(r.Target, r.IP)
	occ := Occurrence{Location: target, AdditionalContext: "testssl.sh"}
	var groupRefs []string
	for _, g := range r.Groups {
		groupRefs = append(groupRefs, b.AddAlgorithm(g, HintKeyAgree, 0, occ, job.ToolTestSSL))
	}
	for _, p := range r.OfferedVersions() {
		var suites []CipherSuite
		for _, c := range r.Ciphers {
			if c.ProtocolVersion != p.Version {
				continue
			}
			name := firstNonEmpty(c.IANAName, c.OpenSSLName)
			s := b.suite(name, hexIdentifiers(c.HexCode), occ, job.ToolTestSSL)
			if kx := testsslKx(c); kx != "" {
				s.Algorithms = unionStrings(s.Algorithms, []string{b.AddAlgorithm(kx, HintKeyAgree, c.KeyExchangeBits, occ, job.ToolTestSSL)})
			}
			suites = append(suites, s)
		}
		refs := groupRefs
		if p.Family == "ssl" {
			refs = nil
		}
		b.AddProtocol(p.Family, p.Version, strings.ToUpper(p.Family)+" "+p.Version, suites, refs, occ, job.ToolTestSSL)
	}
	for _, c := range r.Certificates {
		b.AddCertificate(CertInfo{
			Subject: "CN=" + c.CommonName, Issuer: c.Issuer, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
			Serial: c.Serial, Fingerprint: c.FingerprintSHA256, SignatureAlgorithm: c.SignatureAlgorithm,
			KeyAlgorithm: testsslKeyAlg(c.KeyAlgorithm), KeyBits: c.KeyBits, Curve: c.Curve,
		}, occ, job.ToolTestSSL)
	}
}

// testsslKx maps "ECDH 253" style key exchange to a concrete group.
func testsslKx(c testssl.Cipher) string {
	switch strings.ToUpper(c.KeyExchange) {
	case "ECDH", "ECDHE":
		switch c.KeyExchangeBits {
		case 253:
			return "X25519"
		case 448:
			return "X448"
		case 256:
			return "ECDH-P256"
		case 384:
			return "ECDH-P384"
		case 521:
			return "ECDH-P521"
		}
	case "DH", "DHE":
		if c.KeyExchangeBits > 0 {
			return "DH-" + strconv.Itoa(c.KeyExchangeBits)
		}
	}
	return ""
}

func testsslKeyAlg(a string) string {
	if strings.EqualFold(a, "EC") {
		return "ECDSA"
	}
	return a
}

// ---- Zeek -------------------------------------------------------------------

// AddZeekSSL imports Zeek ssl.log records.
func (b *Builder) AddZeekSSL(recs []zeek.SSLRecord) {
	b.markTool("zeek")
	for _, r := range recs {
		occ := Occurrence{Location: r.Endpoint(), AdditionalContext: strings.TrimSpace("zeek ssl.log " + r.ServerName)}
		family, version := r.ProtocolVersion()
		var refs []string
		if r.Curve != "" {
			refs = append(refs, b.AddAlgorithm(r.Curve, HintKeyAgree, 0, occ, job.ToolZeekSSL))
		}
		var suites []CipherSuite
		if r.Cipher != "" {
			suites = append(suites, b.suite(r.Cipher, nil, occ, job.ToolZeekSSL))
		}
		b.AddProtocol(family, version, strings.ToUpper(family)+" "+version, suites, refs, occ, job.ToolZeekSSL)
	}
}

// AddZeekX509 imports Zeek x509.log records.
func (b *Builder) AddZeekX509(recs []zeek.X509Record) {
	b.markTool("zeek")
	for _, r := range recs {
		occ := Occurrence{Location: "zeek x509.log", AdditionalContext: "fingerprint " + r.Fingerprint}
		if len(r.SANDNS) > 0 {
			occ.Location = r.SANDNS[0]
		}
		keyAlg := r.KeyType
		if keyAlg == "" {
			keyAlg = r.KeyAlg
		}
		b.AddCertificate(CertInfo{
			Subject: r.Subject, Issuer: r.Issuer, NotBefore: r.NotBefore, NotAfter: r.NotAfter,
			Serial: r.Serial, Fingerprint: r.Fingerprint, SignatureAlgorithm: r.SigAlg,
			KeyAlgorithm: keyAlg, KeyBits: r.KeyLength, Curve: r.Curve,
		}, occ, job.ToolZeekX509)
	}
}

// ---- Grype ------------------------------------------------------------------

// AddGrype imports Grype matches as CycloneDX vulnerabilities linked to the
// affected library components (added if the SBOM did not contain them).
func (b *Builder) AddGrype(r *grype.Report) {
	b.markTool(job.ToolGrype)
	idx := map[string]int{}
	for _, m := range r.Matches {
		a := m.Artifact
		ref := b.libraryRef(a.Name, a.Version, a.PURL)
		if ref == "" {
			loc := ""
			if len(a.Locations) > 0 {
				loc = a.Locations[0].Path
			}
			ref = b.AddLibrary(a.Name, a.Version, a.PURL, loc, job.ToolGrype)
		}
		v := m.Vulnerability
		if i, ok := idx[v.ID]; ok {
			b.vulns[i].Affects = append(b.vulns[i].Affects, Affect{Ref: ref})
			continue
		}
		vv := Vulnerability{ID: v.ID, Description: v.Description, Source: &Source{Name: v.Namespace, URL: v.DataSource},
			Ratings: []Rating{{Severity: strings.ToLower(v.Severity)}}, Affects: []Affect{{Ref: ref}}}
		if len(v.Fix.Versions) > 0 {
			vv.Recommendation = "Upgrade " + a.Name + " to " + strings.Join(v.Fix.Versions, " or ")
		}
		vv.Properties = []Property{{"qsafe:package", a.Name + "@" + a.Version}, {"qsafe:fix-state", v.Fix.State}}
		idx[v.ID] = len(b.vulns)
		b.vulns = append(b.vulns, vv)
	}
}

// ---- Agent metadata findings -----------------------------------------------

var sshDirectiveHint = map[string]string{
	"KexAlgorithms": HintKeyAgree, "Ciphers": HintCipher, "MACs": HintMAC,
	"HostKeyAlgorithms": HintSignature, "PubkeyAcceptedAlgorithms": HintSignature,
	"CASignatureAlgorithms": HintSignature, "HostbasedAcceptedAlgorithms": HintSignature,
}

// AddFindings imports agent collector findings.
func (b *Builder) AddFindings(fs []job.Finding) {
	if len(fs) > 0 {
		b.markTool("qsafe-agent")
	}
	for _, f := range fs {
		line, _ := strconv.Atoi(f.Params["line"])
		occ := Occurrence{Location: f.Path, Line: line, AdditionalContext: f.Params["directive"]}
		src := "qsafe-agent/" + f.Collector
		switch f.Type {
		case "ssh-config":
			hint, ok := sshDirectiveHint[f.Params["directive"]]
			if !ok {
				continue
			}
			var refs []string
			for _, a := range splitCSV(f.Params["algorithms"]) {
				refs = append(refs, b.AddAlgorithm(a, hint, 0, occ, src))
			}
			b.AddProtocol("ssh", "2.0", "SSH 2.0", nil, refs, occ, src)
		case "ssh-host-key", "ssh-public-key":
			bits, _ := strconv.Atoi(f.Params["bits"])
			alg := f.Algorithm
			if c := f.Params["curve"]; c != "" {
				alg += " " + c
			}
			algRef := b.AddAlgorithm(alg, HintSignature, bits, occ, src)
			b.AddKeyMaterial("public-key", algRef, bits, "OpenSSH", f.Params["fingerprint"], occ, src)
		case "openpgp-public-key", "pem-public-key":
			bits, _ := strconv.Atoi(f.Params["bits"])
			alg := f.Algorithm
			if c := f.Params["curve"]; c != "" {
				alg += " " + c
			}
			format := "PEM"
			if f.Type == "openpgp-public-key" {
				format = "OpenPGP"
				occ.AdditionalContext = strings.TrimSpace("OpenPGP " + f.Params["role"] + " key " + f.Params["user_id"])
			}
			algRef := b.AddAlgorithm(alg, publicKeyHint(f), bits, occ, src)
			b.AddKeyMaterial("public-key", algRef, bits, format, f.Params["fingerprint"], occ, src)
		case "vpn-openvpn":
			algs := splitCSV(f.Params["algorithms"])
			if len(algs) == 0 {
				continue
			}
			var refs []string
			var suites []CipherSuite
			switch f.Params["kind"] {
			case "cipher-suite":
				for _, a := range algs {
					suites = append(suites, b.suite(a, nil, occ, src))
				}
			case "mac":
				for _, a := range algs {
					refs = append(refs, b.AddAlgorithm(a, HintMAC, 0, occ, src))
				}
			case "key-agree":
				for _, a := range algs {
					refs = append(refs, b.AddAlgorithm(a, HintKeyAgree, 0, occ, src))
				}
			case "cipher":
				for _, a := range algs {
					refs = append(refs, b.AddAlgorithm(a, HintCipher, 0, occ, src))
				}
			default:
				continue
			}
			b.AddProtocol("other", "", "OpenVPN", suites, refs, occ, src)
		case "vpn-wireguard":
			var refs []string
			for _, a := range splitCSV(f.Params["algorithms"]) {
				hint := HintNone
				if strings.EqualFold(a, "BLAKE2s") {
					hint = HintHash
				}
				refs = append(refs, b.AddAlgorithm(a, hint, 0, occ, src))
			}
			ref := b.AddProtocol("other", "1", "WireGuard", nil, refs, occ, src)
			if f.Params["psk_present"] == "true" {
				b.byRef[ref].notes["PresharedKey configured: symmetric PSK mixed into handshake gives some harvest-now-decrypt-later protection"] = true
			}
		case "db-tls":
			occ.AdditionalContext = f.Params["engine"]
			if f.Params["tls"] == "refused" {
				ref := b.AddProtocol("other", "", "PostgreSQL without TLS", nil, nil, occ, src)
				b.byRef[ref].notes["server does not offer TLS: logins and data cross the network in the clear"] = true
				continue
			}
			var refs []string
			if g := f.Params["group"]; g != "" {
				refs = append(refs, b.AddAlgorithm(g, HintKeyAgree, 0, occ, src))
			}
			var suites []CipherSuite
			if cs := f.Params["cipher_suite"]; cs != "" {
				suites = append(suites, b.suite(cs, nil, occ, src))
			}
			v := f.Params["protocol"]
			ref := b.AddProtocol("tls", v, "TLS "+v, suites, refs, occ, src)
			b.byRef[ref].notes["negotiated by the QSafe agent with the database server"] = true
		case "db-tls-certificate":
			occ.AdditionalContext = f.Params["engine"] + " server certificate"
			bits, _ := strconv.Atoi(f.Params["bits"])
			b.AddCertificate(CertInfo{
				Subject: f.Params["subject"], Issuer: f.Params["issuer"], NotBefore: f.Params["not_before"], NotAfter: f.Params["not_after"],
				Serial: f.Params["serial"], Fingerprint: f.Params["fingerprint"], SignatureAlgorithm: f.Params["signature_algorithm"],
				KeyAlgorithm: f.Params["key_algorithm"], KeyBits: bits, Curve: f.Params["curve"],
			}, occ, src)
		case "db-tls-config":
			occ.AdditionalContext = f.Params["engine"] + " ssl settings"
			if f.Params["ssl"] != "on" {
				continue
			}
			var refs []string
			for _, g := range strings.FieldsFunc(f.Params["groups"], func(r rune) bool { return r == ':' || r == ',' }) {
				refs = append(refs, b.AddAlgorithm(strings.TrimSpace(g), HintKeyAgree, 0, occ, src))
			}
			ref := b.AddProtocol("tls", "", "PostgreSQL TLS settings", nil, refs, occ, src)
			e := b.byRef[ref]
			if m := f.Params["min_protocol"]; m != "" {
				e.notes["ssl_min_protocol_version = "+m] = true
				if m == "TLSv1" || m == "TLSv1.1" {
					e.notes["allows TLS versions below 1.2, which are deprecated"] = true
				}
			}
			if c := f.Params["ciphers"]; c != "" {
				e.notes["ssl_ciphers = "+c+" (applies to TLS 1.2 and below)"] = true
			}
		case "db-password-hash":
			occ.AdditionalContext = f.Params["engine"] + " password_encryption"
			b.AddAlgorithm(f.Params["algorithm"], HintHash, 0, occ, src)
		case "vpn-strongswan":
			ptype, name := "ike", "IKEv2"
			if k := f.Params["kind"]; k == "esp" || k == "ah" {
				ptype, name = "ipsec", "IPsec "+strings.ToUpper(k)
			}
			var refs []string
			for _, prop := range splitCSV(f.Params["proposals"]) {
				for _, t := range strings.Split(strings.TrimSuffix(prop, "!"), "-") {
					lt := strings.ToLower(t)
					if lt == "" || lt == "esn" || lt == "noesn" || lt == "default" {
						continue
					}
					hint := HintIKE
					if strings.HasPrefix(lt, "sha") || strings.HasPrefix(lt, "md5") {
						hint = HintMAC
					}
					refs = append(refs, b.AddAlgorithm(t, hint, 0, occ, src))
				}
			}
			b.AddProtocol(ptype, "", name, nil, refs, occ, src)
		case "java-keystore":
			b.AddKeyMaterial("other", "", 0, f.Params["keystore_type"], f.Path, occ, src)
		}
	}
}

func publicKeyHint(f job.Finding) string {
	if f.Params["usage"] != "encryption" {
		return HintSignature
	}
	switch f.Algorithm {
	case "ECDH", "X25519", "X448":
		return HintKeyAgree
	}
	return HintPKE
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// FindingRisk classifies the algorithms named by a single agent finding and
// returns the worst risk (used for the findings table / dashboard severity).
func FindingRisk(f job.Finding) (risk, reason string) {
	b := NewBuilder(job.AssetContext{})
	b.AddFindings([]job.Finding{f})
	bom := b.BOM()
	for _, c := range bom.Components {
		r := c.Prop(PropQuantumRisk)
		if w := WorseRisk(risk, r); w != risk {
			risk, reason = w, c.Name+": "+c.Prop(PropQuantumReason)
		}
	}
	if risk == "" {
		risk = RiskUnknown
	}
	return risk, reason
}

// FromJob normalises a complete scan job into a CBOM.
func FromJob(j *job.ScanJob) (*BOM, []string, error) {
	b := NewBuilder(j.Asset)
	b.AddFindings(j.Findings)
	for _, to := range j.ToolOutputs {
		if to.Status != job.ToolOK || len(to.Data) == 0 {
			continue
		}
		var err error
		switch to.Tool {
		case job.ToolSyft:
			err = b.AddSyft(to.Data)
		case job.ToolCBOMKit:
			err = b.AddCBOMKit(to.Data)
		case job.ToolTestSSL:
			var r *testssl.Result
			if r, err = testssl.Parse(to.Data); err == nil {
				b.AddTestSSL(r)
			}
		case job.ToolZeekSSL:
			var recs []zeek.SSLRecord
			if recs, err = zeekRecords(to.Data, zeek.ParseSSL); err == nil {
				b.AddZeekSSL(recs)
			}
		case job.ToolZeekX509:
			var recs []zeek.X509Record
			if recs, err = zeekRecords(to.Data, zeek.ParseX509); err == nil {
				b.AddZeekX509(recs)
			}
		case job.ToolGrype:
			var r *grype.Report
			if r, err = grype.Parse(to.Data); err == nil {
				b.AddGrype(r)
			}
		default:
			b.note("unknown tool output %q ignored", to.Tool)
		}
		if err != nil {
			b.note("%s: %v", to.Tool, err)
		}
	}
	return b.BOM(), b.Notes(), nil
}

// zeekRecords accepts either a JSON array of parsed records or a JSON string
// holding the raw log text (TSV or JSON lines).
func zeekRecords[T any](data []byte, parse func([]byte) ([]T, error)) ([]T, error) {
	var recs []T
	if err := json.Unmarshal(data, &recs); err == nil {
		return recs, nil
	}
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("zeek: data must be a records array or a log string")
	}
	return parse([]byte(raw))
}
