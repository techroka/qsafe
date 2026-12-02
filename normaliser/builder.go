// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"qsafe/job"
)

// Builder accumulates components from many sources and deduplicates them by
// a stable key (assetType + normalised name + parameters).
type Builder struct {
	asset   job.AssetContext
	now     func() time.Time
	entries map[string]*entry
	byRef   map[string]*entry
	order   []string
	vulns   []Vulnerability
	tools   map[string]bool
	notes   []string
}

type entry struct {
	key     string
	comp    Component
	risk    string
	reason  string
	classic string
	aliases map[string]bool
	sources map[string]bool
	occSeen map[string]bool
	notes   map[string]bool
	refs    []string // components this one depends on (risk propagation)
}

// NewBuilder starts a CBOM for the given asset context.
func NewBuilder(asset job.AssetContext) *Builder {
	return &Builder{
		asset: asset, now: time.Now,
		entries: map[string]*entry{}, byRef: map[string]*entry{}, tools: map[string]bool{},
	}
}

// Notes returns non-fatal remarks collected while normalising.
func (b *Builder) Notes() []string { return b.notes }

func (b *Builder) note(format string, a ...any) { b.notes = append(b.notes, fmt.Sprintf(format, a...)) }

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func bomRef(assetType, name, key string) string {
	sum := sha256.Sum256([]byte(key))
	slug := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(slug) > 40 {
		slug = slug[:40]
	}
	return assetType + "/" + slug + "-" + hex.EncodeToString(sum[:4])
}

// upsert returns the entry for key, creating it with mk if needed.
func (b *Builder) upsert(key string, mk func(ref string) Component) *entry {
	if e, ok := b.entries[key]; ok {
		return e
	}
	c := mk("")
	c.BOMRef = bomRef(firstNonEmpty(c.AssetType(), c.Type), c.Name, key)
	e := &entry{key: key, comp: c, aliases: map[string]bool{}, sources: map[string]bool{}, occSeen: map[string]bool{}, notes: map[string]bool{}}
	b.entries[key] = e
	b.byRef[c.BOMRef] = e
	b.order = append(b.order, key)
	return e
}

func (e *entry) addOccurrence(o Occurrence, source string) {
	if source != "" {
		e.sources[source] = true
	}
	if o.Location == "" {
		return
	}
	k := o.Location + "|" + strconv.Itoa(o.Line) + "|" + o.AdditionalContext
	if e.occSeen[k] {
		return
	}
	e.occSeen[k] = true
	if e.comp.Evidence == nil {
		e.comp.Evidence = &Evidence{}
	}
	e.comp.Evidence.Occurrences = append(e.comp.Evidence.Occurrences, o)
}

func (b *Builder) markTool(name string) { b.tools[name] = true }

// AddAlgorithm adds (or merges) an algorithm component and returns its bom-ref.
func (b *Builder) AddAlgorithm(raw, hint string, bits int, occ Occurrence, source string) string {
	cl := Classify(raw, hint, bits)
	key := "algorithm|" + strings.ToLower(cl.Canonical)
	e := b.upsert(key, func(string) Component {
		ap := &AlgorithmProperties{Primitive: cl.Primitive, ParameterSetIdentifier: cl.ParamSet, Curve: cl.Curve, Mode: cl.Mode, NISTQuantumSecurityLevel: cl.NISTLevel}
		return Component{Type: TypeCryptoAsset, Name: cl.Canonical, CryptoProperties: &CryptoProperties{AssetType: AssetAlgorithm, AlgorithmProperties: ap}}
	})
	e.risk, e.reason = cl.Risk, cl.Reason
	if cl.ClassicalStatus != "" {
		e.classic = cl.ClassicalStatus
	}
	if raw != "" && raw != cl.Canonical {
		e.aliases[raw] = true
	}
	e.addOccurrence(occ, source)
	return e.comp.BOMRef
}

// AddProtocol adds (or merges) a protocol component. refs are bom-refs of the
// algorithms it uses; suites are merged by name.
func (b *Builder) AddProtocol(ptype, version, name string, suites []CipherSuite, refs []string, occ Occurrence, source string) string {
	key := "protocol|" + ptype + "|" + version + "|" + strings.ToLower(name)
	e := b.upsert(key, func(string) Component {
		return Component{Type: TypeCryptoAsset, Name: name, CryptoProperties: &CryptoProperties{AssetType: AssetProtocol,
			ProtocolProperties: &ProtocolProperties{Type: ptype, Version: version}}}
	})
	pp := e.comp.CryptoProperties.ProtocolProperties
	for _, s := range suites {
		found := false
		for i := range pp.CipherSuites {
			if pp.CipherSuites[i].Name == s.Name {
				found = true
				pp.CipherSuites[i].Algorithms = unionStrings(pp.CipherSuites[i].Algorithms, s.Algorithms)
			}
		}
		if !found {
			pp.CipherSuites = append(pp.CipherSuites, s)
		}
		refs = append(refs, s.Algorithms...)
	}
	pp.CryptoRefArray = unionStrings(pp.CryptoRefArray, refs)
	e.refs = unionStrings(e.refs, refs)
	e.addOccurrence(occ, source)
	return e.comp.BOMRef
}

// CertInfo describes a certificate from any source.
type CertInfo struct {
	Subject, Issuer     string
	NotBefore, NotAfter string
	Serial, Fingerprint string
	SignatureAlgorithm  string
	KeyAlgorithm        string
	KeyBits             int
	Curve               string
	Format, Extension   string
}

// AddCertificate adds a certificate plus its signature algorithm and public key.
func (b *Builder) AddCertificate(ci CertInfo, occ Occurrence, source string) string {
	cn := normaliseDN(ci.Subject)
	key := "certificate|" + cn + "|" + normaliseDate(ci.NotAfter)
	if ci.NotAfter == "" {
		key = "certificate|" + cn + "|" + strings.ToLower(firstNonEmpty(ci.Serial, ci.Fingerprint))
	}
	var refs []string
	sigRef, keyRef := "", ""
	if ci.SignatureAlgorithm != "" {
		sigRef = b.AddAlgorithm(ci.SignatureAlgorithm, HintSignature, 0, occ, source)
		refs = append(refs, sigRef)
	}
	if ci.KeyAlgorithm != "" {
		algName := ci.KeyAlgorithm
		if ci.Curve != "" {
			algName += " " + ci.Curve
		}
		algRef := b.AddAlgorithm(algName, HintSignature, ci.KeyBits, occ, source)
		keyRef = b.AddKeyMaterial("public-key", algRef, ci.KeyBits, "", "cert:"+key, occ, source)
		refs = append(refs, keyRef)
	}
	e := b.upsert(key, func(string) Component {
		return Component{Type: TypeCryptoAsset, Name: firstNonEmpty(ci.Subject, ci.Fingerprint, "certificate"),
			CryptoProperties: &CryptoProperties{AssetType: AssetCertificate, CertificateProperties: &CertificateProperties{CertificateFormat: firstNonEmpty(ci.Format, "X.509")}}}
	})
	cp := e.comp.CryptoProperties.CertificateProperties
	setIfEmpty(&cp.SubjectName, ci.Subject)
	setIfEmpty(&cp.IssuerName, ci.Issuer)
	setIfEmpty(&cp.NotValidBefore, normaliseTime(ci.NotBefore))
	setIfEmpty(&cp.NotValidAfter, normaliseTime(ci.NotAfter))
	setIfEmpty(&cp.SignatureAlgorithmRef, sigRef)
	setIfEmpty(&cp.SubjectPublicKeyRef, keyRef)
	setIfEmpty(&cp.CertificateExtension, ci.Extension)
	if ci.Serial != "" {
		e.aliases["serial:"+strings.ToUpper(ci.Serial)] = true
	}
	if ci.Fingerprint != "" {
		e.aliases["sha256:"+strings.ToLower(ci.Fingerprint)] = true
	}
	e.refs = unionStrings(e.refs, refs)
	e.addOccurrence(occ, source)
	return e.comp.BOMRef
}

// AddKeyMaterial adds related crypto material (public keys, keystores, the
// *existence* of a private key). It never records key values.
func (b *Builder) AddKeyMaterial(typ, algRef string, size int, format, id string, occ Occurrence, source string) string {
	algName := ""
	if ae := b.byRef[algRef]; ae != nil {
		algName = ae.comp.Name
	}
	key := "related|" + typ + "|" + strings.ToLower(algName) + "|" + strconv.Itoa(size) + "|" + format + "|" + id
	name := strings.TrimSpace(firstNonEmpty(algName, format, "key") + " " + typ)
	e := b.upsert(key, func(string) Component {
		return Component{Type: TypeCryptoAsset, Name: name, CryptoProperties: &CryptoProperties{AssetType: AssetRelated,
			RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{Type: typ, AlgorithmRef: algRef, Size: size, Format: format, ID: shortID(id)}}}
	})
	if algRef != "" {
		e.refs = unionStrings(e.refs, []string{algRef})
	} else if e.risk == "" {
		e.risk, e.reason = RiskUnknown, "contents not inspected"
	}
	e.addOccurrence(occ, source)
	return e.comp.BOMRef
}

// AddLibrary adds a software library (from an SBOM).
func (b *Builder) AddLibrary(name, version, purl, location, source string) string {
	key := "library|" + strings.ToLower(firstNonEmpty(stripPurlQuery(purl), name+"@"+version))
	e := b.upsert(key, func(string) Component {
		return Component{Type: TypeLibrary, Name: name, Version: version, PURL: stripPurlQuery(purl)}
	})
	if isCryptoLibrary(name, purl) {
		e.notes["crypto-library"] = true
	}
	e.addOccurrence(Occurrence{Location: location}, source)
	return e.comp.BOMRef
}

// libraryRef finds an existing library by purl or name@version.
func (b *Builder) libraryRef(name, version, purl string) string {
	if e := b.entries["library|"+strings.ToLower(stripPurlQuery(purl))]; e != nil && purl != "" {
		return e.comp.BOMRef
	}
	if e := b.entries["library|"+strings.ToLower(name+"@"+version)]; e != nil {
		return e.comp.BOMRef
	}
	return ""
}

// BOM finalises the CBOM: resolves protocol/certificate risk from referenced
// algorithms and stamps asset linkage and classification properties.
func (b *Builder) BOM() *BOM {
	// Resolve risk of composite components (protocol, certificate, key) as
	// the worst of their referenced components. Two passes cover key->alg->cert.
	for pass := 0; pass < 3; pass++ {
		for _, k := range b.order {
			e := b.entries[k]
			if len(e.refs) == 0 {
				continue
			}
			worst, reason := "", ""
			for _, r := range e.refs {
				if re := b.byRef[r]; re != nil && re.risk != "" {
					if w := WorseRisk(worst, re.risk); w != worst {
						worst, reason = w, re.comp.Name+": "+re.reason
					}
				}
			}
			if worst != "" {
				e.risk, e.reason = worst, reason
			}
		}
	}
	bom := &BOM{BOMFormat: BOMFormat, SpecVersion: SpecVersion, Version: 1, SerialNumber: "urn:uuid:" + newUUID()}
	bom.Metadata = &Metadata{Timestamp: b.now().UTC().Format(time.RFC3339), Component: b.assetComponent()}
	bom.Metadata.Tools = &Tools{Components: []Component{{Type: "application", Name: "qsafe-normaliser", Version: "0.1.0"}}}
	toolNames := make([]string, 0, len(b.tools))
	for t := range b.tools {
		toolNames = append(toolNames, t)
	}
	sort.Strings(toolNames)
	for _, t := range toolNames {
		bom.Metadata.Tools.Components = append(bom.Metadata.Tools.Components, Component{Type: "application", Name: t})
	}
	bom.Components = make([]Component, 0, len(b.order))
	for _, k := range b.order {
		e := b.entries[k]
		c := e.comp
		var props []Property
		if c.Type == TypeCryptoAsset {
			risk := e.risk
			if risk == "" {
				risk = RiskUnknown
			}
			props = append(props, Property{PropQuantumRisk, risk})
			if e.reason != "" {
				props = append(props, Property{PropQuantumReason, e.reason})
			}
			if e.classic != "" {
				props = append(props, Property{PropClassicalStatus, e.classic})
			}
		}
		if e.notes["crypto-library"] {
			props = append(props, Property{PropCryptoLibrary, "true"})
		}
		for n := range e.notes {
			if n != "crypto-library" {
				props = append(props, Property{PropNote, n})
			}
		}
		props = append(props, Property{PropDedupeKey, e.key})
		if len(e.aliases) > 0 {
			props = append(props, Property{PropAliases, joinSet(e.aliases)})
		}
		if len(e.sources) > 0 {
			props = append(props, Property{PropSources, joinSet(e.sources)})
		}
		props = append(props, b.assetProps()...)
		c.Properties = append(c.Properties, props...)
		bom.Components = append(bom.Components, c)
	}
	bom.Vulnerabilities = b.vulns
	return bom
}

func (b *Builder) assetProps() []Property {
	var p []Property
	add := func(n, v string) {
		if v != "" {
			p = append(p, Property{n, v})
		}
	}
	add(PropOrganisation, b.asset.Organisation)
	add(PropHost, b.asset.Hostname)
	add(PropApplication, b.asset.Application)
	add(PropOwner, b.asset.Owner)
	add(PropEnvironment, b.asset.Environment)
	return p
}

func (b *Builder) assetComponent() *Component {
	typ, name := "device", b.asset.Hostname
	if b.asset.Application != "" {
		typ, name = "application", b.asset.Application
	}
	if name == "" {
		name = "unknown-asset"
	}
	return &Component{BOMRef: "asset/" + slugRe.ReplaceAllString(strings.ToLower(name), "-"), Type: typ, Name: name, Properties: b.assetProps()}
}

// ---- helpers ---------------------------------------------------------------

func setIfEmpty(dst *string, v string) {
	if *dst == "" && v != "" {
		*dst = v
	}
}

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func joinSet(m map[string]bool) string {
	s := make([]string, 0, len(m))
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

func stripPurlQuery(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

func shortID(id string) string {
	if len(id) > 120 {
		return id[:120]
	}
	return id
}

var cnRe = regexp.MustCompile(`(?i)(?:^|[,/]\s*)CN\s*=\s*([^,/]+)`)

func normaliseDN(dn string) string {
	if m := cnRe.FindStringSubmatch(dn); m != nil {
		return strings.ToLower(strings.TrimSpace(m[1]))
	}
	return strings.ToLower(strings.TrimSpace(dn))
}

// normaliseTime accepts RFC3339, "2006-01-02 15:04" (testssl) and Unix epoch
// seconds (Zeek) and returns RFC3339 UTC; unknown formats pass through.
func normaliseTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 1e8 {
		return time.Unix(int64(f), 0).UTC().Format(time.RFC3339)
	}
	return s
}

func normaliseDate(s string) string {
	t := normaliseTime(s)
	if len(t) >= 10 {
		return t[:10]
	}
	return t
}

var cryptoLibs = []string{
	"openssl", "libssl", "libcrypto", "boringssl", "libressl", "gnutls", "nss", "libgcrypt", "libsodium", "nettle",
	"wolfssl", "mbedtls", "bouncycastle", "bcprov", "bcpkix", "cryptography", "pycryptodome", "pycrypto", "pyopenssl",
	"golang.org/x/crypto", "node-forge", "jsrsasign", "crypto-js", "tweetnacl", "ring", "rustls", "liboqs", "oqs",
	"conscrypt", "tink", "jose", "jsonwebtoken", "paramiko", "jsch", "libssh", "openssh",
}

func isCryptoLibrary(name, purl string) bool {
	n := strings.ToLower(name)
	p := strings.ToLower(purl)
	for _, l := range cryptoLibs {
		if n == l || strings.Contains(p, "/"+l+"@") || strings.Contains(p, "/"+l+"/") || strings.HasPrefix(n, l+"-") {
			return true
		}
	}
	return false
}
