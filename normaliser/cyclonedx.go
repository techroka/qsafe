// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package normaliser converts every QSafe input (Syft SBOMs, CBOMkit-theia
// CBOMs, testssl.sh, Zeek, Grype and agent metadata findings) into a single
// CycloneDX 1.6 CBOM with deduplicated components, per-location occurrences,
// asset/owner linkage and a quantum-risk classification per component.
package normaliser

// Minimal CycloneDX 1.6 model (only the fields QSafe produces/consumes).

const (
	BOMFormat   = "CycloneDX"
	SpecVersion = "1.6"

	TypeCryptoAsset = "cryptographic-asset"
	TypeLibrary     = "library"

	AssetAlgorithm   = "algorithm"
	AssetCertificate = "certificate"
	AssetProtocol    = "protocol"
	AssetRelated     = "related-crypto-material"
)

// Property names QSafe adds to components.
const (
	PropQuantumRisk     = "qsafe:quantum-risk"
	PropQuantumReason   = "qsafe:quantum-risk-reason"
	PropClassicalStatus = "qsafe:classical-status"
	PropDedupeKey       = "qsafe:dedupe-key"
	PropAliases         = "qsafe:aliases"
	PropSources         = "qsafe:sources"
	PropOrganisation    = "qsafe:organisation"
	PropHost            = "qsafe:host"
	PropApplication     = "qsafe:application"
	PropOwner           = "qsafe:owner"
	PropEnvironment     = "qsafe:environment"
	PropCryptoLibrary   = "qsafe:crypto-library"
	PropNote            = "qsafe:note"
)

type BOM struct {
	BOMFormat       string          `json:"bomFormat"`
	SpecVersion     string          `json:"specVersion"`
	SerialNumber    string          `json:"serialNumber,omitempty"`
	Version         int             `json:"version"`
	Metadata        *Metadata       `json:"metadata,omitempty"`
	Components      []Component     `json:"components"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

type Metadata struct {
	Timestamp  string     `json:"timestamp,omitempty"`
	Tools      *Tools     `json:"tools,omitempty"`
	Component  *Component `json:"component,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Tools struct {
	Components []Component `json:"components,omitempty"`
}

type Component struct {
	BOMRef           string            `json:"bom-ref,omitempty"`
	Type             string            `json:"type"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	PURL             string            `json:"purl,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences,omitempty"`
}

type Occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	OID                             string                           `json:"oid,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string   `json:"primitive,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Curve                    string   `json:"curve,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	CertificateExtension  string `json:"certificateExtension,omitempty"`
}

// RelatedCryptoMaterialProperties deliberately has no "value" field: QSafe
// never carries key material, only its type, size and references.
type RelatedCryptoMaterialProperties struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
	Format       string `json:"format,omitempty"`
}

type ProtocolProperties struct {
	Type           string        `json:"type"`
	Version        string        `json:"version,omitempty"`
	CipherSuites   []CipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string      `json:"cryptoRefArray,omitempty"`
}

type CipherSuite struct {
	Name        string   `json:"name,omitempty"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

type Vulnerability struct {
	ID             string     `json:"id"`
	Source         *Source    `json:"source,omitempty"`
	Ratings        []Rating   `json:"ratings,omitempty"`
	Description    string     `json:"description,omitempty"`
	Recommendation string     `json:"recommendation,omitempty"`
	Affects        []Affect   `json:"affects,omitempty"`
	Properties     []Property `json:"properties,omitempty"`
}

type Source struct {
	Name string `json:"name,omitempty"`
	URL  string `json:"url,omitempty"`
}

type Rating struct {
	Severity string `json:"severity,omitempty"`
}

type Affect struct {
	Ref string `json:"ref"`
}

// Prop returns the value of a named property ("" if absent).
func (c Component) Prop(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// AssetType returns cryptoProperties.assetType or "".
func (c Component) AssetType() string {
	if c.CryptoProperties == nil {
		return ""
	}
	return c.CryptoProperties.AssetType
}
