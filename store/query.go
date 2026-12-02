// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// The listing types use camelCase JSON to match the web dashboard contract
// (web/src/api/types.ts): extra fields are additive.

// AssetView is one row of GET /v1/assets.
type AssetView struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	Environment    string     `json:"environment"`
	Organisation   string     `json:"organisation"`
	Owner          string     `json:"owner,omitempty"`
	ParentID       string     `json:"parentId,omitempty"`
	LastScanAt     *time.Time `json:"lastScanAt,omitempty"`
	ComponentCount int        `json:"componentCount"`
	WorstRisk      string     `json:"worstRisk,omitempty"`
}

// OccurrenceView is one location of a component.
type OccurrenceView struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Context  string `json:"context,omitempty"`
}

// ComponentView is one row of GET /v1/components.
type ComponentView struct {
	ID               string           `json:"id"`
	AssetID          string           `json:"assetId"`
	AssetName        string           `json:"assetName"`
	Name             string           `json:"name"`
	Algorithm        string           `json:"algorithm"`
	ComponentType    string           `json:"componentType"`
	AssetType        string           `json:"assetType,omitempty"`
	Primitive        string           `json:"primitive,omitempty"`
	ParameterSet     string           `json:"parameterSet,omitempty"`
	NISTQuantumLevel *int             `json:"nistQuantumLevel,omitempty"`
	QuantumRisk      string           `json:"quantumRisk,omitempty"`
	QuantumSafe      bool             `json:"quantumSafe"`
	ClassicalStatus  string           `json:"classicalStatus,omitempty"`
	Version          string           `json:"version,omitempty"`
	PURL             string           `json:"purl,omitempty"`
	Occurrences      []OccurrenceView `json:"occurrences"`
}

// FindingView is one row of GET /v1/findings.
type FindingView struct {
	ID             string            `json:"id"`
	Severity       string            `json:"severity"`
	Title          string            `json:"title"`
	AssetID        string            `json:"assetId"`
	Recommendation string            `json:"recommendation,omitempty"`
	Type           string            `json:"type"`
	Collector      string            `json:"collector,omitempty"`
	Path           string            `json:"path,omitempty"`
	Algorithm      string            `json:"algorithm,omitempty"`
	Evidence       string            `json:"evidence,omitempty"`
	QuantumRisk    string            `json:"quantumRisk,omitempty"`
	RiskReason     string            `json:"riskReason,omitempty"`
	Params         map[string]string `json:"params,omitempty"`
	CreatedAt      time.Time         `json:"createdAt"`
}

// QuantumSafe reports whether a risk class needs no migration.
func QuantumSafe(risk string) bool {
	switch risk {
	case "pqc", "pqc-hybrid", "quantum-resistant":
		return true
	}
	return false
}

// SeverityForRisk maps a quantum risk class to a dashboard severity.
func SeverityForRisk(risk string) string {
	switch risk {
	case "quantum-vulnerable":
		return "high"
	case "quantum-weakened":
		return "medium"
	case "unknown", "":
		return "low"
	}
	return "info"
}

// RecommendationForRisk returns migration guidance for a risk class.
func RecommendationForRisk(risk string) string {
	switch risk {
	case "quantum-vulnerable":
		return "Inventory and plan migration to NIST PQC (ML-KEM / FIPS 203 for key exchange, ML-DSA / FIPS 204 or SLH-DSA / FIPS 205 for signatures), using hybrid modes during transition."
	case "quantum-weakened":
		return "Prefer 256-bit symmetric keys (AES-256, ChaCha20-Poly1305) and SHA-384 or stronger."
	case "unknown":
		return "Review manually: QSafe could not classify this item."
	}
	return ""
}

const latestSnapshots = `latest AS (SELECT DISTINCT ON (asset_id) id, asset_id FROM snapshots ORDER BY asset_id, created_at DESC)`

// ListAssets returns all assets with component counts from their latest snapshot.
func (s *Store) ListAssets(ctx context.Context) ([]AssetView, error) {
	rows, err := s.Pool.Query(ctx, `WITH `+latestSnapshots+`
		SELECT a.id, a.name, a.kind, a.environment, o.name, coalesce(ow.name,''), coalesce(a.parent_asset_id::text,''), a.last_scan_at,
		  (SELECT count(*) FROM crypto_components c JOIN latest l ON l.id = c.snapshot_id WHERE c.asset_id = a.id AND c.component_type = 'cryptographic-asset'),
		  coalesce((SELECT c.quantum_risk FROM crypto_components c JOIN latest l ON l.id = c.snapshot_id WHERE c.asset_id = a.id
		     ORDER BY CASE c.quantum_risk WHEN 'quantum-vulnerable' THEN 5 WHEN 'quantum-weakened' THEN 4 WHEN 'unknown' THEN 3 WHEN 'pqc-hybrid' THEN 2 WHEN 'quantum-resistant' THEN 1 ELSE 0 END DESC LIMIT 1), '')
		FROM assets a JOIN organisations o ON o.id = a.organisation_id LEFT JOIN owners ow ON ow.id = a.owner_id
		ORDER BY a.kind, a.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetView{}
	for rows.Next() {
		var a AssetView
		if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.Environment, &a.Organisation, &a.Owner, &a.ParentID, &a.LastScanAt, &a.ComponentCount, &a.WorstRisk); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ComponentFilter narrows ListComponents.
type ComponentFilter struct {
	AssetID          string
	Risk             string
	IncludeLibraries bool
	Limit            int
}

// ListComponents returns components from each asset's latest snapshot.
func (s *Store) ListComponents(ctx context.Context, f ComponentFilter) ([]ComponentView, error) {
	where := []string{"true"}
	args := []any{}
	if !f.IncludeLibraries {
		where = append(where, "c.component_type = 'cryptographic-asset'")
	}
	if f.AssetID != "" {
		args = append(args, f.AssetID)
		where = append(where, fmt.Sprintf("c.asset_id::text = $%d", len(args)))
	}
	if f.Risk != "" {
		args = append(args, f.Risk)
		where = append(where, fmt.Sprintf("c.quantum_risk = $%d", len(args)))
	}
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 1000
	}
	args = append(args, f.Limit)
	q := `WITH ` + latestSnapshots + `
		SELECT c.id, c.asset_id, a.name, c.name, c.component_type, coalesce(c.asset_type,''), coalesce(c.primitive,''), coalesce(c.parameter_set,''),
		  c.nist_quantum_level, coalesce(c.quantum_risk,''), coalesce(c.classical_status,''), coalesce(c.version,''), coalesce(c.purl,''),
		  coalesce((SELECT json_agg(json_build_object('location', o.location, 'line', coalesce(o.line,0), 'context', coalesce(o.context,'')) ORDER BY o.location)
		            FROM component_occurrences o WHERE o.component_id = c.id), '[]')
		FROM crypto_components c JOIN latest l ON l.id = c.snapshot_id JOIN assets a ON a.id = c.asset_id
		WHERE ` + strings.Join(where, " AND ") + fmt.Sprintf(`
		ORDER BY CASE c.quantum_risk WHEN 'quantum-vulnerable' THEN 0 WHEN 'quantum-weakened' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END, c.asset_type, c.name
		LIMIT $%d`, len(args))
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ComponentView{}
	for rows.Next() {
		var c ComponentView
		var occ []byte
		if err := rows.Scan(&c.ID, &c.AssetID, &c.AssetName, &c.Name, &c.ComponentType, &c.AssetType, &c.Primitive, &c.ParameterSet,
			&c.NISTQuantumLevel, &c.QuantumRisk, &c.ClassicalStatus, &c.Version, &c.PURL, &occ); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(occ, &c.Occurrences)
		c.Algorithm = c.Name
		c.QuantumSafe = QuantumSafe(c.QuantumRisk)
		out = append(out, c)
	}
	return out, rows.Err()
}

var findingLabels = map[string]string{
	"ssh-config": "SSH configuration", "ssh-host-key": "SSH host key", "ssh-public-key": "SSH public key",
	"vpn-openvpn": "OpenVPN", "vpn-wireguard": "WireGuard", "vpn-strongswan": "strongSwan IPsec", "java-keystore": "Java keystore",
}

// ListFindings returns agent findings and Grype vulnerabilities from each
// asset's latest snapshot.
func (s *Store) ListFindings(ctx context.Context, assetID string) ([]FindingView, error) {
	args := []any{}
	cond := "true"
	if assetID != "" {
		args = append(args, assetID)
		cond = "f.asset_id::text = $1"
	}
	rows, err := s.Pool.Query(ctx, `WITH `+latestSnapshots+`
		SELECT f.id, f.asset_id, f.type, f.collector, f.path, coalesce(f.algorithm,''), f.params, coalesce(f.evidence,''), f.quantum_risk, coalesce(f.risk_reason,''), f.created_at
		FROM findings f JOIN latest l ON l.id = f.snapshot_id WHERE `+cond+` ORDER BY f.created_at DESC, f.path`, args...)
	if err != nil {
		return nil, err
	}
	out := []FindingView{}
	for rows.Next() {
		var f FindingView
		var params []byte
		if err := rows.Scan(&f.ID, &f.AssetID, &f.Type, &f.Collector, &f.Path, &f.Algorithm, &params, &f.Evidence, &f.QuantumRisk, &f.RiskReason, &f.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal(params, &f.Params)
		label := findingLabels[f.Type]
		if label == "" {
			label = f.Type
		}
		subject := f.Algorithm
		if d := f.Params["directive"]; d != "" {
			label += " " + d
		}
		if subject == "" {
			subject = firstNonEmptyStr(f.Params["referenced_path"], f.Params["host_key_path"], f.Path)
		}
		f.Title = label + ": " + subject
		f.Severity = SeverityForRisk(f.QuantumRisk)
		f.Recommendation = RecommendationForRisk(f.QuantumRisk)
		out = append(out, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	vcond := "true"
	if assetID != "" {
		vcond = "v.asset_id::text = $1"
	}
	vrows, err := s.Pool.Query(ctx, `WITH `+latestSnapshots+`
		SELECT v.id, v.asset_id, v.vuln_id, coalesce(v.severity,''), coalesce(v.package,''), coalesce(v.recommendation,''), coalesce(v.source_url,''), v.created_at
		FROM vulnerabilities v JOIN latest l ON l.id = v.snapshot_id WHERE `+vcond, args...)
	if err != nil {
		return nil, err
	}
	defer vrows.Close()
	for vrows.Next() {
		var f FindingView
		var vid, pkg, url string
		if err := vrows.Scan(&f.ID, &f.AssetID, &vid, &f.Severity, &pkg, &f.Recommendation, &url, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.Type, f.Collector = "vulnerability", "grype"
		f.Title = vid + " in " + pkg
		f.Evidence = url
		switch f.Severity {
		case "critical", "high", "medium", "low":
		case "negligible":
			f.Severity = "info"
		default:
			f.Severity = "low"
		}
		out = append(out, f)
	}
	return out, vrows.Err()
}

func firstNonEmptyStr(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
