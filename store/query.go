// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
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
	AssetName      string            `json:"assetName,omitempty"`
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
	// Triage is the finding's triage state (status "open" when never triaged).
	Triage TriageView `json:"triage"`

	findingKey string // stable identity; "" for rows written before 0003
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

// AssetFilter narrows ListAssets.
type AssetFilter struct {
	// Name is an exact asset name. Host names match case-insensitively
	// (NormaliseHostname). Encrypted names are found through the blind index.
	Name string
	// Kind is "host" or "application" (empty: both).
	Kind string
}

// assetNameCond builds the WHERE condition for an asset name lookup on alias
// a, appending its arguments to args.
func (s *Store) assetNameCond(ctx context.Context, f AssetFilter, args *[]any) (string, error) {
	kinds := []string{"host", "application"}
	if f.Kind != "" {
		kinds = []string{f.Kind}
	}
	var conds []string
	for _, k := range kinds {
		var plain string
		switch k {
		case "host":
			*args = append(*args, NormaliseHostname(f.Name))
			plain = fmt.Sprintf("(a.kind = 'host' AND rtrim(lower(btrim(a.name)), '.') = $%d)", len(*args))
		case "application":
			*args = append(*args, f.Name)
			plain = fmt.Sprintf("(a.kind = 'application' AND a.name = $%d)", len(*args))
		default:
			return "", fmt.Errorf("unknown asset kind %q", k)
		}
		if s.Enc == nil {
			conds = append(conds, plain)
			continue
		}
		domain, norm := assetIndexInput(k, f.Name)
		h, err := s.Enc.BlindIndex(ctx, domain, norm)
		if err != nil {
			return "", err
		}
		*args = append(*args, h[0])
		conds = append(conds, fmt.Sprintf("(a.kind = '%s' AND a.name_bidx = $%d)", k, len(*args)),
			"(a.name_enc IS NULL AND "+plain+")") // legacy rows not yet encrypted
	}
	return "(" + strings.Join(conds, " OR ") + ")", nil
}

// ListAssets returns assets (optionally filtered) with component counts from
// their latest snapshot.
func (s *Store) ListAssets(ctx context.Context, f AssetFilter) ([]AssetView, error) {
	where := "true"
	args := []any{}
	if f.Kind != "" && f.Kind != "host" && f.Kind != "application" {
		return nil, fmt.Errorf("unknown asset kind %q", f.Kind)
	}
	if f.Name != "" {
		cond, err := s.assetNameCond(ctx, f, &args)
		if err != nil {
			return nil, err
		}
		where = cond
	} else if f.Kind != "" {
		args = append(args, f.Kind)
		where = "a.kind = $1"
	}
	rows, err := s.Pool.Query(ctx, `WITH `+latestSnapshots+`
		SELECT a.id, a.name, a.name_enc, a.kind, a.environment, o.name, coalesce(ow.name,''), coalesce(a.parent_asset_id::text,''), a.last_scan_at,
		  (SELECT count(*) FROM crypto_components c JOIN latest l ON l.id = c.snapshot_id WHERE c.asset_id = a.id AND c.component_type = 'cryptographic-asset'),
		  coalesce((SELECT c.quantum_risk FROM crypto_components c JOIN latest l ON l.id = c.snapshot_id WHERE c.asset_id = a.id
		     ORDER BY CASE c.quantum_risk WHEN 'quantum-vulnerable' THEN 5 WHEN 'quantum-weakened' THEN 4 WHEN 'unknown' THEN 3 WHEN 'pqc-hybrid' THEN 2 WHEN 'quantum-resistant' THEN 1 ELSE 0 END DESC LIMIT 1), '')
		FROM assets a JOIN organisations o ON o.id = a.organisation_id LEFT JOIN owners ow ON ow.id = a.owner_id
		WHERE `+where+`
		ORDER BY a.kind, a.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetView{}
	type sealed struct {
		legacy *string
		env    []byte
	}
	var names []sealed
	for rows.Next() {
		var a AssetView
		var n sealed
		if err := rows.Scan(&a.ID, &n.legacy, &n.env, &a.Kind, &a.Environment, &a.Organisation, &a.Owner, &a.ParentID, &a.LastScanAt, &a.ComponentCount, &a.WorstRisk); err != nil {
			return nil, err
		}
		out = append(out, a)
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	op := s.newOpener()
	for i := range out {
		op.text("assets", "name", out[i].ID, names[i].legacy, names[i].env, &out[i].Name)
	}
	if err := op.open(ctx); err != nil {
		return nil, err
	}
	if op.encrypted() { // SQL could not sort encrypted names
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Kind != out[j].Kind {
				return out[i].Kind < out[j].Kind
			}
			return out[i].Name < out[j].Name
		})
	}
	return out, nil
}

// ComponentFilter narrows ListComponents.
type ComponentFilter struct {
	AssetID          string
	Risk             string
	IncludeLibraries bool
	Limit            int
	// All returns every matching component (exports); Limit is ignored.
	All bool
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
	limit := "ALL"
	if !f.All {
		args = append(args, f.Limit)
		limit = fmt.Sprintf("$%d", len(args))
	}
	q := `WITH ` + latestSnapshots + `
		SELECT c.id, c.asset_id, a.name, a.name_enc, c.name, c.component_type, coalesce(c.asset_type,''), coalesce(c.primitive,''), coalesce(c.parameter_set,''),
		  c.nist_quantum_level, coalesce(c.quantum_risk,''), coalesce(c.classical_status,''), coalesce(c.version,''), coalesce(c.purl,'')
		FROM crypto_components c JOIN latest l ON l.id = c.snapshot_id JOIN assets a ON a.id = c.asset_id
		WHERE ` + strings.Join(where, " AND ") + fmt.Sprintf(`
		ORDER BY CASE c.quantum_risk WHEN 'quantum-vulnerable' THEN 0 WHEN 'quantum-weakened' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END, c.asset_type, c.name, c.id
		LIMIT %s`, limit)
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ComponentView{}
	op := s.newOpener()
	type sealed struct {
		legacy *string
		env    []byte
	}
	var assetNames []sealed
	for rows.Next() {
		var c ComponentView
		var n sealed
		if err := rows.Scan(&c.ID, &c.AssetID, &n.legacy, &n.env, &c.Name, &c.ComponentType, &c.AssetType, &c.Primitive, &c.ParameterSet,
			&c.NISTQuantumLevel, &c.QuantumRisk, &c.ClassicalStatus, &c.Version, &c.PURL); err != nil {
			return nil, err
		}
		c.Algorithm = c.Name
		c.QuantumSafe = QuantumSafe(c.QuantumRisk)
		c.Occurrences = []OccurrenceView{}
		out = append(out, c)
		assetNames = append(assetNames, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		op.text("assets", "name", out[i].AssetID, assetNames[i].legacy, assetNames[i].env, &out[i].AssetName)
	}
	if err := s.loadOccurrences(ctx, out, op); err != nil {
		return nil, err
	}
	// One batch unwrap for the whole page: asset names and occurrences.
	if err := op.open(ctx); err != nil {
		return nil, err
	}
	if op.encrypted() {
		for i := range out {
			occ := out[i].Occurrences
			sort.SliceStable(occ, func(a, b int) bool { return occ[a].Location < occ[b].Location })
		}
	}
	return out, nil
}

// loadOccurrences attaches the occurrences of comps (ordered by location;
// encrypted ones are resolved when op is opened).
func (s *Store) loadOccurrences(ctx context.Context, comps []ComponentView, op *opener) error {
	if len(comps) == 0 {
		return nil
	}
	idx := make(map[string]int, len(comps))
	ids := make([]string, len(comps))
	for i, c := range comps {
		idx[c.ID], ids[i] = i, c.ID
	}
	rows, err := s.Pool.Query(ctx, `SELECT o.id, o.component_id, o.location, o.location_enc, coalesce(o.line,0), o.context, o.context_enc
		FROM component_occurrences o WHERE o.component_id = ANY($1::uuid[]) ORDER BY o.component_id, o.location`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	type occ struct {
		id, comp       string
		loc, ctx       *string
		locEnc, ctxEnc []byte
		line           int
	}
	var all []occ
	for rows.Next() {
		var o occ
		if err := rows.Scan(&o.id, &o.comp, &o.loc, &o.locEnc, &o.line, &o.ctx, &o.ctxEnc); err != nil {
			return err
		}
		all = append(all, o)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range all {
		c := &comps[idx[o.comp]]
		c.Occurrences = append(c.Occurrences, OccurrenceView{Line: o.line})
	}
	// Point the opener at the final slice elements (no more appends).
	pos := make(map[string]int, len(comps))
	for _, o := range all {
		c := &comps[idx[o.comp]]
		v := &c.Occurrences[pos[o.comp]]
		pos[o.comp]++
		op.text("component_occurrences", "location", o.id, o.loc, o.locEnc, &v.Location)
		op.text("component_occurrences", "context", o.id, o.ctx, o.ctxEnc, &v.Context)
	}
	return nil
}

var findingLabels = map[string]string{
	"ssh-config": "SSH configuration", "ssh-host-key": "SSH host key", "ssh-public-key": "SSH public key",
	"vpn-openvpn": "OpenVPN", "vpn-wireguard": "WireGuard", "vpn-strongswan": "strongSwan IPsec", "java-keystore": "Java keystore",
	"openpgp-public-key": "OpenPGP public key", "pem-public-key": "PEM public key",
}

// ListFindings returns agent findings and Grype vulnerabilities from each
// asset's latest snapshot, with their triage state.
func (s *Store) ListFindings(ctx context.Context, assetID string) ([]FindingView, error) {
	args := []any{}
	cond := "true"
	if assetID != "" {
		args = append(args, assetID)
		cond = "f.asset_id::text = $1"
	}
	rows, err := s.Pool.Query(ctx, `WITH `+latestSnapshots+`
		SELECT f.id, f.asset_id, a.name, a.name_enc, f.type, f.collector, f.path, f.path_enc, coalesce(f.algorithm,''), f.params, f.params_enc, f.evidence, f.evidence_enc,
		  f.quantum_risk, coalesce(f.risk_reason,''), f.created_at, coalesce(f.finding_key,''), `+triageCols+`
		FROM findings f JOIN latest l ON l.id = f.snapshot_id JOIN assets a ON a.id = f.asset_id
		LEFT JOIN finding_triage t ON t.asset_id = f.asset_id AND t.finding_key = f.finding_key
		WHERE `+cond+` ORDER BY f.created_at DESC, f.path, f.id`, args...)
	if err != nil {
		return nil, err
	}
	type sealed struct {
		assetName, path, evidence                       *string
		assetNameEnc, params, pathEnc, paramsEnc, evEnc []byte
		triage                                          triageRow
	}
	out := []FindingView{}
	var raw []sealed
	for rows.Next() {
		var f FindingView
		var sv sealed
		dst := []any{&f.ID, &f.AssetID, &sv.assetName, &sv.assetNameEnc, &f.Type, &f.Collector, &sv.path, &sv.pathEnc, &f.Algorithm, &sv.params, &sv.paramsEnc,
			&sv.evidence, &sv.evEnc, &f.QuantumRisk, &f.RiskReason, &f.CreatedAt, &f.findingKey}
		if err := rows.Scan(append(dst, sv.triage.dest()...)...); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, f)
		raw = append(raw, sv)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	params := make([][]byte, len(out))
	op := s.newOpener()
	for i := range out {
		id := out[i].ID
		op.text("assets", "name", out[i].AssetID, raw[i].assetName, raw[i].assetNameEnc, &out[i].AssetName)
		op.text("findings", "path", id, raw[i].path, raw[i].pathEnc, &out[i].Path)
		op.text("findings", "evidence", id, raw[i].evidence, raw[i].evEnc, &out[i].Evidence)
		op.raw("findings", "params", id, raw[i].params, raw[i].paramsEnc, &params[i])
		raw[i].triage.resolve(op, &out[i].Triage)
	}
	if err := op.open(ctx); err != nil {
		return nil, err
	}
	for i := range out {
		f := &out[i]
		_ = json.Unmarshal(params[i], &f.Params)
		f.Title = findingTitle(f.Type, f.Algorithm, f.Path, f.Params)
		f.Severity = SeverityForRisk(f.QuantumRisk)
		f.Recommendation = RecommendationForRisk(f.QuantumRisk)
	}
	if op.encrypted() { // SQL ordered by created_at only for encrypted paths
		sort.SliceStable(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.After(out[j].CreatedAt)
			}
			return out[i].Path < out[j].Path
		})
	}
	vcond := "true"
	if assetID != "" {
		vcond = "v.asset_id::text = $1"
	}
	vrows, err := s.Pool.Query(ctx, `WITH `+latestSnapshots+`
		SELECT v.id, v.asset_id, a.name, a.name_enc, v.vuln_id, coalesce(v.severity,''), coalesce(v.package,''), coalesce(v.recommendation,''), coalesce(v.source_url,''), v.created_at,
		  coalesce(v.finding_key,''), `+triageCols+`
		FROM vulnerabilities v JOIN latest l ON l.id = v.snapshot_id JOIN assets a ON a.id = v.asset_id
		LEFT JOIN finding_triage t ON t.asset_id = v.asset_id AND t.finding_key = v.finding_key
		WHERE `+vcond+` ORDER BY v.vuln_id, v.id`, args...)
	if err != nil {
		return nil, err
	}
	defer vrows.Close()
	vop := s.newOpener()
	type vsealed struct {
		name   *string
		enc    []byte
		triage triageRow
	}
	var vraw []vsealed
	first := len(out)
	for vrows.Next() {
		var f FindingView
		var sv vsealed
		var vid, pkg, url string
		dst := []any{&f.ID, &f.AssetID, &sv.name, &sv.enc, &vid, &f.Severity, &pkg, &f.Recommendation, &url, &f.CreatedAt, &f.findingKey}
		if err := vrows.Scan(append(dst, sv.triage.dest()...)...); err != nil {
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
		vraw = append(vraw, sv)
	}
	if err := vrows.Err(); err != nil {
		return nil, err
	}
	for i, sv := range vraw {
		f := &out[first+i]
		vop.text("assets", "name", f.AssetID, sv.name, sv.enc, &f.AssetName)
		sv.triage.resolve(vop, &f.Triage)
	}
	return out, vop.open(ctx)
}

// findingTitle builds the one-line title of an agent finding.
func findingTitle(typ, algorithm, path string, params map[string]string) string {
	label := findingLabels[typ]
	if label == "" {
		label = typ
	}
	subject := algorithm
	if d := params["directive"]; d != "" {
		label += " " + d
	}
	if subject == "" {
		subject = firstNonEmptyStr(params["referenced_path"], params["host_key_path"], path)
	}
	return label + ": " + subject
}

func firstNonEmptyStr(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
