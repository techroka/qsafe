// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package cbomsheet

import (
	"fmt"
	"sort"

	"qsafe/normaliser"
)

// graph indexes one CBOM's crypto components by bom-ref and kind.
type graph struct {
	byRef      map[string]normaliser.Component
	protocols  []normaliser.Component
	certs      []normaliser.Component
	keys       []normaliser.Component
	algorithms []normaliser.Component
	certKeys   map[string]bool // related-material refs that are certificate public keys
}

func newGraph(b *normaliser.BOM) *graph {
	g := &graph{byRef: map[string]normaliser.Component{}, certKeys: map[string]bool{}}
	for _, c := range b.Components {
		if c.Type != normaliser.TypeCryptoAsset || c.CryptoProperties == nil {
			continue
		}
		g.byRef[c.BOMRef] = c
		cp := c.CryptoProperties
		switch cp.AssetType {
		case normaliser.AssetProtocol:
			if cp.ProtocolProperties != nil {
				g.protocols = append(g.protocols, c)
			}
		case normaliser.AssetCertificate:
			if cp.CertificateProperties != nil {
				g.certs = append(g.certs, c)
				g.certKeys[cp.CertificateProperties.SubjectPublicKeyRef] = true
			}
		case normaliser.AssetRelated:
			if cp.RelatedCryptoMaterialProperties != nil {
				g.keys = append(g.keys, c)
			}
		case normaliser.AssetAlgorithm:
			g.algorithms = append(g.algorithms, c)
		}
	}
	return g
}

func algoOf(c normaliser.Component) Algo {
	a := Algo{Name: c.Name}
	if ap := c.CryptoProperties.AlgorithmProperties; ap != nil {
		a.Primitive, a.ParamSet, a.Curve = ap.Primitive, ap.ParameterSetIdentifier, ap.Curve
	}
	return a
}

func (g *graph) algorithm(ref string) (Algo, bool) {
	c, ok := g.byRef[ref]
	if !ok || c.CryptoProperties.AssetType != normaliser.AssetAlgorithm {
		return Algo{}, false
	}
	return algoOf(c), true
}

// keyAlgorithm resolves a public-key reference to its algorithm and key size.
func (g *graph) keyAlgorithm(ref string) (a Algo, size, algRef string, ok bool) {
	k, found := g.byRef[ref]
	if !found || k.CryptoProperties.RelatedCryptoMaterialProperties == nil {
		return Algo{}, "", "", false
	}
	rp := k.CryptoProperties.RelatedCryptoMaterialProperties
	a, ok = g.algorithm(rp.AlgorithmRef)
	if rp.Size > 0 {
		size = fmt.Sprint(rp.Size)
	}
	return a, size, rp.AlgorithmRef, ok
}

// protocolVersions lists the versions of one protocol in this CBOM, e.g. TLS 1.2 and 1.3.
func (g *graph) protocolVersions(label string) []string {
	var vs []string
	for _, p := range g.protocols {
		if l, v := protocolLabel(p); l == label && v != "" {
			vs = appendUnique(vs, v)
		}
	}
	sort.Strings(vs)
	return vs
}
