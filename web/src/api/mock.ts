// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { Inventory } from './types'

// Made-up sample data for development and demos. Not real systems.
export const mockInventory: Inventory = {
  assets: [
    { id: 'a1', name: 'web-frontend-01', kind: 'host', environment: 'cloud', owner: 'platform-team', lastScanAt: '2026-12-03T22:14:00Z', componentCount: 3, worstRisk: 'quantum-vulnerable' },
    { id: 'a2', name: 'payments-api', kind: 'container-image', environment: 'cloud', owner: 'payments', lastScanAt: '2026-12-03T21:02:00Z', componentCount: 2, worstRisk: 'quantum-vulnerable' },
    { id: 'a3', name: 'db-primary', kind: 'host', environment: 'on-prem', owner: 'data', lastScanAt: '2026-12-02T09:40:00Z', componentCount: 2, worstRisk: 'quantum-weakened' },
    { id: 'a4', name: 'vpn-gateway', kind: 'endpoint', environment: 'on-prem', owner: 'network', lastScanAt: '2026-12-03T23:30:00Z', componentCount: 2, worstRisk: 'quantum-vulnerable' },
    { id: 'a5', name: 'billing-service', kind: 'repository', environment: 'code', owner: 'billing', lastScanAt: '2026-12-01T16:05:00Z', componentCount: 3, worstRisk: 'quantum-vulnerable' },
  ],
  components: [
    { id: 'c1', assetId: 'a1', name: 'TLS server certificate', algorithm: 'RSA-2048', assetType: 'certificate', quantumRisk: 'quantum-vulnerable', quantumSafe: false },
    { id: 'c2', assetId: 'a1', name: 'Session cipher', algorithm: 'AES-256-GCM', assetType: 'algorithm', quantumRisk: 'quantum-resistant', quantumSafe: true },
    { id: 'c9', assetId: 'a1', name: 'Legacy MAC', algorithm: 'HMAC-SHA1', assetType: 'algorithm', quantumRisk: 'quantum-resistant', quantumSafe: true, classicalStatus: 'deprecated' },
    { id: 'c3', assetId: 'a2', name: 'Token signing key', algorithm: 'ECDSA P-256', assetType: 'related-crypto-material', quantumRisk: 'quantum-vulnerable', quantumSafe: false },
    { id: 'c4', assetId: 'a2', name: 'Key exchange', algorithm: 'X25519MLKEM768', assetType: 'protocol', quantumRisk: 'pqc-hybrid', quantumSafe: true },
    { id: 'c5', assetId: 'a3', name: 'Storage encryption', algorithm: 'AES-256-XTS', assetType: 'algorithm', quantumRisk: 'quantum-resistant', quantumSafe: true },
    { id: 'c10', assetId: 'a3', name: 'Backup checksum', algorithm: 'SHA-256', assetType: 'algorithm', quantumRisk: 'quantum-weakened', quantumSafe: false },
    { id: 'c6', assetId: 'a4', name: 'IPsec key exchange', algorithm: 'DH group 14 (modp2048)', assetType: 'protocol', quantumRisk: 'quantum-vulnerable', quantumSafe: false },
    { id: 'c11', assetId: 'a4', name: 'Vendor tunnel cipher', algorithm: 'GOST 28147-89', assetType: 'algorithm', quantumRisk: 'unknown', quantumSafe: false },
    { id: 'c7', assetId: 'a5', name: 'Release signing', algorithm: 'RSA-3072', assetType: 'related-crypto-material', quantumRisk: 'quantum-vulnerable', quantumSafe: false },
    { id: 'c8', assetId: 'a5', name: 'Integrity hash', algorithm: 'SHA-384', assetType: 'algorithm', quantumRisk: 'quantum-resistant', quantumSafe: true },
    { id: 'c12', assetId: 'a5', name: 'Artifact signature', algorithm: 'ML-DSA-65', assetType: 'algorithm', quantumRisk: 'pqc', quantumSafe: true },
  ],
  findings: [
    {
      id: 'f1',
      severity: 'high',
      title: 'Classical DH key exchange on a long-lived VPN tunnel',
      assetId: 'a4',
      componentId: 'c6',
      path: '/etc/ipsec.conf',
      riskReason: 'Diffie-Hellman is broken by Shor’s algorithm; recorded traffic can be decrypted later.',
      recommendation: 'Plan a move to a hybrid post-quantum key exchange.',
    },
    {
      id: 'f2',
      severity: 'medium',
      title: 'RSA-2048 certificate on a public endpoint',
      assetId: 'a1',
      componentId: 'c1',
      path: '/etc/nginx/ssl/web.crt',
      recommendation: 'Track for migration once your CA offers post-quantum certificates.',
    },
    {
      id: 'f3',
      severity: 'low',
      title: 'ECDSA signing key used for short-lived tokens',
      assetId: 'a2',
      componentId: 'c3',
    },
  ],
}
