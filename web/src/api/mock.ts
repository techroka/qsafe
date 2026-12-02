// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { Inventory } from './types'

// Made-up sample data for development and demos. Not real systems.
export const mockInventory: Inventory = {
  assets: [
    { id: 'a1', name: 'web-frontend-01', kind: 'host', environment: 'cloud' },
    { id: 'a2', name: 'payments-api', kind: 'container-image', environment: 'cloud' },
    { id: 'a3', name: 'db-primary', kind: 'host', environment: 'on-prem' },
    { id: 'a4', name: 'vpn-gateway', kind: 'endpoint', environment: 'on-prem' },
    { id: 'a5', name: 'billing-service', kind: 'repository', environment: 'code' },
  ],
  components: [
    { id: 'c1', assetId: 'a1', name: 'TLS server certificate', algorithm: 'RSA-2048', quantumSafe: false },
    { id: 'c2', assetId: 'a1', name: 'Session cipher', algorithm: 'AES-256-GCM', quantumSafe: true },
    { id: 'c3', assetId: 'a2', name: 'Token signing key', algorithm: 'ECDSA P-256', quantumSafe: false },
    { id: 'c4', assetId: 'a2', name: 'Key exchange', algorithm: 'X25519 + ML-KEM-768 (hybrid)', quantumSafe: true },
    { id: 'c5', assetId: 'a3', name: 'Storage encryption', algorithm: 'AES-256-XTS', quantumSafe: true },
    { id: 'c6', assetId: 'a4', name: 'IPsec key exchange', algorithm: 'DH group 14', quantumSafe: false },
    { id: 'c7', assetId: 'a5', name: 'Release signing', algorithm: 'RSA-3072', quantumSafe: false },
    { id: 'c8', assetId: 'a5', name: 'Integrity hash', algorithm: 'SHA-384', quantumSafe: true },
  ],
  findings: [
    {
      id: 'f1',
      severity: 'high',
      title: 'RSA key exchange on a long-lived VPN tunnel',
      assetId: 'a4',
      componentId: 'c6',
      recommendation: 'Plan a move to a hybrid post-quantum key exchange.',
    },
    {
      id: 'f2',
      severity: 'medium',
      title: 'RSA-2048 certificate on a public endpoint',
      assetId: 'a1',
      componentId: 'c1',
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
