// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Shapes returned by the ingest API's read endpoints. Keep in step with the backend contract.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface Asset {
  id: string
  name: string
  /** e.g. host, container-image, repository, endpoint */
  kind: string
  /** e.g. cloud, on-prem, code */
  environment: string
}

export interface CryptoComponent {
  id: string
  assetId: string
  name: string
  /** Algorithm or protocol, e.g. RSA-2048 or TLS 1.2. */
  algorithm: string
  quantumSafe: boolean
}

export interface Finding {
  id: string
  severity: Severity
  title: string
  assetId: string
  componentId?: string
  recommendation?: string
}

export interface Inventory {
  assets: Asset[]
  components: CryptoComponent[]
  findings: Finding[]
}
