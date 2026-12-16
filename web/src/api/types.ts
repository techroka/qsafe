// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Shapes returned by the ingest API's read endpoints. Keep in step with the backend contract
// (store/query.go). Optional fields may be missing from older ingest versions and sample data.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

/** Quantum-risk classes assigned by the normaliser (normaliser/classify.go). */
export type QuantumRisk =
  | 'quantum-vulnerable'
  | 'quantum-weakened'
  | 'unknown'
  | 'pqc-hybrid'
  | 'quantum-resistant'
  | 'pqc'

export interface Asset {
  id: string
  name: string
  /** e.g. host, container-image, repository, endpoint */
  kind: string
  /** e.g. cloud, on-prem, code */
  environment: string
  organisation?: string
  owner?: string
  /** Host an application asset runs on. */
  parentId?: string
  /** ISO 8601 timestamp of the latest scan. */
  lastScanAt?: string
  componentCount?: number
  worstRisk?: QuantumRisk
}

export interface CryptoComponent {
  id: string
  assetId: string
  assetName?: string
  name: string
  /** Algorithm or protocol, e.g. RSA-2048 or TLS 1.2. */
  algorithm: string
  /** CycloneDX component type; cryptographic-asset for everything except libraries. */
  componentType?: string
  /** e.g. algorithm, protocol, certificate, related-crypto-material */
  assetType?: string
  /** e.g. key-agree, signature, kem, hash, ae */
  primitive?: string
  parameterSet?: string
  nistQuantumLevel?: number
  quantumRisk?: QuantumRisk
  quantumSafe: boolean
  /** deprecated or broken, independent of quantum risk */
  classicalStatus?: string
  occurrences?: Occurrence[]
}

export interface Occurrence {
  location: string
  line?: number
  context?: string
}

export interface Finding {
  id: string
  severity: Severity
  title: string
  assetId: string
  assetName?: string
  componentId?: string
  recommendation?: string
  type?: string
  collector?: string
  path?: string
  algorithm?: string
  evidence?: string
  quantumRisk?: QuantumRisk
  riskReason?: string
  createdAt?: string
  /** Triage state; missing from older ingest versions (treat as open). */
  triage?: Triage
}

/** Post-scan triage status (store/triage.go). */
export type TriageStatus = 'open' | 'acknowledged' | 'in_progress' | 'resolved' | 'suppressed'

export interface Triage {
  status: TriageStatus
  reason?: string
  assignee?: string
  createdAt?: string
  updatedAt?: string
  /** Authenticated principal: admin-token, cli or system. */
  updatedBy?: string
}

/** One audit entry of GET /v1/findings/{id}/history, newest first. */
export interface TriageEvent {
  id: string
  at: string
  /** Authenticated principal: admin-token, cli or system. */
  actor: string
  /** Self-asserted name (X-QSafe-Actor); not authenticated. */
  claimedActor?: string
  fromStatus: TriageStatus
  toStatus: TriageStatus
  reason?: string
  fromAssignee?: string
  toAssignee?: string
  findingId?: string
  scanJobId?: string
}

/** Body of PATCH /v1/findings/{id}/triage. Omit assignee to keep it; '' clears it. */
export interface TriageChange {
  status: TriageStatus
  reason: string
  assignee?: string
}

export type ExportKind = 'findings' | 'inventory'
export type ExportFormat = 'csv' | 'json'

/** A file fetched from ingest, ready to save. */
export interface Download {
  blob: Blob
  filename: string
}

export interface Inventory {
  assets: Asset[]
  components: CryptoComponent[]
  findings: Finding[]
}

/** A registered agent identity (GET /v1/agents, store/agents.go). */
export interface Agent {
  id: string
  name: string
  publicKey: string
  /** How it was registered: register-agent, web or dev-auto-enrol. */
  enrolledVia: string
  createdAt: string
  lastSeenAt?: string
  /** Set while the agent is revoked; ingest rejects its jobs. */
  revokedAt?: string
  /** Scan jobs received from it. Agents with jobs can be revoked but not deleted. */
  jobs: number
}
