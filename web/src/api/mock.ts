// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { toCsv } from './csv'
import type { Download, ExportFormat, ExportKind, Inventory, Triage, TriageChange, TriageEvent } from './types'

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
      triage: { status: 'suppressed', reason: 'Tokens live for five minutes; revisit when the IdP supports ML-DSA.', assignee: 'payments', updatedAt: '2026-12-03T09:12:00Z', updatedBy: 'admin-token' },
    },
    {
      id: 'f4',
      severity: 'high',
      title: 'SSH host key: ssh-rsa',
      assetId: 'a3',
      type: 'ssh-host-key',
      collector: 'ssh',
      path: '/etc/ssh/ssh_host_rsa_key.pub',
      algorithm: 'ssh-rsa',
      quantumRisk: 'quantum-vulnerable',
      recommendation: 'Plan migration to a post-quantum or hybrid host key once your SSH stack supports it.',
      triage: { status: 'in_progress', reason: 'Rotating host keys with the January maintenance window.', assignee: 'data-oncall', updatedAt: '2026-12-02T15:40:00Z', updatedBy: 'admin-token' },
    },
    {
      id: 'f5',
      severity: 'medium',
      title: 'SSH configuration Ciphers: aes128-ctr',
      assetId: 'a1',
      type: 'ssh-config',
      collector: 'ssh',
      path: '/etc/ssh/sshd_config',
      algorithm: 'aes128-ctr',
      quantumRisk: 'quantum-weakened',
      recommendation: 'Prefer 256-bit symmetric keys (AES-256, ChaCha20-Poly1305).',
      triage: { status: 'acknowledged', assignee: 'platform-team', updatedAt: '2026-12-03T11:05:00Z', updatedBy: 'admin-token' },
    },
  ],
}

// ---- Sample-data stand-ins for the admin API (mock mode, or ingest unreachable) ----
// Triage changes live in memory for this page only; nothing is sent anywhere.

const triageOverrides = new Map<string, Triage>()
const mockHistory = new Map<string, TriageEvent[]>([
  [
    'f4',
    [
      { id: 'e2', at: '2026-12-02T15:40:00Z', actor: 'admin-token', claimedActor: 'sam', fromStatus: 'acknowledged', toStatus: 'in_progress', reason: 'Rotating host keys with the January maintenance window.', fromAssignee: 'data', toAssignee: 'data-oncall' },
      { id: 'e1', at: '2026-12-01T08:30:00Z', actor: 'cli', claimedActor: 'alex', fromStatus: 'open', toStatus: 'acknowledged', toAssignee: 'data' },
    ],
  ],
  ['f3', [{ id: 'e3', at: '2026-12-03T09:12:00Z', actor: 'admin-token', fromStatus: 'open', toStatus: 'suppressed', reason: 'Tokens live for five minutes; revisit when the IdP supports ML-DSA.', toAssignee: 'payments' }]],
])
let mockSeq = 0

/** Clears in-memory sample triage changes (tests). */
export function resetMockTriage() {
  triageOverrides.clear()
  for (const [id, events] of [...mockHistory]) mockHistory.set(id, events.filter((e) => !e.id.startsWith('mock-')))
}

export function mockTriageOf(id: string): Triage | undefined {
  return triageOverrides.get(id) ?? mockInventory.findings.find((f) => f.id === id)?.triage
}

export function mockUpdateTriage(id: string, change: TriageChange, claimedActor = ''): Triage {
  if (!mockInventory.findings.some((f) => f.id === id)) throw new Error('finding not found')
  const prev = mockTriageOf(id)
  const at = new Date().toISOString()
  const assignee = change.assignee === undefined ? (prev?.assignee ?? '') : change.assignee.trim()
  const next: Triage = { status: change.status, reason: change.reason.trim() || undefined, assignee: assignee || undefined, createdAt: prev?.createdAt ?? at, updatedAt: at, updatedBy: 'admin-token' }
  triageOverrides.set(id, next)
  const event: TriageEvent = { id: `mock-${++mockSeq}`, at, actor: 'admin-token', claimedActor: claimedActor || undefined, fromStatus: prev?.status ?? 'open', toStatus: next.status, reason: next.reason }
  if ((prev?.assignee ?? '') !== assignee) Object.assign(event, { fromAssignee: prev?.assignee || undefined, toAssignee: assignee || undefined })
  mockHistory.set(id, [event, ...(mockHistory.get(id) ?? [])])
  return next
}

export function mockTriageHistory(id: string): TriageEvent[] {
  return [...(mockHistory.get(id) ?? [])]
}

const stamp = () => new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')

/** Builds the export ingest would return, from the sample data. */
export function mockExport(what: ExportKind, format: ExportFormat, assetId?: string): Download {
  const filename = `qsafe-${what}${assetId ? `-${assetId}` : ''}-${stamp()}.${format}`
  const assetName = (id: string) => mockInventory.assets.find((a) => a.id === id)?.name ?? id
  const findings = mockInventory.findings.filter((f) => !assetId || f.assetId === assetId).map((f) => ({ ...f, assetName: assetName(f.assetId), triage: mockTriageOf(f.id) ?? { status: 'open' as const } }))
  const components = mockInventory.components.filter((c) => !assetId || c.assetId === assetId).map((c) => ({ ...c, assetName: assetName(c.assetId) }))
  if (format === 'json') {
    const items = what === 'findings' ? findings : components
    const body = JSON.stringify({ kind: what, generatedAt: new Date().toISOString(), assetId, count: items.length, items }, null, 2)
    return { blob: new Blob([body], { type: 'application/json' }), filename }
  }
  const text =
    what === 'findings'
      ? toCsv(
          ['finding_id', 'asset_id', 'asset_name', 'severity', 'title', 'path', 'quantum_risk', 'triage_status', 'triage_reason', 'triage_assignee'],
          findings.map((f) => [f.id, f.assetId, f.assetName, f.severity, f.title, f.path ?? '', f.quantumRisk ?? '', f.triage.status, f.triage.reason ?? '', f.triage.assignee ?? '']),
        )
      : toCsv(
          ['component_id', 'asset_id', 'asset_name', 'name', 'algorithm', 'asset_type', 'quantum_risk', 'quantum_safe'],
          components.map((c) => [c.id, c.assetId, c.assetName, c.name, c.algorithm, c.assetType ?? '', c.quantumRisk ?? '', String(c.quantumSafe)]),
        )
  return { blob: new Blob([text], { type: 'text/csv;charset=utf-8' }), filename }
}

/** A minimal CycloneDX CBOM for one sample asset. */
export function mockCbom(assetId: string): Download {
  const asset = mockInventory.assets.find((a) => a.id === assetId)
  if (!asset) throw new Error('no CBOM: unknown asset')
  const components = mockInventory.components
    .filter((c) => c.assetId === assetId)
    .map((c) => ({ type: 'cryptographic-asset', 'bom-ref': c.id, name: c.algorithm, cryptoProperties: { assetType: c.assetType ?? 'algorithm' } }))
  const body = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: { component: { type: 'device', name: asset.name } }, components }, null, 2)
  return { blob: new Blob([body], { type: 'application/vnd.cyclonedx+json' }), filename: `qsafe-cbom-${assetId}-${stamp()}.cdx.json` }
}
