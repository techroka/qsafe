// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { CryptoComponent, QuantumRisk, Severity } from './types'

export interface RiskInfo {
  id: QuantumRisk
  label: string
  short: string
  description: string
  migrate: boolean
}

/** Worst first, matching the ingest API's ordering. */
export const RISKS: readonly RiskInfo[] = [
  { id: 'quantum-vulnerable', label: 'Quantum-vulnerable', short: 'Vulnerable', description: 'Broken by Shor’s algorithm: RSA, ECC, DH, DSA, EdDSA.', migrate: true },
  { id: 'quantum-weakened', label: 'Quantum-weakened', short: 'Weakened', description: 'Security margin reduced by Grover: AES-128, SHA-256.', migrate: true },
  { id: 'unknown', label: 'Unknown', short: 'Unknown', description: 'Not recognised by the classifier yet. Review by hand.', migrate: true },
  { id: 'pqc-hybrid', label: 'PQC hybrid', short: 'Hybrid', description: 'Classical plus post-quantum, e.g. X25519MLKEM768.', migrate: false },
  { id: 'quantum-resistant', label: 'Quantum-resistant', short: 'Resistant', description: 'Symmetric or hash with adequate margin: AES-256, SHA-384.', migrate: false },
  { id: 'pqc', label: 'Post-quantum', short: 'PQC', description: 'NIST post-quantum algorithms: ML-KEM, ML-DSA, SLH-DSA.', migrate: false },
]

const BY_ID = new Map(RISKS.map((r) => [r.id, r]))

export function riskInfo(risk: QuantumRisk): RiskInfo {
  return BY_ID.get(risk) ?? BY_ID.get('unknown')!
}

/** Falls back to the boolean when an older API or sample data has no risk class. */
export function riskOf(c: Pick<CryptoComponent, 'quantumRisk' | 'quantumSafe'>): QuantumRisk {
  if (c.quantumRisk && BY_ID.has(c.quantumRisk)) return c.quantumRisk
  return c.quantumSafe ? 'quantum-resistant' : 'quantum-vulnerable'
}

export function riskRank(risk: QuantumRisk): number {
  return RISKS.findIndex((r) => r.id === risk)
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export function severityRank(s: Severity): number {
  const i = SEVERITIES.indexOf(s)
  return i === -1 ? SEVERITIES.length : i
}
