// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { CryptoComponent, QuantumRisk, Severity } from './types'

/** Labels live in the dictionary as risk.<id>.label, .short and .desc. */
export interface RiskInfo {
  id: QuantumRisk
  migrate: boolean
}

/** Worst first, matching the ingest API's ordering. */
export const RISKS: readonly RiskInfo[] = [
  { id: 'quantum-vulnerable', migrate: true },
  { id: 'quantum-weakened', migrate: true },
  { id: 'unknown', migrate: true },
  { id: 'pqc-hybrid', migrate: false },
  { id: 'quantum-resistant', migrate: false },
  { id: 'pqc', migrate: false },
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
