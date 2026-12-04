// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { riskInfo } from '../api/risk'
import type { QuantumRisk, Severity } from '../api/types'

const RISK_TONE: Record<QuantumRisk, string> = {
  'quantum-vulnerable': 'bad',
  'quantum-weakened': 'warn',
  unknown: '',
  'pqc-hybrid': 'good',
  'quantum-resistant': 'good',
  pqc: 'good',
}

const SEVERITY_TONE: Record<Severity, string> = { critical: 'bad', high: 'bad', medium: 'warn', low: '', info: '' }

export function RiskPill({ risk }: { risk: QuantumRisk }) {
  const info = riskInfo(risk)
  return (
    <span className={`pill ${RISK_TONE[info.id]}`.trim()} title={info.description}>
      {info.label.toLowerCase()}
    </span>
  )
}

export function SeverityPill({ severity }: { severity: Severity }) {
  return <span className={`pill ${SEVERITY_TONE[severity] ?? ''}`.trim()}>{severity}</span>
}
