// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { riskInfo } from '../api/risk'
import type { QuantumRisk, Severity } from '../api/types'
import { useI18n } from '../i18n'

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
  const { t, lang } = useI18n()
  const { id } = riskInfo(risk)
  return (
    <span className={`pill ${RISK_TONE[id]}`.trim()} title={t(`risk.${id}.desc`)}>
      {t(`risk.${id}.label`).toLocaleLowerCase(lang)}
    </span>
  )
}

export function SeverityPill({ severity }: { severity: Severity }) {
  const { term } = useI18n()
  return <span className={`pill ${SEVERITY_TONE[severity] ?? ''}`.trim()}>{term('sev', severity)}</span>
}
