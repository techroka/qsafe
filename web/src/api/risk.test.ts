// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { describe, expect, it } from 'vitest'
import { RISKS, riskInfo, riskOf, riskRank, severityRank } from './risk'

describe('risk classes', () => {
  it('uses the API risk class when present', () => {
    expect(riskOf({ quantumRisk: 'pqc-hybrid', quantumSafe: true })).toBe('pqc-hybrid')
    expect(riskOf({ quantumRisk: 'quantum-weakened', quantumSafe: false })).toBe('quantum-weakened')
  })

  it('falls back to the boolean for older APIs', () => {
    expect(riskOf({ quantumSafe: false })).toBe('quantum-vulnerable')
    expect(riskOf({ quantumSafe: true })).toBe('quantum-resistant')
  })

  it('treats an unrecognised class as the boolean fallback', () => {
    expect(riskOf({ quantumRisk: 'bogus' as never, quantumSafe: true })).toBe('quantum-resistant')
    expect(riskInfo('bogus' as never).id).toBe('unknown')
  })

  it('orders worst first and flags only non-safe classes for migration', () => {
    expect(RISKS.map((r) => r.id)).toEqual(['quantum-vulnerable', 'quantum-weakened', 'unknown', 'pqc-hybrid', 'quantum-resistant', 'pqc'])
    expect(riskRank('quantum-vulnerable')).toBeLessThan(riskRank('pqc'))
    expect(RISKS.filter((r) => r.migrate).map((r) => r.id)).toEqual(['quantum-vulnerable', 'quantum-weakened', 'unknown'])
  })

  it('orders severities critical first', () => {
    expect(severityRank('critical')).toBeLessThan(severityRank('info'))
  })
})
