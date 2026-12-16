// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { describe, expect, it } from 'vitest'
import {
  STEPS,
  STEP_IDS,
  applicableSteps,
  canAdvance,
  createInitialState,
  firstIncompleteStep,
  nextStep,
  prevStep,
  recommend,
  resolveStep,
  setAnswer,
  validateStep,
  type CollectorId,
  type WizardState,
} from './model'
import { STORAGE_KEY, loadState, saveState } from './storage'

const EXPECTED_IDS = [
  'organisation',
  'where-things-run',
  'cloud',
  'on-prem',
  'code',
  'special-systems',
  'existing-tools',
  'recommendation',
  'install-verify',
]

function completeOrganisation(state: WizardState): WizardState {
  let s = state
  s = setAnswer(s, 'organisation', 'name', 'Example Org')
  s = setAnswer(s, 'organisation', 'sector', 'finance')
  s = setAnswer(s, 'organisation', 'size', '250-999')
  s = setAnswer(s, 'organisation', 'country', 'Exampleland')
  s = setAnswer(s, 'organisation', 'contactRole', 'ciso')
  return s
}

function cloudOnly(): WizardState {
  let s = completeOrganisation(createInitialState())
  s = setAnswer(s, 'where-things-run', 'cloud', true)
  s = setAnswer(s, 'cloud', 'providers', ['aws'])
  s = setAnswer(s, 'cloud', 'accounts', 3)
  return s
}

function onPremWithVpn(): WizardState {
  let s = completeOrganisation(createInitialState())
  s = setAnswer(s, 'where-things-run', 'onPrem', true)
  s = setAnswer(s, 'on-prem', 'serverOs', ['linux', 'windows'])
  s = setAnswer(s, 'on-prem', 'networkSegments', 4)
  s = setAnswer(s, 'on-prem', 'vpns', true)
  return s
}

const ids = (state: WizardState) => recommend(state).collectors.map((c) => c.id)

describe('step definitions', () => {
  it('has exactly nine steps in the agreed order', () => {
    expect(STEP_IDS).toHaveLength(9)
    expect([...STEP_IDS]).toEqual(EXPECTED_IDS)
    expect(STEPS.map((s) => s.id)).toEqual(EXPECTED_IDS)
  })

  it('gives every step a title and description', () => {
    for (const step of STEPS) {
      expect(step.title).not.toBe('')
      expect(step.description).not.toBe('')
    }
  })
})

describe('validation', () => {
  it('rejects an empty organisation step, naming each missing field', () => {
    const errors = validateStep(createInitialState(), 'organisation')
    expect(errors.map((e) => e.field).sort()).toEqual(['contactRole', 'country', 'name', 'sector', 'size'])
  })

  it('treats whitespace-only text as missing', () => {
    const s = setAnswer(completeOrganisation(createInitialState()), 'organisation', 'name', '   ')
    expect(validateStep(s, 'organisation').map((e) => e.field)).toEqual(['name'])
  })

  it('accepts a complete organisation step', () => {
    expect(validateStep(completeOrganisation(createInitialState()), 'organisation')).toEqual([])
  })

  it('rejects an unknown select value', () => {
    const s = setAnswer(completeOrganisation(createInitialState()), 'organisation', 'sector', 'not-a-sector')
    expect(validateStep(s, 'organisation').map((e) => [e.field, e.code, e.label])).toEqual([['sector', 'unknown', 'field.sector']])
  })

  it('requires at least one place where things run', () => {
    expect(validateStep(createInitialState(), 'where-things-run')).toHaveLength(1)
    const s = setAnswer(createInitialState(), 'where-things-run', 'hybrid', true)
    expect(validateStep(s, 'where-things-run')).toEqual([])
  })

  it('requires cloud providers and a positive whole number of accounts', () => {
    const empty = createInitialState()
    expect(validateStep(empty, 'cloud').map((e) => e.field).sort()).toEqual(['accounts', 'providers'])
    const zero = setAnswer(setAnswer(empty, 'cloud', 'providers', ['gcp']), 'cloud', 'accounts', 0)
    expect(validateStep(zero, 'cloud').map((e) => [e.field, e.code, e.min])).toEqual([['accounts', 'wholeNumber', 1]])
    const fractional = setAnswer(setAnswer(empty, 'cloud', 'providers', ['gcp']), 'cloud', 'accounts', 1.5)
    expect(validateStep(fractional, 'cloud').map((e) => e.field)).toEqual(['accounts'])
  })

  it('requires on-prem OS mix and segments, but not VPNs', () => {
    expect(validateStep(createInitialState(), 'on-prem').map((e) => e.field).sort()).toEqual([
      'networkSegments',
      'serverOs',
    ])
    expect(validateStep(onPremWithVpn(), 'on-prem')).toEqual([])
  })

  it('requires nothing for special systems, existing tools or the derived recommendation', () => {
    const s = createInitialState()
    expect(validateStep(s, 'special-systems')).toEqual([])
    expect(validateStep(s, 'existing-tools')).toEqual([])
    expect(validateStep(s, 'recommendation')).toEqual([])
  })

  it('requires an install method', () => {
    const s = createInitialState()
    expect(validateStep(s, 'install-verify').map((e) => e.field)).toEqual(['methods'])
    expect(validateStep(setAnswer(s, 'install-verify', 'methods', ['host-agent']), 'install-verify')).toEqual([])
  })
})

describe('navigation', () => {
  it('skips the cloud step without cloud, and the on-prem step without on-prem, independently', () => {
    const cloud = setAnswer(createInitialState(), 'where-things-run', 'cloud', true)
    expect(applicableSteps(cloud)).not.toContain('on-prem')
    expect(applicableSteps(cloud)).toContain('cloud')
    expect(nextStep(cloud, 'where-things-run')).toBe('cloud')
    expect(nextStep(cloud, 'cloud')).toBe('code')
    expect(prevStep(cloud, 'code')).toBe('cloud')

    const onPrem = setAnswer(createInitialState(), 'where-things-run', 'onPrem', true)
    expect(applicableSteps(onPrem)).not.toContain('cloud')
    expect(nextStep(onPrem, 'where-things-run')).toBe('on-prem')
    expect(prevStep(onPrem, 'on-prem')).toBe('where-things-run')
    expect(nextStep(onPrem, 'on-prem')).toBe('code')
  })

  it('treats hybrid as both cloud and on-prem', () => {
    const hybrid = setAnswer(createInitialState(), 'where-things-run', 'hybrid', true)
    expect(applicableSteps(hybrid)).toEqual(EXPECTED_IDS)
    expect(nextStep(hybrid, 'cloud')).toBe('on-prem')
  })

  it('has no step before the first or after the last', () => {
    const s = setAnswer(createInitialState(), 'where-things-run', 'hybrid', true)
    expect(prevStep(s, 'organisation')).toBeNull()
    expect(nextStep(s, 'install-verify')).toBeNull()
  })

  it('canAdvance mirrors validation', () => {
    const s = createInitialState()
    expect(canAdvance(s, 'organisation')).toBe(false)
    expect(canAdvance(completeOrganisation(s), 'organisation')).toBe(true)
    expect(canAdvance(s, 'special-systems')).toBe(true)
  })

  it('resolveStep moves skipped steps forward and blocks jumping past an incomplete step', () => {
    const cloud = cloudOnly()
    expect(resolveStep(cloud, 'on-prem')).toBe('code')
    expect(firstIncompleteStep(cloud)).toBe('code')
    expect(resolveStep(cloud, 'install-verify')).toBe('code')
    expect(resolveStep(createInitialState(), 'cloud')).toBe('organisation')
  })
})

describe('recommend', () => {
  it('recommends nothing before a place is chosen', () => {
    expect(recommend(createInitialState())).toEqual({ collectors: [], notes: [] })
  })

  it('cloud-only: agent and TLS scanner, no network sensor, no Guardium', () => {
    const result = ids(cloudOnly())
    expect(result).toEqual<CollectorId[]>(['host-agent', 'tls-scanner', 'vuln-scanner'])
  })

  it('on-prem with VPN: adds a Zeek network sensor and mentions the VPN', () => {
    const rec = recommend(onPremWithVpn())
    const sensor = rec.collectors.find((c) => c.id === 'network-sensor')
    expect(sensor?.tools).toEqual(['Zeek'])
    expect(sensor?.reasons).toContain('rec.sensor.vpn')
  })

  it('names the agent tools as Syft and CBOMkit-theia and testssl.sh for TLS', () => {
    const rec = recommend(cloudOnly())
    expect(rec.collectors.find((c) => c.id === 'host-agent')?.tools).toEqual(['Syft', 'CBOMkit-theia'])
    expect(rec.collectors.find((c) => c.id === 'tls-scanner')?.tools).toEqual(['testssl.sh'])
    expect(rec.collectors.find((c) => c.id === 'vuln-scanner')?.tools).toEqual(['Grype'])
  })

  it('includes the Guardium connector only when Guardium is already in use', () => {
    const without = onPremWithVpn()
    expect(ids(without)).not.toContain('guardium-connector')
    const withGuardium = setAnswer(without, 'existing-tools', 'guardium', true)
    expect(ids(withGuardium)).toContain('guardium-connector')
  })

  it('marks only the host agent as required', () => {
    let s = setAnswer(onPremWithVpn(), 'existing-tools', 'guardium', true)
    s = setAnswer(s, 'where-things-run', 'cloud', true)
    const required = recommend(s).collectors.filter((c) => c.required).map((c) => c.id)
    expect(required).toEqual(['host-agent'])
  })

  it('ignores details of steps that do not apply', () => {
    // Stale on-prem answers must not influence a cloud-only recommendation.
    const s = setAnswer(cloudOnly(), 'on-prem', 'vpns', true)
    expect(ids(s)).not.toContain('network-sensor')
  })

  it('adds a sensor for OT/ICS even without on-prem details, plus a manual follow-up', () => {
    const s = setAnswer(cloudOnly(), 'special-systems', 'otIcs', true)
    const rec = recommend(s)
    expect(rec.collectors.map((c) => c.id)).toContain('network-sensor')
    expect(rec.notes).toContain('rec.note.otIcs')
  })
})

describe('persistence', () => {
  function memoryStorage() {
    const data = new Map<string, string>()
    return {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => void data.set(k, v),
      removeItem: (k: string) => void data.delete(k),
    }
  }

  it('round-trips state', () => {
    const storage = memoryStorage()
    const s = cloudOnly()
    saveState(s, storage)
    expect(loadState(storage)).toEqual(s)
  })

  it('falls back to defaults on corrupt data and drops values of the wrong type', () => {
    const storage = memoryStorage()
    storage.setItem(STORAGE_KEY, '{not json')
    expect(loadState(storage)).toEqual(createInitialState())
    storage.setItem(STORAGE_KEY, JSON.stringify({ organisation: { name: 42, country: 'Exampleland' } }))
    const loaded = loadState(storage)
    expect(loaded.organisation.name).toBe('')
    expect(loaded.organisation.country).toBe('Exampleland')
  })

  it('survives storage that throws', () => {
    const broken = {
      getItem: () => {
        throw new Error('blocked')
      },
      setItem: () => {
        throw new Error('blocked')
      },
      removeItem: () => {
        throw new Error('blocked')
      },
    }
    expect(loadState(broken)).toEqual(createInitialState())
    expect(() => saveState(createInitialState(), broken)).not.toThrow()
  })
})
