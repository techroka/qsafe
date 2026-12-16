// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { describe, expect, it } from 'vitest'
import { en, names } from './en'
import { ms } from './ms'
import { format, formatDate, initialLang, isKey, parts, placeholders, translate } from './translate'

// Same in both languages on purpose: acronyms, symbols and placeholder-only templates.
const SAME_IN_BOTH = new Set(['common.none', 'comp.option', 'prim.kem', 'prim.mac', 'prim.kdf', 'risk.pqc.short', 'agents.col.status', 'col.status'])

describe('dictionaries', () => {
  it('have the same keys and no empty text', () => {
    expect(Object.keys(ms).sort()).toEqual(Object.keys(en).sort())
    for (const dict of [en, ms]) {
      const empty = Object.entries(dict).filter(([, v]) => v.trim() === '')
      expect(empty).toEqual([])
    }
  })

  it('use the same placeholders in both languages', () => {
    const mismatched = Object.keys(en).filter((k) => isKey(k) && placeholders(en[k]).join() !== placeholders(ms[k]).join())
    expect(mismatched).toEqual([])
  })

  it('translate everything except names and the agreed exceptions', () => {
    const untranslated = Object.keys(en).filter((k) => isKey(k) && !(k in names) && !SAME_IN_BOTH.has(k) && en[k] === ms[k])
    expect(untranslated).toEqual([])
  })
})

describe('translate', () => {
  it('fills placeholders and leaves unknown ones as written', () => {
    expect(format('{n} of {total}', { n: 2, total: 5 })).toBe('2 of 5')
    expect(format('Hi {name}', {})).toBe('Hi {name}')
    expect(translate('ms', 'ready.ofTotal', { n: 2, total: 5 })).toBe('2 daripada 5')
    expect(translate('en', 'nav.agents')).toBe('Agents')
  })

  it('splits a template around its placeholders', () => {
    expect(parts('Run {cmd} on a host.')).toEqual([{ text: 'Run ' }, { text: '{cmd}', name: 'cmd' }, { text: ' on a host.' }])
    expect(parts('{a}{b}')).toEqual([
      { text: '{a}', name: 'a' },
      { text: '{b}', name: 'b' },
    ])
  })

  it('knows its keys', () => {
    expect(isKey('nav.agents')).toBe(true)
    expect(isKey('prim.nope')).toBe(false)
    expect(isKey('toString')).toBe(false)
  })
})

describe('initialLang', () => {
  it('prefers the stored choice, then a Malay browser, then English', () => {
    expect(initialLang('en', ['ms-MY'])).toBe('en')
    expect(initialLang(null, ['ms-MY', 'en'])).toBe('ms')
    expect(initialLang(null, ['en-GB', 'MS'])).toBe('ms')
    expect(initialLang('fr', ['en-US'])).toBe('en')
    expect(initialLang(null, [])).toBe('en')
  })
})

describe('formatDate', () => {
  it('returns null for missing or invalid dates', () => {
    expect(formatDate(undefined, 'en')).toBeNull()
    expect(formatDate('not a date', 'ms')).toBeNull()
  })

  it('formats in the chosen language', () => {
    const iso = '2026-03-05T10:00:00Z'
    expect(formatDate(iso, 'ms')).toMatch(/Mac/)
    expect(formatDate(iso, 'en')).toMatch(/Mar/)
  })
})
