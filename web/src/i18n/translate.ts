// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { en, type Dict, type Key } from './en'
import { ms } from './ms'

export type Lang = 'en' | 'ms'
export type Vars = Record<string, string | number>

export const LANGS: Record<Lang, { tag: string; short: string; name: string }> = {
  en: { tag: 'en-MY', short: 'EN', name: 'English' },
  ms: { tag: 'ms-MY', short: 'BM', name: 'Bahasa Melayu' },
}

export const DICTS: Record<Lang, Dict> = { en, ms }

export const STORAGE_KEY = 'qsafe.lang'

const PLACEHOLDER = /\{(\w+)\}/g

export function isKey(key: string): key is Key {
  return Object.hasOwn(en, key)
}

export function isLang(value: unknown): value is Lang {
  return value === 'en' || value === 'ms'
}

/** Placeholders without a matching variable are left as written. */
export function format(template: string, vars?: Vars): string {
  if (!vars) return template
  return template.replace(PLACEHOLDER, (whole, name: string) => (Object.hasOwn(vars, name) ? String(vars[name]) : whole))
}

export function translate(lang: Lang, key: Key, vars?: Vars): string {
  return format(DICTS[lang][key], vars)
}

/** Splits a template into text and placeholder names, so callers can put markup in the gaps. */
export function parts(template: string): { text: string; name?: string }[] {
  const out: { text: string; name?: string }[] = []
  let last = 0
  for (const m of template.matchAll(PLACEHOLDER)) {
    if (m.index > last) out.push({ text: template.slice(last, m.index) })
    out.push({ text: m[0], name: m[1] })
    last = m.index + m[0].length
  }
  if (last < template.length) out.push({ text: template.slice(last) })
  return out
}

export function placeholders(template: string): string[] {
  return [...template.matchAll(PLACEHOLDER)].map((m) => m[1] ?? '').sort()
}

/** Stored choice first, then the browser's preferred languages, then English. */
export function initialLang(stored: string | null, preferred: readonly string[]): Lang {
  if (isLang(stored)) return stored
  return preferred.some((l) => l.toLowerCase().startsWith('ms')) ? 'ms' : 'en'
}

const dateFormats = new Map<string, Intl.DateTimeFormat>()

export function formatDate(iso: string | undefined, lang: Lang): string | null {
  if (!iso) return null
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  const tag = LANGS[lang].tag
  let fmt = dateFormats.get(tag)
  if (!fmt) {
    fmt = new Intl.DateTimeFormat(tag, { dateStyle: 'medium', timeStyle: 'short' })
    dateFormats.set(tag, fmt)
  }
  return fmt.format(d)
}
