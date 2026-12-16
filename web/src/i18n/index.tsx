// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { createContext, Fragment, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import type { Key } from './en'
import { DICTS, formatDate, initialLang, isKey, LANGS, parts, STORAGE_KEY, translate, type Lang, type Vars } from './translate'

export type { Key } from './en'
export { LANGS, type Lang } from './translate'

export interface I18n {
  lang: Lang
  setLang: (lang: Lang) => void
  t: (key: Key, vars?: Vars) => string
  /** Like t, but placeholders may be markup, e.g. a <code> command. */
  rich: (key: Key, vars: Record<string, ReactNode>) => ReactNode
  /** Translates a data value such as a primitive or status when the dictionary knows it, else shows it as is. */
  term: (group: string, value: string) => string
  date: (iso: string | undefined) => string | null
}

const I18nContext = createContext<I18n | null>(null)

function readStored(): string | null {
  try {
    return localStorage.getItem(STORAGE_KEY)
  } catch {
    return null
  }
}

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => initialLang(readStored(), typeof navigator === 'undefined' ? [] : navigator.languages))

  useEffect(() => {
    document.documentElement.lang = LANGS[lang].tag
  }, [lang])

  const setLang = useCallback((next: Lang) => {
    setLangState(next)
    try {
      localStorage.setItem(STORAGE_KEY, next)
    } catch {
      // storage blocked: the choice lasts for this page only
    }
  }, [])

  const value = useMemo<I18n>(() => {
    const t = (key: Key, vars?: Vars) => translate(lang, key, vars)
    return {
      lang,
      setLang,
      t,
      rich: (key, vars) =>
        parts(DICTS[lang][key]).map((p, i) => <Fragment key={i}>{p.name !== undefined && p.name in vars ? vars[p.name] : p.text}</Fragment>),
      term: (group, value) => {
        const key = `${group}.${value}`
        return isKey(key) ? t(key) : value.replace(/-/g, ' ')
      },
      date: (iso) => formatDate(iso, lang),
    }
  }, [lang, setLang])

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18n {
  const ctx = useContext(I18nContext)
  if (!ctx) throw new Error('useI18n must be used inside LangProvider')
  return ctx
}
