// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useCallback, useMemo, useState } from 'react'
import { ApiError } from '../api/client'
import type { ApiConfig } from '../api/config'
import { useI18n } from '../i18n'
import { loadToken, saveToken } from './token'

/** where shows the notice next to the control that caused it. */
export type Notice = { tone: 'good' | 'bad'; text: string; where?: 'triage' | 'export' } | null

export interface Admin {
  /** API config for admin calls; mock when the page shows sample data. */
  config: ApiConfig
  token: string
  unlocked: boolean
  unlock: (token: string) => void
  lock: () => void
  notice: Notice
  setNotice: (n: Notice) => void
  /** Runs one admin call and reports the outcome; a 401 locks again. */
  run: <T>(work: () => Promise<T>, done?: string, where?: 'triage' | 'export') => Promise<T | undefined>
}

/** Admin token state for a page. With sample data, calls stay in memory. */
export function useAdmin(base: ApiConfig, sample: boolean): Admin {
  const { t } = useI18n()
  const [token, setToken] = useState(loadToken)
  const [notice, setNotice] = useState<Notice>(null)
  const config = useMemo(() => ({ ...base, mock: base.mock || sample }), [base, sample])

  const unlock = useCallback((t: string) => {
    saveToken(t)
    setToken(t)
    setNotice(null)
  }, [])
  const lock = useCallback(() => {
    saveToken('')
    setToken('')
  }, [])

  const run = useCallback(
    async <T,>(work: () => Promise<T>, done?: string, where: 'triage' | 'export' = 'triage'): Promise<T | undefined> => {
      setNotice(null)
      try {
        const out = await work()
        if (done) setNotice({ tone: 'good', text: done, where })
        return out
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          lock()
          setNotice({ tone: 'bad', text: t('admin.rejected'), where })
        } else if (err instanceof ApiError && err.status === 403) {
          setNotice({ tone: 'bad', text: `${err.message}.`, where })
        } else {
          setNotice({ tone: 'bad', text: err instanceof Error ? err.message : t('admin.failed'), where })
        }
        return undefined
      }
    },
    [lock, t],
  )

  return { config, token, unlocked: token !== '', unlock, lock, notice, setNotice, run }
}
