// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState, type ReactNode } from 'react'
import { useI18n } from '../i18n'

/** Unlock / lock panel for the ingest admin token. */
export function AdminAccess({
  token,
  onUnlock,
  onLock,
  purpose,
  id = 'admin-token',
}: {
  token: string
  onUnlock: (token: string) => void
  onLock: () => void
  purpose?: ReactNode
  id?: string
}) {
  const { t, rich } = useI18n()
  const [value, setValue] = useState('')

  if (token) {
    return (
      <section className="panel admin-access" aria-label={t('admin.title')}>
        <p>
          <span className="led good" aria-hidden="true" /> {t('admin.unlocked')}
        </p>
        <button type="button" className="button ghost small" onClick={onLock}>
          {t('admin.lock')}
        </button>
      </section>
    )
  }

  return (
    <form
      className="panel admin-access"
      aria-label={t('admin.title')}
      onSubmit={(e) => {
        e.preventDefault()
        const v = value.trim()
        if (v) {
          setValue('')
          onUnlock(v)
        }
      }}
    >
      <div className="admin-copy">
        <label htmlFor={id} className="kicker">
          {t('admin.token')}
        </label>
        <p id={`${id}-help`} className="note">
          {purpose ?? rich('admin.purpose', { env: <code>QSAFE_ADMIN_TOKEN</code> })} {t('admin.stays')}
        </p>
      </div>
      <div className="inline admin-input">
        <input id={id} type="password" autoComplete="off" spellCheck={false} aria-describedby={`${id}-help`} value={value} onChange={(e) => setValue(e.target.value)} />
        <button type="submit" className="button" disabled={!value.trim()}>
          {t('admin.unlock')}
        </button>
      </div>
    </form>
  )
}
