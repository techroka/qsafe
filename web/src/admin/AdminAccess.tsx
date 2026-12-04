// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState, type ReactNode } from 'react'

/** Unlock / lock panel for the ingest admin token. */
export function AdminAccess({
  token,
  onUnlock,
  onLock,
  purpose = (
    <>
      The <code>QSAFE_ADMIN_TOKEN</code> ingest was started with.
    </>
  ),
  id = 'admin-token',
}: {
  token: string
  onUnlock: (token: string) => void
  onLock: () => void
  purpose?: ReactNode
  id?: string
}) {
  const [value, setValue] = useState('')

  if (token) {
    return (
      <section className="panel admin-access" aria-label="Admin access">
        <p>
          <span className="led good" aria-hidden="true" /> Admin access unlocked for this tab.
        </p>
        <button type="button" className="button ghost small" onClick={onLock}>
          Lock
        </button>
      </section>
    )
  }

  return (
    <form
      className="panel admin-access"
      aria-label="Admin access"
      onSubmit={(e) => {
        e.preventDefault()
        const t = value.trim()
        if (t) {
          setValue('')
          onUnlock(t)
        }
      }}
    >
      <div className="admin-copy">
        <label htmlFor={id} className="kicker">
          Admin token
        </label>
        <p id={`${id}-help`} className="note">
          {purpose} It stays in this tab only and is cleared when you close it.
        </p>
      </div>
      <div className="inline admin-input">
        <input id={id} type="password" autoComplete="off" spellCheck={false} aria-describedby={`${id}-help`} value={value} onChange={(e) => setValue(e.target.value)} />
        <button type="submit" className="button" disabled={!value.trim()}>
          Unlock
        </button>
      </div>
    </form>
  )
}
