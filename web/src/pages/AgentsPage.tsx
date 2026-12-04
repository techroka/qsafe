// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, deleteAgent, listAgents, registerAgent, restoreAgent, revokeAgent } from '../api/client'
import { readConfig } from '../api/config'
import type { Agent } from '../api/types'

const config = readConfig()
const apiHost = config.baseUrl.replace(/^[a-z]+:\/\//, '')
const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const TOKEN_KEY = 'qsafe.adminToken'

function formatDate(iso: string | undefined): string {
  if (!iso) return 'never'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? 'unknown' : dateFmt.format(d)
}

// The admin token lives only in this tab's sessionStorage, never in localStorage.
function loadToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? ''
  } catch {
    return ''
  }
}

function saveToken(token: string) {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token)
    else sessionStorage.removeItem(TOKEN_KEY)
  } catch {
    // Storage blocked: the token still works until the page reloads.
  }
}

type Load = { state: 'loading' } | { state: 'ok'; agents: Agent[] } | { state: 'error'; message: string }
type Notice = { tone: 'good' | 'bad'; text: string } | null
type Pending = { action: 'revoke' | 'delete'; agent: Agent } | null

const label = (a: Agent) => a.name || a.id

export function AgentsPage() {
  const [load, setLoad] = useState<Load>({ state: 'loading' })
  const [token, setToken] = useState(loadToken)
  const [notice, setNotice] = useState<Notice>(null)
  const [busy, setBusy] = useState(false)
  const [pending, setPending] = useState<Pending>(null)

  const refresh = useCallback(async () => {
    try {
      setLoad({ state: 'ok', agents: await listAgents(config) })
    } catch {
      setLoad({ state: 'error', message: `Could not reach the ingest API at ${config.baseUrl}. Start it with make ingest, then reload.` })
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const lock = useCallback(() => {
    saveToken('')
    setToken('')
  }, [])

  /** Runs one admin call, reports the outcome and reloads the list. */
  const run = useCallback(
    async (work: () => Promise<unknown>, done: string): Promise<boolean> => {
      setBusy(true)
      setNotice(null)
      try {
        await work()
        setNotice({ tone: 'good', text: done })
        await refresh()
        return true
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          lock()
          setNotice({ tone: 'bad', text: 'The admin token was not accepted. Unlock again with the QSAFE_ADMIN_TOKEN ingest runs with.' })
        } else {
          setNotice({ tone: 'bad', text: err instanceof Error ? err.message : 'The request failed.' })
        }
        return false
      } finally {
        setBusy(false)
      }
    },
    [refresh, lock],
  )

  const unlocked = token !== ''

  return (
    <div className="page agents">
      <header className="head">
        <div>
          <p className="kicker source">
            <span className={load.state === 'ok' ? 'led good' : load.state === 'error' ? 'led bad' : 'led busy'} aria-hidden="true" />
            {load.state === 'error' ? `Offline · ${apiHost}` : load.state === 'ok' ? `Live · ${apiHost}` : `Connecting · ${apiHost}`}
          </p>
          <h1>Agents</h1>
          <p className="lead">Servers allowed to send scans to this ingest. Revoke one to stop accepting its jobs; everything it already reported stays.</p>
        </div>
      </header>

      <div aria-live="polite" className="agent-notice">
        {notice && <p className={`toast ${notice.tone}`}>{notice.text}</p>}
      </div>

      <AdminAccess token={token} onUnlock={(t) => (saveToken(t), setToken(t), setNotice(null))} onLock={lock} />


      <header className="sec">
        <span className="ch-n">01</span>
        <h2>Registered agents</h2>
        {load.state === 'ok' && <span className="sec-count">{load.agents.length}</span>}
      </header>
      {load.state === 'loading' && <span className="skeleton" style={{ width: '60%' }} />}
      {load.state === 'error' && <p className="warn">{load.message}</p>}
      {load.state === 'ok' && load.agents.length === 0 && (
        <p className="empty">
          No agents yet. On the server run <code>sudo qsafe agent identity</code>, then register its public key above or with{' '}
          <code>qsafe ingest register-agent</code>.
        </p>
      )}
      {load.state === 'ok' && load.agents.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Agent</th>
                <th scope="col">Status</th>
                <th scope="col">Last seen</th>
                <th scope="col" className="num">
                  Jobs
                </th>
                <th scope="col">Registered</th>
                <th scope="col">
                  <span className="sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {load.agents.map((a) => {
                const revoked = Boolean(a.revokedAt)
                return (
                  <tr key={a.id}>
                    <td>
                      <span className="name-cell">
                        <span className={revoked ? 'led bad' : 'led good'} aria-hidden="true" />
                        <span>
                          <span className="strong">{a.name || 'unnamed'}</span>
                          <span className="sub mono">{a.id}</span>
                        </span>
                      </span>
                    </td>
                    <td>
                      {revoked ? (
                        <span className="pill bad" title={`Revoked ${formatDate(a.revokedAt)}`}>
                          revoked
                        </span>
                      ) : (
                        <span className="pill good">active</span>
                      )}
                    </td>
                    <td className="nowrap">{formatDate(a.lastSeenAt)}</td>
                    <td className="num">{a.jobs}</td>
                    <td>
                      <span className="nowrap">{formatDate(a.createdAt)}</span>
                      <span className="sub">via {a.enrolledVia}</span>
                    </td>
                    <td>
                      <span className="agent-actions">
                        {revoked ? (
                          <button
                            type="button"
                            className="button ghost small"
                            disabled={!unlocked || busy}
                            onClick={() => void run(() => restoreAgent(config, token, a.id), `Restored ${label(a)}. Its scans are accepted again.`)}
                          >
                            Restore
                          </button>
                        ) : (
                          <button type="button" className="button ghost danger small" disabled={!unlocked || busy} onClick={() => setPending({ action: 'revoke', agent: a })}>
                            Revoke
                          </button>
                        )}
                        {a.jobs === 0 && (
                          <button type="button" className="button ghost danger small" disabled={!unlocked || busy} onClick={() => setPending({ action: 'delete', agent: a })}>
                            Delete
                          </button>
                        )}
                      </span>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {load.state === 'ok' && load.agents.length > 0 && !unlocked && <p className="mono table-note">Unlock admin access to register, revoke or delete agents.</p>}

      <RegisterForm
        disabled={!unlocked || busy || load.state === 'error'}
        onRegister={(publicKey, name) => run(() => registerAgent(config, token, publicKey, name), `Registered ${name || 'the agent'}. It can send scans now.`)}
      />

      <ConfirmDialog
        pending={pending}
        onCancel={() => setPending(null)}
        onConfirm={(p) => {
          setPending(null)
          void (p.action === 'revoke'
            ? run(() => revokeAgent(config, token, p.agent.id), `Revoked ${label(p.agent)}. Ingest now rejects its scans.`)
            : run(() => deleteAgent(config, token, p.agent.id), `Deleted ${label(p.agent)}.`))
        }}
      />
    </div>
  )
}

function AdminAccess({ token, onUnlock, onLock }: { token: string; onUnlock: (token: string) => void; onLock: () => void }) {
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
        <label htmlFor="admin-token" className="kicker">
          Admin token
        </label>
        <p id="admin-token-help" className="note">
          The <code>QSAFE_ADMIN_TOKEN</code> ingest was started with. It stays in this tab only and is cleared when you close it.
        </p>
      </div>
      <div className="inline admin-input">
        <input
          id="admin-token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          aria-describedby="admin-token-help"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <button type="submit" className="button" disabled={!value.trim()}>
          Unlock
        </button>
      </div>
    </form>
  )
}

function RegisterForm({ disabled, onRegister }: { disabled: boolean; onRegister: (publicKey: string, name: string) => Promise<boolean> }) {
  const [publicKey, setPublicKey] = useState('')
  const [name, setName] = useState('')

  const submit = async () => {
    if (await onRegister(publicKey.trim(), name.trim())) {
      setPublicKey('')
      setName('')
    }
  }

  return (
    <>
      <header className="sec">
        <span className="ch-n">02</span>
        <h2>Register an agent</h2>
      </header>
      <form
        className="register-agent"
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        <fieldset disabled={disabled}>
          <legend className="sr">Register an agent</legend>
          <div className="fields two">
            <label className="field">
              <span>Public key</span>
              <input
                className="mono"
                required
                autoComplete="off"
                spellCheck={false}
                placeholder="public_key=…"
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
              />
              <small>
                Run <code>sudo qsafe agent identity</code> on the server and paste the <code>public_key</code> line.
              </small>
            </label>
            <label className="field">
              <span>Name</span>
              <input autoComplete="off" placeholder="web01" maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
              <small>Usually the server's hostname. Optional.</small>
            </label>
          </div>
          <button type="submit" className="button" disabled={!publicKey.trim()}>
            Register agent
          </button>
        </fieldset>
      </form>
    </>
  )
}

function ConfirmDialog({ pending, onCancel, onConfirm }: { pending: Pending; onCancel: () => void; onConfirm: (p: NonNullable<Pending>) => void }) {
  const ref = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (pending && !d.open) d.showModal()
    if (!pending && d.open) d.close()
  }, [pending])

  const name = pending ? label(pending.agent) : ''
  return (
    <dialog ref={ref} className="dialog dense" onClose={onCancel} aria-labelledby="confirm-title">
      {pending && (
        <form
          method="dialog"
          onSubmit={(e) => {
            e.preventDefault()
            onConfirm(pending)
          }}
        >
          <div className="dialog-body">
            <h2 id="confirm-title">{pending.action === 'revoke' ? `Revoke ${name}?` : `Delete ${name}?`}</h2>
            <p>
              {pending.action === 'revoke'
                ? 'Ingest will reject its scans from now on. Everything it already reported stays, and you can restore it later.'
                : 'It has never sent a scan, so nothing else is affected. To use it again, register its public key again.'}
            </p>
          </div>
          <div className="dialog-foot">
            <button type="button" className="button ghost" onClick={onCancel}>
              Cancel
            </button>
            <button type="submit" className="button danger">
              {pending.action === 'revoke' ? 'Revoke' : 'Delete'}
            </button>
          </div>
        </form>
      )}
    </dialog>
  )
}
