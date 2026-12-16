// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, deleteAgent, listAgents, registerAgent, restoreAgent, revokeAgent } from '../api/client'
import { readConfig } from '../api/config'
import type { Agent } from '../api/types'
import { AdminAccess } from '../admin/AdminAccess'
import { loadToken, saveToken } from '../admin/token'
import { useI18n } from '../i18n'

const config = readConfig()
const apiHost = config.baseUrl.replace(/^[a-z]+:\/\//, '')

type Load = { state: 'loading' } | { state: 'ok'; agents: Agent[] } | { state: 'error'; reason: 'token' | 'offline' }
type Notice = { tone: 'good' | 'bad'; text: string } | null
type Pending = { action: 'revoke' | 'delete'; agent: Agent } | null

const label = (a: Agent) => a.name || a.id

export function AgentsPage() {
  const { t, rich, date } = useI18n()
  const when = (iso: string | undefined) => (iso ? (date(iso) ?? t('agents.unknownDate')) : t('agents.never'))
  const [load, setLoad] = useState<Load>({ state: 'loading' })
  const [token, setToken] = useState(loadToken)
  const [notice, setNotice] = useState<Notice>(null)
  const [busy, setBusy] = useState(false)
  const [pending, setPending] = useState<Pending>(null)

  const refresh = useCallback(async () => {
    try {
      setLoad({ state: 'ok', agents: await listAgents(config) })
    } catch (err) {
      setLoad({ state: 'error', reason: err instanceof ApiError && err.status === 401 ? 'token' : 'offline' })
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
          setNotice({ tone: 'bad', text: t('admin.rejected') })
        } else {
          setNotice({ tone: 'bad', text: err instanceof Error ? err.message : t('admin.failed') })
        }
        return false
      } finally {
        setBusy(false)
      }
    },
    [refresh, lock, t],
  )

  const unlocked = token !== ''

  return (
    <div className="page agents">
      <header className="head">
        <div>
          <p className="kicker source">
            <span className={load.state === 'ok' ? 'led good' : load.state === 'error' ? 'led bad' : 'led busy'} aria-hidden="true" />
            {t(load.state === 'error' ? 'source.offline' : load.state === 'ok' ? 'source.live' : 'source.connecting', { host: apiHost })}
          </p>
          <h1>{t('agents.title')}</h1>
          <p className="lead">{t('agents.lead')}</p>
        </div>
      </header>

      <div aria-live="polite" className="agent-notice">
        {notice && <p className={`toast ${notice.tone}`}>{notice.text}</p>}
      </div>

      <AdminAccess token={token} onUnlock={(t) => (saveToken(t), setToken(t), setNotice(null), void refresh())} onLock={lock} />


      <header className="sec">
        <span className="ch-n">01</span>
        <h2>{t('agents.registered')}</h2>
        {load.state === 'ok' && <span className="sec-count">{load.agents.length}</span>}
      </header>
      {load.state === 'loading' && <span className="skeleton" style={{ width: '60%' }} />}
      {load.state === 'error' && <p className="warn">{load.reason === 'token' ? t('agents.needToken') : t('agents.unreachable', { url: config.baseUrl })}</p>}
      {load.state === 'ok' && load.agents.length === 0 && (
        <p className="empty">
          {rich('agents.empty', { identity: <code>sudo qsafe agent identity</code>, register: <code>qsafe ingest register-agent</code> })}
        </p>
      )}
      {load.state === 'ok' && load.agents.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('agents.col.agent')}</th>
                <th scope="col">{t('agents.col.status')}</th>
                <th scope="col">{t('agents.col.lastSeen')}</th>
                <th scope="col" className="num">
                  {t('agents.col.jobs')}
                </th>
                <th scope="col">{t('agents.col.registered')}</th>
                <th scope="col">
                  <span className="sr">{t('agents.col.actions')}</span>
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
                          <span className="strong">{a.name || t('agents.unnamed')}</span>
                          <span className="sub mono">{a.id}</span>
                        </span>
                      </span>
                    </td>
                    <td>
                      {revoked ? (
                        <span className="pill bad" title={t('agents.revokedAt', { date: when(a.revokedAt) })}>
                          {t('agents.revoked')}
                        </span>
                      ) : (
                        <span className="pill good">{t('agents.active')}</span>
                      )}
                    </td>
                    <td className="nowrap">{when(a.lastSeenAt)}</td>
                    <td className="num">{a.jobs}</td>
                    <td>
                      <span className="nowrap">{when(a.createdAt)}</span>
                      <span className="sub">{t('agents.via', { method: a.enrolledVia })}</span>
                    </td>
                    <td>
                      <span className="agent-actions">
                        {revoked ? (
                          <button
                            type="button"
                            className="button ghost small"
                            disabled={!unlocked || busy}
                            onClick={() => void run(() => restoreAgent(config, token, a.id), t('agents.restoredMsg', { name: label(a) }))}
                          >
                            {t('agents.restore')}
                          </button>
                        ) : (
                          <button type="button" className="button ghost danger small" disabled={!unlocked || busy} onClick={() => setPending({ action: 'revoke', agent: a })}>
                            {t('agents.revoke')}
                          </button>
                        )}
                        {a.jobs === 0 && (
                          <button type="button" className="button ghost danger small" disabled={!unlocked || busy} onClick={() => setPending({ action: 'delete', agent: a })}>
                            {t('agents.delete')}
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
      {load.state === 'ok' && load.agents.length > 0 && !unlocked && <p className="mono table-note">{t('agents.unlockHint')}</p>}

      <RegisterForm
        disabled={!unlocked || busy || load.state === 'error'}
        onRegister={(publicKey, name) => run(() => registerAgent(config, token, publicKey, name), t('agents.registeredMsg', { name: name || t('agents.theAgent') }))}
      />

      <ConfirmDialog
        pending={pending}
        onCancel={() => setPending(null)}
        onConfirm={(p) => {
          setPending(null)
          void (p.action === 'revoke'
            ? run(() => revokeAgent(config, token, p.agent.id), t('agents.revokedMsg', { name: label(p.agent) }))
            : run(() => deleteAgent(config, token, p.agent.id), t('agents.deletedMsg', { name: label(p.agent) })))
        }}
      />
    </div>
  )
}

function RegisterForm({ disabled, onRegister }: { disabled: boolean; onRegister: (publicKey: string, name: string) => Promise<boolean> }) {
  const { t, rich } = useI18n()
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
        <h2>{t('agents.registerTitle')}</h2>
      </header>
      <form
        className="register-agent"
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        <fieldset disabled={disabled}>
          <legend className="sr">{t('agents.registerTitle')}</legend>
          <div className="fields two">
            <label className="field">
              <span>{t('agents.publicKey')}</span>
              <input
                className="mono"
                required
                autoComplete="off"
                spellCheck={false}
                placeholder="public_key=…"
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
              />
              <small>{rich('agents.publicKeyHelp', { cmd: <code>sudo qsafe agent identity</code>, line: <code>public_key</code> })}</small>
            </label>
            <label className="field">
              <span>{t('agents.name')}</span>
              <input autoComplete="off" placeholder="web01" maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
              <small>{t('agents.nameHelp')}</small>
            </label>
          </div>
          <button type="submit" className="button" disabled={!publicKey.trim()}>
            {t('agents.registerButton')}
          </button>
        </fieldset>
      </form>
    </>
  )
}

function ConfirmDialog({ pending, onCancel, onConfirm }: { pending: Pending; onCancel: () => void; onConfirm: (p: NonNullable<Pending>) => void }) {
  const { t } = useI18n()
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
            <h2 id="confirm-title">{t(pending.action === 'revoke' ? 'agents.confirmRevoke' : 'agents.confirmDelete', { name })}</h2>
            <p>
              {t(pending.action === 'revoke' ? 'agents.confirmRevokeBody' : 'agents.confirmDeleteBody')}
            </p>
          </div>
          <div className="dialog-foot">
            <button type="button" className="button ghost" onClick={onCancel}>
              {t('agents.cancel')}
            </button>
            <button type="submit" className="button danger">
              {t(pending.action === 'revoke' ? 'agents.revoke' : 'agents.delete')}
            </button>
          </div>
        </form>
      )}
    </dialog>
  )
}
