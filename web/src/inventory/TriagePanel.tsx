// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useId, useState } from 'react'
import { listTriageHistory, updateTriage } from '../api/client'
import type { Finding, Triage, TriageEvent, TriageStatus } from '../api/types'
import type { Admin } from '../admin/useAdmin'
import { loadActor, saveActor } from '../admin/token'
import { Select } from '../components/Select'
import { formatDate } from './format'
import { MAX_ASSIGNEE, MAX_REASON, TRIAGE_STATUSES, needsReason, statusOf, triageInfo, triageProblem } from './triage'

/** Triage controls and history for one finding (shown when its row is open). */
export function TriagePanel({ finding, admin, onSaved }: { finding: Finding; admin: Admin; onSaved: (t: Triage) => void }) {
  const id = useId()
  const [status, setStatus] = useState<TriageStatus>(statusOf(finding))
  const [reason, setReason] = useState(finding.triage?.reason ?? '')
  const [assignee, setAssignee] = useState(finding.triage?.assignee ?? '')
  const [actor, setActor] = useState(loadActor)
  const [saving, setSaving] = useState(false)
  const [tried, setTried] = useState(false)
  const [history, setHistory] = useState<TriageEvent[] | null | 'error'>(null)

  useEffect(() => {
    let cancelled = false
    listTriageHistory(admin.config, finding.id).then(
      (h) => !cancelled && setHistory(h),
      () => !cancelled && setHistory('error'),
    )
    return () => {
      cancelled = true
    }
  }, [admin.config, finding.id, finding.triage?.updatedAt])

  const change = { status, reason, assignee }
  const problem = triageProblem(change)
  const dirty = status !== statusOf(finding) || reason.trim() !== (finding.triage?.reason ?? '') || assignee.trim() !== (finding.triage?.assignee ?? '')

  const save = async () => {
    setTried(true)
    if (problem) return
    setSaving(true)
    saveActor(actor)
    const out = await admin.run(() => updateTriage(admin.config, admin.token, finding.id, change, actor), `Marked “${finding.title}” ${triageInfo(status).label.toLowerCase()}.`)
    setSaving(false)
    if (out) {
      setTried(false)
      onSaved(out)
    }
  }

  return (
    <div className="triage">
      <form
        className="triage-form"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <fieldset disabled={!admin.unlocked || saving}>
          <legend className="kicker">Triage</legend>
          <div className="fields">
            <div className="field">
              <span id={`${id}-status`}>Status</span>
              <Select label="Status" value={status} onChange={(v) => setStatus(v as TriageStatus)} options={TRIAGE_STATUSES.map((s) => ({ value: s.id, label: s.label }))} />
            </div>
            <label className="field">
              <span>Assignee</span>
              <input autoComplete="off" maxLength={MAX_ASSIGNEE} placeholder="team or person" value={assignee} onChange={(e) => setAssignee(e.target.value)} />
            </label>
            <label className="field">
              <span>Your name</span>
              <input autoComplete="off" maxLength={100} placeholder="optional" value={actor} onChange={(e) => setActor(e.target.value)} />
              <small>Recorded in the history as given; not verified.</small>
            </label>
          </div>
          <label className="field">
            <span>Reason{needsReason(status) ? ' (required)' : ''}</span>
            <textarea
              rows={2}
              maxLength={MAX_REASON}
              aria-invalid={tried && problem ? true : undefined}
              placeholder={needsReason(status) ? 'Why is this resolved or acceptable?' : 'Optional note'}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <div className="triage-actions">
            <button type="submit" className="button small" disabled={!dirty}>
              {saving ? 'Saving…' : 'Save triage'}
            </button>
            {tried && problem && <span className="triage-problem">{problem}</span>}
            {!admin.unlocked && <span className="note">Unlock admin access to change the status.</span>}
          </div>
        </fieldset>
      </form>
      <section className="triage-history" aria-label="Triage history">
        <p className="kicker">History</p>
        {history === null && <span className="skeleton" style={{ width: '50%' }} />}
        {history === 'error' && <p className="note">Could not load the history.</p>}
        {Array.isArray(history) && history.length === 0 && <p className="note">Never triaged. New findings start as open.</p>}
        {Array.isArray(history) && history.length > 0 && (
          <ol className="history">
            {history.map((e) => (
              <li key={e.id}>
                <span className="mono">{formatDate(e.at) ?? e.at}</span>
                <span>
                  <b>{triageInfo(e.fromStatus).label}</b> → <b>{triageInfo(e.toStatus).label}</b>
                  {(e.fromAssignee || e.toAssignee) && (
                    <>
                      {' · '}assignee {e.fromAssignee || '–'} → {e.toAssignee || '–'}
                    </>
                  )}
                  {e.reason && <span className="sub">{e.reason}</span>}
                </span>
                <span className="sub mono" title={e.claimedActor ? 'The name was given by the person making the change and is not verified.' : undefined}>
                  {e.actor}
                  {e.claimedActor ? ` · says ${e.claimedActor}` : ''}
                </span>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  )
}
