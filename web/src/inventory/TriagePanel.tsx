// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useId, useState } from 'react'
import { listTriageHistory, updateTriage } from '../api/client'
import type { Finding, Triage, TriageEvent, TriageStatus } from '../api/types'
import type { Admin } from '../admin/useAdmin'
import { loadActor, saveActor } from '../admin/token'
import { Select } from '../components/Select'
import { useI18n } from '../i18n'
import { MAX_ASSIGNEE, MAX_REASON, TRIAGE_STATUSES, needsReason, statusOf, triageInfo, triageProblem, type TriageProblem } from './triage'

/** Triage controls and history for one finding (shown when its row is open). */
export function TriagePanel({ finding, admin, onSaved }: { finding: Finding; admin: Admin; onSaved: (t: Triage) => void }) {
  const { t, lang, date } = useI18n()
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

  const label = (s: TriageStatus | undefined) => t(`triage.${triageInfo(s).id}`)
  const lower = (s: TriageStatus) => label(s).toLocaleLowerCase(lang)
  const problemText = (p: TriageProblem) =>
    p.code === 'pick'
      ? t('triage.problem.pick')
      : p.code === 'reason'
        ? t('triage.problem.reason', { status: lower(p.status) })
        : t(p.code === 'reasonLong' ? 'triage.problem.reasonLong' : 'triage.problem.assigneeLong', { max: p.max })

  const change = { status, reason, assignee }
  const problem = triageProblem(change)
  const dirty = status !== statusOf(finding) || reason.trim() !== (finding.triage?.reason ?? '') || assignee.trim() !== (finding.triage?.assignee ?? '')

  const save = async () => {
    setTried(true)
    if (problem) return
    setSaving(true)
    saveActor(actor)
    const out = await admin.run(() => updateTriage(admin.config, admin.token, finding.id, change, actor), t('triage.done', { title: finding.title, status: lower(status) }))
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
          <legend className="kicker">{t('triage.legend')}</legend>
          <div className="fields">
            <div className="field">
              <span id={`${id}-status`}>{t('col.status')}</span>
              <Select label={t('col.status')} value={status} onChange={(v) => setStatus(v as TriageStatus)} options={TRIAGE_STATUSES.map((s) => ({ value: s.id, label: label(s.id) }))} />
            </div>
            <label className="field">
              <span>{t('col.assignee')}</span>
              <input autoComplete="off" maxLength={MAX_ASSIGNEE} placeholder={t('triage.assigneePlaceholder')} value={assignee} onChange={(e) => setAssignee(e.target.value)} />
            </label>
            <label className="field">
              <span>{t('triage.actor')}</span>
              <input autoComplete="off" maxLength={100} placeholder={t('triage.actorPlaceholder')} value={actor} onChange={(e) => setActor(e.target.value)} />
              <small>{t('triage.actorNote')}</small>
            </label>
          </div>
          <label className="field">
            <span>{t(needsReason(status) ? 'triage.reasonRequired' : 'triage.reason')}</span>
            <textarea
              rows={2}
              maxLength={MAX_REASON}
              aria-invalid={tried && problem ? true : undefined}
              placeholder={t(needsReason(status) ? 'triage.reasonPlaceholderRequired' : 'triage.reasonPlaceholder')}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <div className="triage-actions">
            <button type="submit" className="button small" disabled={!dirty}>
              {t(saving ? 'triage.saving' : 'triage.save')}
            </button>
            {tried && problem && <span className="triage-problem">{problemText(problem)}</span>}
            {!admin.unlocked && <span className="note">{t('triage.locked')}</span>}
          </div>
        </fieldset>
      </form>
      <section className="triage-history" aria-label={t('triage.historyLabel')}>
        <p className="kicker">{t('triage.history')}</p>
        {history === null && <span className="skeleton" style={{ width: '50%' }} />}
        {history === 'error' && <p className="note">{t('triage.historyError')}</p>}
        {Array.isArray(history) && history.length === 0 && <p className="note">{t('triage.never')}</p>}
        {Array.isArray(history) && history.length > 0 && (
          <ol className="history">
            {history.map((e) => (
              <li key={e.id}>
                <span className="mono">{date(e.at) ?? e.at}</span>
                <span>
                  <b>{label(e.fromStatus)}</b> → <b>{label(e.toStatus)}</b>
                  {(e.fromAssignee || e.toAssignee) && (
                    <>
                      {' · '}
                      {t('triage.assigneeChange', { from: e.fromAssignee || '–', to: e.toAssignee || '–' })}
                    </>
                  )}
                  {e.reason && <span className="sub">{e.reason}</span>}
                </span>
                <span className="sub mono" title={e.claimedActor ? t('triage.claimedTitle') : undefined}>
                  {e.actor}
                  {e.claimedActor ? ` · ${t('triage.says', { name: e.claimedActor })}` : ''}
                </span>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  )
}
