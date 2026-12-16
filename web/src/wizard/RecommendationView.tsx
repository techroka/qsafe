// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useI18n } from '../i18n'
import { recommend, type WizardState } from './model'

export function RecommendationView({ state }: { state: WizardState }) {
  const { t } = useI18n()
  const { collectors, notes } = recommend(state)
  if (collectors.length === 0) {
    return <p className="empty form">{t('rec.empty')}</p>
  }
  return (
    <>
      <div className="collectors">
        {collectors.map((c) => (
          <section key={c.id} className="panel">
            <div className="card-top">
              <strong>{t(c.name)}</strong>
              <span className={c.required ? 'pill good' : 'pill'}>{t(c.required ? 'rec.required' : 'rec.optional')}</span>
            </div>
            <p className="chips">
              {c.tools.map((t) => (
                <code key={t}>{t}</code>
              ))}
            </p>
            <ul>
              {c.reasons.map((r) => (
                <li key={r}>{t(r)}</li>
              ))}
            </ul>
          </section>
        ))}
      </div>
      {notes.length > 0 && (
        <section className="form" aria-labelledby="rec-notes-heading">
          <p className="kicker" id="rec-notes-heading">
            {t('rec.notes')}
          </p>
          <ul className="note">
            {notes.map((n) => (
              <li key={n}>{t(n)}</li>
            ))}
          </ul>
        </section>
      )}
    </>
  )
}
