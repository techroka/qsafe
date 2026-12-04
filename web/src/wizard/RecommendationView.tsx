// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { recommend, type WizardState } from './model'

export function RecommendationView({ state }: { state: WizardState }) {
  const { collectors, notes } = recommend(state)
  if (collectors.length === 0) {
    return <p className="empty form">Complete the earlier steps to see recommendations.</p>
  }
  return (
    <>
      <div className="collectors">
        {collectors.map((c) => (
          <section key={c.id} className="panel">
            <div className="card-top">
              <strong>{c.name}</strong>
              <span className={c.required ? 'pill good' : 'pill'}>{c.required ? 'required' : 'optional'}</span>
            </div>
            <p className="chips">
              {c.tools.map((t) => (
                <code key={t}>{t}</code>
              ))}
            </p>
            <ul>
              {c.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </section>
        ))}
      </div>
      {notes.length > 0 && (
        <section className="form" aria-labelledby="rec-notes-heading">
          <p className="kicker" id="rec-notes-heading">
            Manual follow-ups
          </p>
          <ul className="note">
            {notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </section>
      )}
    </>
  )
}
