// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { recommend, type WizardState } from './model'

export function RecommendationView({ state }: { state: WizardState }) {
  const { collectors, notes } = recommend(state)
  if (collectors.length === 0) {
    return <p>Complete the earlier steps to see recommendations.</p>
  }
  return (
    <>
      <ul className="qs-collectors">
        {collectors.map((c) => (
          <li key={c.id}>
            <h3>{c.name}</h3>
            <p>
              Tools: {c.tools.join(', ')}. {c.required ? 'Required.' : 'Optional.'}
            </p>
            <ul>
              {c.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
      {notes.length > 0 && (
        <section aria-labelledby="rec-notes-heading">
          <h3 id="rec-notes-heading">Manual follow-ups</h3>
          <ul>
            {notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </section>
      )}
    </>
  )
}
