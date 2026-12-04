// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState, type FormEvent } from 'react'
import { Link, Navigate, useNavigate, useParams } from 'react-router-dom'
import {
  STEPS,
  STEP_IDS,
  getStep,
  isApplicable,
  isStepId,
  nextStep,
  prevStep,
  resolveStep,
  validateStep,
  firstIncompleteStep,
  type StepId,
} from '../wizard/model'
import { Icon } from '../components/Icon'
import { RecommendationView } from '../wizard/RecommendationView'
import { StepForm } from '../wizard/StepForm'
import { useWizard } from '../wizard/WizardContext'

const stepPath = (id: StepId) => `/onboarding/${id}`

export function WizardPage() {
  const { step: param } = useParams()
  const { state, setField, reset } = useWizard()
  const navigate = useNavigate()
  const [showErrors, setShowErrors] = useState(false)

  if (!isStepId(param)) return <Navigate to={stepPath('organisation')} replace />

  const current = resolveStep(state, param)
  if (current !== param) return <Navigate to={stepPath(current)} replace />

  const step = getStep(current)
  const errors = validateStep(state, current)
  const next = nextStep(state, current)
  const prev = prevStep(state, current)
  const blocked = firstIncompleteStep(state)
  const position = STEP_IDS.indexOf(current) + 1

  const goBack = () => {
    setShowErrors(false)
    if (prev) navigate(stepPath(prev))
  }

  const onSubmit = (event: FormEvent) => {
    event.preventDefault()
    if (errors.length > 0) {
      setShowErrors(true)
      return
    }
    setShowErrors(false)
    navigate(next ? stepPath(next) : '/')
  }

  const stepState = (id: StepId): 'current' | 'done' | 'skipped' | 'open' | 'locked' => {
    if (id === current) return 'current'
    if (!isApplicable(state, id)) return 'skipped'
    const reachable = blocked === null || STEP_IDS.indexOf(id) <= STEP_IDS.indexOf(blocked)
    if (!reachable) return 'locked'
    return STEP_IDS.indexOf(id) < STEP_IDS.indexOf(current) ? 'done' : 'open'
  }
  const stateWord = { current: 'Now', done: 'Done', skipped: 'Skipped', open: 'Next', locked: 'Locked' } as const
  const pad = (n: number) => String(n).padStart(2, '0')

  return (
    <div className="page wizard">
      <header className="head">
        <div>
          <p className="kicker">
            Step {pad(position)} of {pad(STEP_IDS.length)}
          </p>
          <h1>Onboarding</h1>
          <p className="lead">A few questions about where your systems run. QSafe recommends which collectors to install.</p>
        </div>
      </header>

      <nav aria-label="Onboarding steps">
        <ol className="route dense">
          {STEPS.map((s, i) => {
            const st = stepState(s.id)
            const body = (
              <>
                <span className="node" aria-hidden="true" />
                <span className="step-n">Stop {pad(i + 1)}</span>
                <h3>{s.title}</h3>
                <p>{stateWord[st]}</p>
              </>
            )
            return (
              <li key={s.id} className={st === 'done' ? 'good' : st === 'current' ? 'busy' : undefined} data-skipped={st === 'skipped'}>
                {st === 'current' ? (
                  <a href={`#step-heading`} aria-current="step">
                    {body}
                  </a>
                ) : st === 'done' || st === 'open' ? (
                  <Link to={stepPath(s.id)}>{body}</Link>
                ) : (
                  body
                )}
              </li>
            )
          })}
        </ol>
      </nav>

      <form className="panel step-card" onSubmit={onSubmit} noValidate aria-labelledby="step-heading">
        <p className="kicker">Stop {pad(position)}</p>
        <h2 id="step-heading">{step.title}</h2>
        <p className="lead">{step.description}</p>

        {showErrors && errors.length > 0 && (
          <div role="alert" className="warn">
            <p>Fix these to continue:</p>
            <ul>
              {errors.map((e) => (
                <li key={`${e.field}-${e.message}`}>{e.message}</li>
              ))}
            </ul>
          </div>
        )}

        {step.derived ? (
          <RecommendationView state={state} />
        ) : (
          <div className="form">
            <StepForm
              step={step}
              state={state}
              errors={showErrors ? errors : []}
              onChange={(name, value) => setField(step.id, name, value)}
            />
          </div>
        )}

        <div className="step-actions">
          <button type="button" className="button ghost" onClick={goBack} disabled={!prev}>
            <Icon name="back" />
            Back
          </button>
          <button type="submit" className="button">
            {next ? 'Next' : 'Finish'}
            <Icon name="chevron" />
          </button>
          <button
            type="button"
            className="text-btn reset"
            onClick={() => {
              reset()
              navigate(stepPath('organisation'))
            }}
          >
            Clear answers and start over
          </button>
        </div>
      </form>
    </div>
  )
}
