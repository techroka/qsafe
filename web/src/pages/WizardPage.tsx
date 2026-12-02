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

  return (
    <div className="qs-wizard">
      <h1>Onboarding</h1>
      <nav aria-label="Onboarding steps">
        <ol className="qs-step-list">
          {STEPS.map((s) => {
            const applicable = isApplicable(state, s.id)
            const reachable =
              applicable && (blocked === null || STEP_IDS.indexOf(s.id) <= STEP_IDS.indexOf(blocked))
            if (s.id === current) {
              return (
                <li key={s.id} aria-current="step">
                  <strong>{s.title}</strong>
                </li>
              )
            }
            if (!applicable) {
              return (
                <li key={s.id}>
                  {s.title} (skipped)
                </li>
              )
            }
            return <li key={s.id}>{reachable ? <Link to={stepPath(s.id)}>{s.title}</Link> : s.title}</li>
          })}
        </ol>
      </nav>

      <form onSubmit={onSubmit} noValidate aria-labelledby="step-heading">
        <h2 id="step-heading">
          Step {position} of {STEP_IDS.length}: {step.title}
        </h2>
        <p>{step.description}</p>

        {showErrors && errors.length > 0 && (
          <div role="alert" className="qs-errors">
            <p>Please fix the following:</p>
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
          <StepForm
            step={step}
            state={state}
            errors={showErrors ? errors : []}
            onChange={(name, value) => setField(step.id, name, value)}
          />
        )}

        <p className="qs-actions">
          <button type="button" onClick={goBack} disabled={!prev}>
            Back
          </button>{' '}
          <button type="submit">{next ? 'Next' : 'Finish'}</button>
        </p>
      </form>

      <p>
        <button
          type="button"
          onClick={() => {
            reset()
            navigate(stepPath('organisation'))
          }}
        >
          Clear answers and start over
        </button>
      </p>
    </div>
  )
}
