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
import { useI18n } from '../i18n'
import { RecommendationView } from '../wizard/RecommendationView'
import { errorText, StepForm } from '../wizard/StepForm'
import { useWizard } from '../wizard/WizardContext'

const stepPath = (id: StepId) => `/onboarding/${id}`

export function WizardPage() {
  const { t } = useI18n()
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
  const pad = (n: number) => String(n).padStart(2, '0')

  return (
    <div className="page wizard">
      <header className="head">
        <div>
          <p className="kicker">
            {t('wiz.stepOf', { n: pad(position), total: pad(STEP_IDS.length) })}
          </p>
          <h1>{t('wiz.title')}</h1>
          <p className="lead">{t('wiz.lead')}</p>
        </div>
      </header>

      <nav aria-label={t('wiz.steps')}>
        <ol className="route dense">
          {STEPS.map((s, i) => {
            const st = stepState(s.id)
            const body = (
              <>
                <span className="node" aria-hidden="true" />
                <span className="step-n">{t('wiz.stop', { n: pad(i + 1) })}</span>
                <h3>{t(s.title)}</h3>
                <p>{t(`wiz.state.${st}`)}</p>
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
        <p className="kicker">{t('wiz.stop', { n: pad(position) })}</p>
        <h2 id="step-heading">{t(step.title)}</h2>
        <p className="lead">{t(step.description)}</p>

        {showErrors && errors.length > 0 && (
          <div role="alert" className="warn">
            <p>{t('wiz.fix')}</p>
            <ul>
              {errors.map((e) => (
                <li key={`${e.field}-${e.code}`}>{errorText(t, e)}</li>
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
            {t('wiz.back')}
          </button>
          <button type="submit" className="button">
            {t(next ? 'wiz.next' : 'wiz.finish')}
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
            {t('wiz.reset')}
          </button>
        </div>
      </form>
    </div>
  )
}
