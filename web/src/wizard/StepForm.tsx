// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { AnswerValue, FieldDef, ValidationError, WizardState, StepDef } from './model'
import { getAnswers } from './model'
import { Select } from '../components/Select'
import { useI18n, type I18n } from '../i18n'

export function errorText(t: I18n['t'], e: ValidationError): string {
  return t(`err.${e.code}`, { label: e.label ? t(e.label) : '', min: e.min ?? 0 })
}

interface FieldInputProps {
  stepId: string
  field: FieldDef
  value: AnswerValue | undefined
  error: string | undefined
  onChange: (value: AnswerValue) => void
}

function FieldInput({ stepId, field, value, error, onChange }: FieldInputProps) {
  const { t } = useI18n()
  const label = t(field.label)
  const id = `${stepId}-${field.name}`
  const describedBy = [field.help ? `${id}-help` : null, error ? `${id}-error` : null].filter(Boolean).join(' ') || undefined
  const common = { id, 'aria-invalid': error ? true : undefined, 'aria-describedby': describedBy } as const
  const caption = (
    <span>
      {label}
      {field.required && <span className="kicker">{t('wiz.required')}</span>}
    </span>
  )
  const hints = (
    <>
      {field.help && <small id={`${id}-help`}>{t(field.help)}</small>}
      {error && (
        <small id={`${id}-error`} className="bad-text">
          {error}
        </small>
      )}
    </>
  )

  switch (field.type) {
    case 'text':
      return (
        <label className="field">
          {caption}
          <input {...common} type="text" value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)} />
          {hints}
        </label>
      )
    case 'textarea':
      return (
        <label className="field">
          {caption}
          <textarea {...common} rows={3} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)} />
          {hints}
        </label>
      )
    case 'number':
      return (
        <label className="field">
          {caption}
          <input
            {...common}
            type="number"
            min={field.min}
            step={1}
            style={{ maxWidth: '12rem' }}
            value={typeof value === 'number' ? value : ''}
            onChange={(e) => onChange(e.target.value === '' ? null : Number(e.target.value))}
          />
          {hints}
        </label>
      )
    case 'select':
      return (
        <label className="field">
          {caption}
          <Select
            id={id}
            label={label}
            invalid={Boolean(error)}
            describedBy={describedBy}
            value={typeof value === 'string' ? value : ''}
            options={(field.options ?? []).map((o) => ({ value: o.value, label: t(o.label) }))}
            onChange={(v) => onChange(v)}
          />
          {hints}
        </label>
      )
    case 'checkbox':
      return (
        <div className="field">
          <label className="check">
            <input {...common} type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked)} />
            <span>{label}</span>
          </label>
          {hints}
        </div>
      )
    case 'multiselect': {
      const selected = Array.isArray(value) ? value : []
      return (
        <fieldset id={id} aria-describedby={describedBy} aria-invalid={error ? true : undefined}>
          <legend>
            {label}
            {field.required && <span className="kicker"> {t('wiz.required')}</span>}
          </legend>
          <div className="options">
            {field.options?.map((o) => (
              <label key={o.value} className="check">
                <input
                  type="checkbox"
                  checked={selected.includes(o.value)}
                  onChange={(e) => onChange(e.target.checked ? [...selected, o.value] : selected.filter((v) => v !== o.value))}
                />
                <span>{t(o.label)}</span>
              </label>
            ))}
          </div>
          {(field.help || error) && <div className="field">{hints}</div>}
        </fieldset>
      )
    }
  }
}

interface StepFormProps {
  step: StepDef
  state: WizardState
  errors: ValidationError[]
  onChange: (name: string, value: AnswerValue) => void
}

function errorFor(errors: ValidationError[], name: string, t: I18n['t']): string | undefined {
  const e = errors.find((x) => x.field === name)
  return e && errorText(t, e)
}

/** Renders a step's fields from its definition. */
export function StepForm({ step, state, errors, onChange }: StepFormProps) {
  const { t } = useI18n()
  const answers = getAnswers(state, step.id)
  return (
    <>
      {step.fields.map((field) => (
        <FieldInput
          key={field.name}
          stepId={step.id}
          field={field}
          value={answers[field.name]}
          error={errorFor(errors, field.name, t)}
          onChange={(v) => onChange(field.name, v)}
        />
      ))}
    </>
  )
}
