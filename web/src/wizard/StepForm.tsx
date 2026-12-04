// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { AnswerValue, FieldDef, ValidationError, WizardState, StepDef } from './model'
import { getAnswers } from './model'

interface FieldInputProps {
  stepId: string
  field: FieldDef
  value: AnswerValue | undefined
  error: string | undefined
  onChange: (value: AnswerValue) => void
}

function FieldInput({ stepId, field, value, error, onChange }: FieldInputProps) {
  const id = `${stepId}-${field.name}`
  const describedBy = [field.help ? `${id}-help` : null, error ? `${id}-error` : null].filter(Boolean).join(' ') || undefined
  const common = { id, 'aria-invalid': error ? true : undefined, 'aria-describedby': describedBy } as const
  const caption = (
    <span>
      {field.label}
      {field.required && <span className="kicker">required</span>}
    </span>
  )
  const hints = (
    <>
      {field.help && <small id={`${id}-help`}>{field.help}</small>}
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
          <select {...common} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)}>
            <option value="">Select…</option>
            {field.options?.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
          {hints}
        </label>
      )
    case 'checkbox':
      return (
        <div className="field">
          <label className="check">
            <input {...common} type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked)} />
            <span>{field.label}</span>
          </label>
          {hints}
        </div>
      )
    case 'multiselect': {
      const selected = Array.isArray(value) ? value : []
      return (
        <fieldset id={id} aria-describedby={describedBy} aria-invalid={error ? true : undefined}>
          <legend>
            {field.label}
            {field.required && <span className="kicker"> required</span>}
          </legend>
          <div className="options">
            {field.options?.map((o) => (
              <label key={o.value} className="check">
                <input
                  type="checkbox"
                  checked={selected.includes(o.value)}
                  onChange={(e) => onChange(e.target.checked ? [...selected, o.value] : selected.filter((v) => v !== o.value))}
                />
                <span>{o.label}</span>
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

/** Renders a step's fields from its definition. */
export function StepForm({ step, state, errors, onChange }: StepFormProps) {
  const answers = getAnswers(state, step.id)
  return (
    <>
      {step.fields.map((field) => (
        <FieldInput
          key={field.name}
          stepId={step.id}
          field={field}
          value={answers[field.name]}
          error={errors.find((e) => e.field === field.name)?.message}
          onChange={(v) => onChange(field.name, v)}
        />
      ))}
    </>
  )
}
