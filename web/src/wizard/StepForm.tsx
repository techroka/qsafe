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
  const help = field.help ? <p id={`${id}-help`}>{field.help}</p> : null
  const errorEl = error ? (
    <p id={`${id}-error`} className="qs-field-error">
      {error}
    </p>
  ) : null

  switch (field.type) {
    case 'text':
      return (
        <div className="qs-field">
          <label htmlFor={id}>
            {field.label}
            {field.required ? ' (required)' : ''}
          </label>
          <input {...common} type="text" value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)} />
          {help}
          {errorEl}
        </div>
      )
    case 'textarea':
      return (
        <div className="qs-field">
          <label htmlFor={id}>
            {field.label}
            {field.required ? ' (required)' : ''}
          </label>
          <textarea {...common} rows={4} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)} />
          {help}
          {errorEl}
        </div>
      )
    case 'number':
      return (
        <div className="qs-field">
          <label htmlFor={id}>
            {field.label}
            {field.required ? ' (required)' : ''}
          </label>
          <input
            {...common}
            type="number"
            min={field.min}
            step={1}
            value={typeof value === 'number' ? value : ''}
            onChange={(e) => onChange(e.target.value === '' ? null : Number(e.target.value))}
          />
          {help}
          {errorEl}
        </div>
      )
    case 'select':
      return (
        <div className="qs-field">
          <label htmlFor={id}>
            {field.label}
            {field.required ? ' (required)' : ''}
          </label>
          <select {...common} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)}>
            <option value="">Select…</option>
            {field.options?.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
          {help}
          {errorEl}
        </div>
      )
    case 'checkbox':
      return (
        <div className="qs-field">
          <label htmlFor={id}>
            <input {...common} type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked)} /> {field.label}
          </label>
          {help}
          {errorEl}
        </div>
      )
    case 'multiselect': {
      const selected = Array.isArray(value) ? value : []
      return (
        <fieldset className="qs-field" id={id} aria-describedby={describedBy}>
          <legend>
            {field.label}
            {field.required ? ' (required)' : ''}
          </legend>
          {field.options?.map((o) => (
            <div key={o.value}>
              <label>
                <input
                  type="checkbox"
                  checked={selected.includes(o.value)}
                  onChange={(e) =>
                    onChange(e.target.checked ? [...selected, o.value] : selected.filter((v) => v !== o.value))
                  }
                />{' '}
                {o.label}
              </label>
            </div>
          ))}
          {help}
          {errorEl}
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
