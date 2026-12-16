// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useId, useRef, type KeyboardEvent, type ToggleEvent } from 'react'
import { place } from '@techroka/ui/anchor.js'
import { useI18n } from '../i18n'
import { Icon } from './Icon'

export interface SelectOption {
  value: string
  label: string
  /** Options sharing a group are listed under that heading. */
  group?: string
}

interface SelectProps {
  value: string
  options: readonly SelectOption[]
  onChange: (value: string) => void
  /** Accessible name; read with the current choice, as the kit's select does. */
  label: string
  /** Shown on the button when no option matches the value. */
  placeholder?: string
  id?: string
  invalid?: boolean
  describedBy?: string
  className?: string
}

// React version of the shared Techroka dropdown (@techroka/ui select.js): same markup and keys, so the kit's CSS applies.
export function Select({ value, options, onChange, label, placeholder, id, invalid, describedBy, className }: SelectProps) {
  const { t } = useI18n()
  const button = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLUListElement>(null)
  const listId = useId()
  const current = options.find((o) => o.value === value)
  const shown = current?.label ?? placeholder ?? t('select.placeholder')

  const items = () => [...(list.current?.querySelectorAll<HTMLLIElement>('[role="option"]') ?? [])]

  const choose = (next: string) => {
    list.current?.hidePopover()
    button.current?.focus()
    if (next !== value) onChange(next)
  }

  const onToggle = (event: ToggleEvent<HTMLUListElement>) => {
    const open = event.newState === 'open'
    button.current?.setAttribute('aria-expanded', String(open))
    if (!open || !button.current || !list.current) return
    place(button.current, list.current, { match: true })
    ;(list.current.querySelector<HTMLLIElement>('[aria-selected="true"]') ?? items()[0])?.focus()
  }

  const onButtonKey = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
    event.preventDefault()
    list.current?.showPopover()
  }

  const onListKey = (event: KeyboardEvent<HTMLUListElement>) => {
    const all = items()
    const at = all.indexOf(document.activeElement as HTMLLIElement)
    const jump = { ArrowDown: Math.min(at + 1, all.length - 1), ArrowUp: Math.max(at - 1, 0), Home: 0, End: all.length - 1 }[event.key]
    if (jump !== undefined) {
      event.preventDefault()
      all[jump]?.focus()
    } else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      const item = all[at]
      if (item?.dataset.value !== undefined) choose(item.dataset.value)
    } else if (event.key === 'Tab') {
      list.current?.hidePopover()
    } else if (event.key.length === 1) {
      const letter = event.key.toLowerCase()
      ;[...all.slice(at + 1), ...all.slice(0, at + 1)].find((item) => item.textContent?.trim().toLowerCase().startsWith(letter))?.focus()
    }
  }

  let lastGroup: string | undefined
  return (
    <span className={className ? `pick ${className}` : 'pick'}>
      <button
        ref={button}
        id={id}
        type="button"
        className="pick-btn"
        aria-haspopup="listbox"
        aria-expanded="false"
        aria-controls={listId}
        aria-label={`${label}: ${shown}`}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        popoverTarget={listId}
        onKeyDown={onButtonKey}
      >
        <span>{shown}</span>
        <Icon name="down" />
      </button>
      <ul ref={list} id={listId} className="pick-list" role="listbox" aria-label={label} popover="auto" onToggle={onToggle} onKeyDown={onListKey}>
        {options.map((o) => {
          const heading = o.group && o.group !== lastGroup ? o.group : null
          lastGroup = o.group
          return [
            heading && (
              <li key={`g:${heading}`} className="pick-group kicker" role="presentation">
                {heading}
              </li>
            ),
            <li
              key={o.value}
              role="option"
              tabIndex={-1}
              aria-selected={o.value === value}
              data-value={o.value}
              onClick={() => choose(o.value)}
            >
              <Icon name="check" />
              <span>{o.label}</span>
            </li>,
          ]
        })}
      </ul>
    </span>
  )
}
