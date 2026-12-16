// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { STEP_IDS, createInitialState, type WizardState } from './model'

export const STORAGE_KEY = 'qsafe.wizard.v1'

type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

function defaultStorage(): StorageLike | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage
  } catch {
    return null
  }
}

/** Keeps only saved values whose type matches the default, so stale or tampered data cannot break the UI. */
function mergeAnswers<T extends Record<string, unknown>>(defaults: T, saved: unknown): T {
  if (typeof saved !== 'object' || saved === null) return defaults
  const result: Record<string, unknown> = { ...defaults }
  for (const [key, fallback] of Object.entries(defaults)) {
    const value = (saved as Record<string, unknown>)[key]
    if (Array.isArray(fallback)) {
      if (Array.isArray(value) && value.every((v) => typeof v === 'string')) result[key] = value
    } else if (fallback === null) {
      if (value === null || typeof value === 'number') result[key] = value
    } else if (typeof value === typeof fallback) {
      result[key] = value
    }
  }
  return result as T
}

export function loadState(storage: StorageLike | null = defaultStorage()): WizardState {
  const initial = createInitialState()
  if (!storage) return initial
  try {
    const raw = storage.getItem(STORAGE_KEY)
    if (!raw) return initial
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed !== 'object' || parsed === null) return initial
    const next: Record<string, unknown> = {}
    for (const id of STEP_IDS) {
      next[id] = mergeAnswers(initial[id], (parsed as Record<string, unknown>)[id])
    }
    return next as WizardState
  } catch {
    return initial
  }
}

export function saveState(state: WizardState, storage: StorageLike | null = defaultStorage()): void {
  if (!storage) return
  try {
    storage.setItem(STORAGE_KEY, JSON.stringify(state))
  } catch {
    // Storage may be full, disabled or blocked; the wizard keeps working in memory.
  }
}

export function clearState(storage: StorageLike | null = defaultStorage()): void {
  if (!storage) return
  try {
    storage.removeItem(STORAGE_KEY)
  } catch {
    // Ignore.
  }
}
