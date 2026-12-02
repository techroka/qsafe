// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { createInitialState, setAnswer, type AnswerValue, type StepId, type WizardState } from './model'
import { clearState, loadState, saveState } from './storage'

interface WizardContextValue {
  state: WizardState
  setField: (step: StepId, name: string, value: AnswerValue) => void
  reset: () => void
}

const WizardContext = createContext<WizardContextValue | null>(null)

export function WizardProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<WizardState>(() => loadState())

  useEffect(() => {
    saveState(state)
  }, [state])

  const setField = useCallback((step: StepId, name: string, value: AnswerValue) => {
    setState((prev) => setAnswer(prev, step, name, value))
  }, [])

  const reset = useCallback(() => {
    clearState()
    setState(createInitialState())
  }, [])

  const value = useMemo(() => ({ state, setField, reset }), [state, setField, reset])
  return <WizardContext.Provider value={value}>{children}</WizardContext.Provider>
}

export function useWizard(): WizardContextValue {
  const ctx = useContext(WizardContext)
  if (!ctx) throw new Error('useWizard must be used inside WizardProvider')
  return ctx
}
