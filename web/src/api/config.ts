// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

export const DEFAULT_API_BASE = 'http://127.0.0.1:8080'

export interface ApiConfig {
  baseUrl: string
  /** Always use sample data and never call the API. */
  mock: boolean
  timeoutMs?: number
  fetchImpl?: typeof fetch
}

interface EnvLike {
  VITE_QSAFE_API?: string
  VITE_QSAFE_MOCK?: string
}

export function readConfig(env: EnvLike = import.meta.env): ApiConfig {
  const raw = env.VITE_QSAFE_API?.trim()
  return {
    baseUrl: (raw || DEFAULT_API_BASE).replace(/\/+$/, ''),
    mock: env.VITE_QSAFE_MOCK === '1' || env.VITE_QSAFE_MOCK === 'true',
  }
}
