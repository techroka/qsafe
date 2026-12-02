// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { DEFAULT_API_BASE, type ApiConfig } from './config'
import { mockInventory } from './mock'
import type { Asset, CryptoComponent, Finding, Inventory } from './types'

export type InventorySource = 'api' | 'mock'

export interface InventoryResult {
  data: Inventory
  source: InventorySource
  /** Plain-language notice to show the user when sample data is displayed. */
  notice: string | null
}

const DEFAULT_TIMEOUT_MS = 4000

/** Accepts either a bare JSON array or an object wrapping it as `items`. */
function unwrapList<T>(body: unknown): T[] {
  if (Array.isArray(body)) return body as T[]
  if (typeof body === 'object' && body !== null && Array.isArray((body as { items?: unknown }).items)) {
    return (body as { items: T[] }).items
  }
  throw new Error('Unexpected response shape')
}

async function getList<T>(config: ApiConfig, path: string): Promise<T[]> {
  const doFetch = config.fetchImpl ?? fetch
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  try {
    const response = await doFetch(`${config.baseUrl}${path}`, {
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    })
    if (!response.ok) throw new Error(`${path} returned HTTP ${response.status}`)
    return unwrapList<T>(await response.json())
  } finally {
    clearTimeout(timer)
  }
}

export const listAssets = (config: ApiConfig) => getList<Asset>(config, '/v1/assets')
export const listComponents = (config: ApiConfig) => getList<CryptoComponent>(config, '/v1/components')
export const listFindings = (config: ApiConfig) => getList<Finding>(config, '/v1/findings')

/**
 * Loads the whole inventory. In mock mode, or when the API cannot be reached or
 * answers unexpectedly, returns sample data together with a notice.
 */
export async function loadInventory(
  config: ApiConfig = { baseUrl: DEFAULT_API_BASE, mock: false },
): Promise<InventoryResult> {
  if (config.mock) {
    return {
      data: mockInventory,
      source: 'mock',
      notice: 'Showing sample data because mock mode is enabled.',
    }
  }
  try {
    const [assets, components, findings] = await Promise.all([
      listAssets(config),
      listComponents(config),
      listFindings(config),
    ])
    return { data: { assets, components, findings }, source: 'api', notice: null }
  } catch {
    return {
      data: mockInventory,
      source: 'mock',
      notice: `Could not reach the ingest API at ${config.baseUrl}. Showing sample data instead.`,
    }
  }
}
