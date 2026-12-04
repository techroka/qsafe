// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { DEFAULT_API_BASE, type ApiConfig } from './config'
import { mockInventory } from './mock'
import type { Agent, Asset, CryptoComponent, Finding, Inventory } from './types'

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

/** An HTTP error from ingest, carrying its plain-language `error` message. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

export const listAgents = (config: ApiConfig) => getList<Agent>(config, '/v1/agents')

/** Agent management call authorised with the ingest admin token (QSAFE_ADMIN_TOKEN). */
async function adminCall<T>(config: ApiConfig, token: string, method: 'POST' | 'DELETE', path: string, body?: unknown): Promise<T | null> {
  const doFetch = config.fetchImpl ?? fetch
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  try {
    const response = await doFetch(`${config.baseUrl}${path}`, {
      method,
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    })
    if (response.status === 204) return null
    const payload: unknown = await response.json().catch(() => null)
    if (!response.ok) {
      const message =
        typeof payload === 'object' && payload !== null && typeof (payload as { error?: unknown }).error === 'string'
          ? (payload as { error: string }).error
          : `${method} ${path} returned HTTP ${response.status}`
      throw new ApiError(response.status, message)
    }
    return payload as T
  } finally {
    clearTimeout(timer)
  }
}

const agentPath = (id: string, action?: 'revoke' | 'restore') => `/v1/agents/${encodeURIComponent(id)}${action ? `/${action}` : ''}`

export const registerAgent = (config: ApiConfig, token: string, publicKey: string, name: string) =>
  adminCall<Agent>(config, token, 'POST', '/v1/agents', { publicKey, name }) as Promise<Agent>
export const revokeAgent = (config: ApiConfig, token: string, id: string) =>
  adminCall<Agent>(config, token, 'POST', agentPath(id, 'revoke')) as Promise<Agent>
export const restoreAgent = (config: ApiConfig, token: string, id: string) =>
  adminCall<Agent>(config, token, 'POST', agentPath(id, 'restore')) as Promise<Agent>
export const deleteAgent = async (config: ApiConfig, token: string, id: string): Promise<void> => {
  await adminCall<null>(config, token, 'DELETE', agentPath(id))
}
