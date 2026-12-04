// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { loadToken } from '../admin/token'
import { DEFAULT_API_BASE, type ApiConfig } from './config'
import { mockCbom, mockExport, mockInventory, mockTriageHistory, mockUpdateTriage } from './mock'
import type { Agent, Asset, CryptoComponent, Download, ExportFormat, ExportKind, Finding, Inventory, Triage, TriageChange, TriageEvent } from './types'

export type InventorySource = 'api' | 'mock'

export interface InventoryResult {
  data: Inventory
  source: InventorySource
  /** Plain-language notice to show the user when sample data is displayed. */
  notice: string | null
  /** Ingest asked for the admin token to read (mtls mode 'required'); the data is empty, not sample data. */
  locked?: boolean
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

/**
 * GET of a listing. With an admin token unlocked in this tab it is sent too: an ingest in mtls mode
 * 'required' serves its data only with it, and a loopback ingest ignores it.
 */
async function getList<T>(config: ApiConfig, path: string): Promise<T[]> {
  const doFetch = config.fetchImpl ?? fetch
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const token = loadToken()
  try {
    const response = await doFetch(`${config.baseUrl}${path}`, {
      headers: { Accept: 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      signal: controller.signal,
    })
    if (response.status === 401) {
      throw new ApiError(401, errorMessage(await response.json().catch(() => null), 'the admin token is needed'))
    }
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
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      return {
        data: { assets: [], components: [], findings: [] },
        source: 'api',
        locked: true,
        notice: loadToken()
          ? 'The admin token was not accepted. Unlock again on the Agents page with the QSAFE_ADMIN_TOKEN ingest runs with, then refresh.'
          : 'This ingest shows its data only with the admin token (QSAFE_ADMIN_TOKEN). Unlock on the Agents page, then refresh.',
      }
    }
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

function errorMessage(payload: unknown, fallback: string): string {
  return typeof payload === 'object' && payload !== null && typeof (payload as { error?: unknown }).error === 'string'
    ? (payload as { error: string }).error
    : fallback
}

/** Admin API call (agents, triage) authorised with the ingest admin token (QSAFE_ADMIN_TOKEN). */
async function adminCall<T>(
  config: ApiConfig,
  token: string,
  method: 'POST' | 'PATCH' | 'DELETE',
  path: string,
  body?: unknown,
  extraHeaders: Record<string, string> = {},
): Promise<T | null> {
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
        ...extraHeaders,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    })
    if (response.status === 204) return null
    const payload: unknown = await response.json().catch(() => null)
    if (!response.ok) throw new ApiError(response.status, errorMessage(payload, `${method} ${path} returned HTTP ${response.status}`))
    return payload as T
  } finally {
    clearTimeout(timer)
  }
}

/** Downloads take longer than listings: exports are rendered in full first. */
const DOWNLOAD_TIMEOUT_MS = 60000

/** Reads the filename from a Content-Disposition header, keeping only safe characters. */
export function filenameFromDisposition(header: string | null, fallback: string): string {
  const match = header?.match(/filename="?([^";]+)"?/i)
  const name = match?.[1]?.replace(/[^A-Za-z0-9._-]/g, '')
  return name || fallback
}

/** GET of a file from the admin API, with the token in the Authorization header (never in the URL). */
async function adminDownload(config: ApiConfig, token: string, path: string, fallback: string): Promise<Download> {
  const doFetch = config.fetchImpl ?? fetch
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? DOWNLOAD_TIMEOUT_MS)
  try {
    const response = await doFetch(`${config.baseUrl}${path}`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    })
    if (!response.ok) {
      const payload: unknown = await response.json().catch(() => null)
      throw new ApiError(response.status, errorMessage(payload, `GET ${path} returned HTTP ${response.status}`))
    }
    return { blob: await response.blob(), filename: filenameFromDisposition(response.headers.get('Content-Disposition'), fallback) }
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

// ---- Reporting: exports, CBOM, triage ----
// In mock mode these use the in-memory sample data and never call the API.

const findingPath = (id: string, tail: 'triage' | 'history') => `/v1/findings/${encodeURIComponent(id)}/${tail}`

/** Changes a finding's triage status (admin token). actor is a self-asserted name recorded with the change. */
export async function updateTriage(config: ApiConfig, token: string, id: string, change: TriageChange, actor = ''): Promise<Triage> {
  if (config.mock) return mockUpdateTriage(id, change, actor)
  const headers: Record<string, string> = actor.trim() ? { 'X-QSafe-Actor': actor.trim() } : {}
  return (await adminCall<Triage>(config, token, 'PATCH', findingPath(id, 'triage'), change, headers)) as Triage
}

/** A finding's triage history, newest first. Read endpoint: no token needed. */
export async function listTriageHistory(config: ApiConfig, id: string): Promise<TriageEvent[]> {
  if (config.mock) return mockTriageHistory(id)
  return getList<TriageEvent>(config, findingPath(id, 'history'))
}

/** Findings (with triage status) or the crypto inventory as CSV or JSON (admin token). */
export async function downloadExport(config: ApiConfig, token: string, what: ExportKind, format: ExportFormat, assetId?: string): Promise<Download> {
  if (config.mock) return mockExport(what, format, assetId)
  const q = new URLSearchParams({ format })
  if (assetId) q.set('asset_id', assetId)
  return adminDownload(config, token, `/v1/export/${what}?${q}`, `qsafe-${what}.${format}`)
}

/** CycloneDX CBOM of an asset's latest scan (admin token). */
export async function downloadCbom(config: ApiConfig, token: string, assetId: string): Promise<Download> {
  if (config.mock) return mockCbom(assetId)
  return adminDownload(config, token, `/v1/assets/${encodeURIComponent(assetId)}/cbom`, 'qsafe-cbom.cdx.json')
}
