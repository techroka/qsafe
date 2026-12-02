// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { describe, expect, it, vi } from 'vitest'
import { loadInventory } from './client'
import { mockInventory } from './mock'
import { readConfig } from './config'

const base = { baseUrl: 'http://api.test' }

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('loadInventory', () => {
  it('uses sample data without calling the API in mock mode', async () => {
    const fetchImpl = vi.fn()
    const result = await loadInventory({ ...base, mock: true, fetchImpl })
    expect(fetchImpl).not.toHaveBeenCalled()
    expect(result.source).toBe('mock')
    expect(result.data).toEqual(mockInventory)
    expect(result.notice).toBeTruthy()
  })

  it('falls back to sample data with a notice when the API is unreachable', async () => {
    const fetchImpl = vi.fn().mockRejectedValue(new TypeError('network down'))
    const result = await loadInventory({ ...base, mock: false, fetchImpl })
    expect(result.source).toBe('mock')
    expect(result.notice).toMatch(/http:\/\/api\.test/)
    expect(result.data.assets.length).toBeGreaterThan(0)
  })

  it('falls back when the API answers with an error status', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ error: 'boom' }, 500))
    const result = await loadInventory({ ...base, mock: false, fetchImpl })
    expect(result.source).toBe('mock')
  })

  it('returns live data from the three endpoints, accepting arrays or { items }', async () => {
    const fetchImpl = vi.fn(async (url: string | URL | Request) => {
      const path = String(url).replace('http://api.test', '')
      if (path === '/v1/assets') return jsonResponse([{ id: 'x', name: 'one', kind: 'host', environment: 'cloud' }])
      if (path === '/v1/components') return jsonResponse({ items: [] })
      if (path === '/v1/findings') return jsonResponse({ items: [] })
      return jsonResponse({}, 404)
    })
    const result = await loadInventory({ ...base, mock: false, fetchImpl: fetchImpl as unknown as typeof fetch })
    expect(result.source).toBe('api')
    expect(result.notice).toBeNull()
    expect(result.data.assets).toHaveLength(1)
    expect(fetchImpl.mock.calls.map((c) => String(c[0])).sort()).toEqual([
      'http://api.test/v1/assets',
      'http://api.test/v1/components',
      'http://api.test/v1/findings',
    ])
  })
})

describe('readConfig', () => {
  it('defaults to the local ingest API with mock off', () => {
    expect(readConfig({})).toMatchObject({ baseUrl: 'http://127.0.0.1:8080', mock: false })
  })

  it('reads overrides and trims trailing slashes', () => {
    expect(readConfig({ VITE_QSAFE_API: 'http://example.test:9000/', VITE_QSAFE_MOCK: '1' })).toMatchObject({
      baseUrl: 'http://example.test:9000',
      mock: true,
    })
  })
})
