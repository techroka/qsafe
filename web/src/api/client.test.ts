// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { describe, expect, it, vi } from 'vitest'
import { ApiError, deleteAgent, listAgents, loadInventory, registerAgent, restoreAgent, revokeAgent } from './client'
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

  it('sends the unlocked admin token with every listing', async () => {
    vi.stubGlobal('sessionStorage', { getItem: () => 'tok-0123456789abcdef', setItem: vi.fn(), removeItem: vi.fn() })
    try {
      const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ items: [] }))
      await loadInventory({ ...base, mock: false, fetchImpl })
      expect(fetchImpl).toHaveBeenCalledTimes(3)
      for (const [, init] of fetchImpl.mock.calls) expect(init.headers.Authorization).toBe('Bearer tok-0123456789abcdef')
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('shows no sample data when ingest asks for the admin token', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ error: 'missing or wrong admin token' }, 401))
    const result = await loadInventory({ ...base, mock: false, fetchImpl })
    expect(result.locked).toBe(true)
    expect(result.data.assets).toEqual([])
    expect(result.notice).toMatch(/admin token/)
    expect(fetchImpl.mock.calls[0]?.[1].headers.Authorization).toBeUndefined()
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

describe('agent management', () => {
  const config = { ...base, mock: false }
  const agent = { id: 'ag_1', name: 'web01', publicKey: 'k', enrolledVia: 'web', createdAt: '2026-12-04T00:00:00Z', jobs: 0 }

  it('sends the admin token and JSON body when registering', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse(agent, 201))
    const got = await registerAgent({ ...config, fetchImpl }, 'tok-123', 'KEY', 'web01')
    expect(got).toEqual(agent)
    const [url, init] = fetchImpl.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('http://api.test/v1/agents')
    expect(init.method).toBe('POST')
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok-123')
    expect(JSON.parse(String(init.body))).toEqual({ publicKey: 'KEY', name: 'web01' })
  })

  it('encodes the agent id in revoke, restore and delete URLs', async () => {
    const fetchImpl = vi.fn().mockResolvedValueOnce(jsonResponse(agent)).mockResolvedValueOnce(jsonResponse(agent)).mockResolvedValueOnce(new Response(null, { status: 204 }))
    const c = { ...config, fetchImpl }
    await revokeAgent(c, 't', 'ag/1')
    await restoreAgent(c, 't', 'ag/1')
    await expect(deleteAgent(c, 't', 'ag/1')).resolves.toBeUndefined()
    const calls = fetchImpl.mock.calls.map((x: unknown[]) => [(x[1] as RequestInit).method, x[0]])
    expect(calls).toEqual([
      ['POST', 'http://api.test/v1/agents/ag%2F1/revoke'],
      ['POST', 'http://api.test/v1/agents/ag%2F1/restore'],
      ['DELETE', 'http://api.test/v1/agents/ag%2F1'],
    ])
  })

  it("surfaces ingest's error message and status", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ error: 'missing or wrong admin token' }, 401))
    const err = await revokeAgent({ ...config, fetchImpl }, 'bad', 'ag_1').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(401)
    expect((err as ApiError).message).toBe('missing or wrong admin token')
  })

  it('lists agents without a token', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ items: [agent] }))
    expect(await listAgents({ ...config, fetchImpl })).toEqual([agent])
    expect((fetchImpl.mock.calls[0] as [string, RequestInit])[1].headers).not.toHaveProperty('Authorization')
  })
})
