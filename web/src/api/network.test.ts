// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// QSafe output stays local by default: the dashboard talks only to the
// configured ingest API base and the app source names no other remote host.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { loadInventory } from './client'
import { DEFAULT_API_BASE } from './config'

function okResponse(): Response {
  return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } })
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('API client network scope', () => {
  it('fetches only URLs under the configured base', async () => {
    const baseUrl = 'http://api.test:9000/qsafe'
    const fetchImpl = vi.fn(async () => okResponse())
    await loadInventory({ baseUrl, mock: false, fetchImpl: fetchImpl as unknown as typeof fetch })
    const urls = fetchImpl.mock.calls.map((c: unknown[]) => String(c[0]))
    expect(urls.length).toBeGreaterThan(0)
    for (const url of urls) expect(url.startsWith(`${baseUrl}/`)).toBe(true)
  })

  it('uses the local default base when nothing is configured', async () => {
    const fetchSpy = vi.fn(async () => okResponse())
    vi.stubGlobal('fetch', fetchSpy)
    await loadInventory()
    const urls = fetchSpy.mock.calls.map((c: unknown[]) => String(c[0]))
    expect(urls.length).toBeGreaterThan(0)
    for (const url of urls) expect(url.startsWith(`${DEFAULT_API_BASE}/`)).toBe(true)
  })
})

// Raw text of every app source file (tests excluded) and the HTML entry point.
const appSources = Object.entries(
  import.meta.glob(['../**/*.{ts,tsx,js,jsx,css,html}', '../../index.html', '!../**/*.test.{ts,tsx}'], {
    query: '?raw',
    import: 'default',
    eager: true,
  }) as Record<string, string>,
)

describe('app source', () => {
  it('was found', () => {
    expect(appSources.some(([path]) => path === './client.ts')).toBe(true)
    expect(appSources.some(([path]) => path.endsWith('index.html'))).toBe(true)
  })

  it('contains no absolute http(s) URL except the default local API base', () => {
    const allowed = new Set([DEFAULT_API_BASE])
    const offenders: string[] = []
    for (const [path, text] of appSources) {
      for (const match of text.matchAll(/https?:\/\/[^\s'"`)<>\]]+/g)) {
        if (!allowed.has(match[0])) offenders.push(`${path}: ${match[0]}`)
      }
    }
    expect(offenders).toEqual([])
  })

  it('makes network requests only from the API client', () => {
    // Glob keys are relative to this file (src/api/).
    const allowedFiles = ['./client.ts', './config.ts']
    const offenders = appSources
      .filter(([path]) => !allowedFiles.includes(path))
      .filter(([, text]) => /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b|<link[^>]+href=["']?\/\//.test(text))
      .map(([path]) => path)
    expect(offenders).toEqual([])
  })
})
