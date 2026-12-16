// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, downloadCbom, downloadExport, filenameFromDisposition, listTriageHistory, updateTriage } from './client'
import { safeCell, toCsv } from './csv'
import { mockTriageHistory, mockTriageOf, resetMockTriage } from './mock'

const live = { baseUrl: 'http://api.test', mock: false }

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

afterEach(() => resetMockTriage())

describe('triage client', () => {
  it('PATCHes the change with the admin token and the self-asserted actor', async () => {
    const triage = { status: 'suppressed', reason: 'accepted', assignee: 'ops', updatedBy: 'admin-token' }
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse(triage))
    const got = await updateTriage({ ...live, fetchImpl }, 'tok-123', 'f/1', { status: 'suppressed', reason: 'accepted', assignee: 'ops' }, ' alice ')
    expect(got).toEqual(triage)
    const [url, init] = fetchImpl.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('http://api.test/v1/findings/f%2F1/triage')
    expect(init.method).toBe('PATCH')
    const headers = init.headers as Record<string, string>
    expect(headers.Authorization).toBe('Bearer tok-123')
    expect(headers['X-QSafe-Actor']).toBe('alice')
    expect(JSON.parse(String(init.body))).toEqual({ status: 'suppressed', reason: 'accepted', assignee: 'ops' })
  })

  it('omits the actor header when no name is given and surfaces validation errors', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ error: 'a reason is required to mark a finding resolved' }, 400))
    const err = await updateTriage({ ...live, fetchImpl }, 't', 'f1', { status: 'resolved', reason: '' }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(400)
    expect((err as ApiError).message).toMatch(/reason is required/)
    expect((fetchImpl.mock.calls[0] as [string, RequestInit])[1].headers).not.toHaveProperty('X-QSafe-Actor')
  })

  it('reads the history without a token', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ items: [{ id: 'e1', at: '2026-12-04T00:00:00Z', actor: 'cli', fromStatus: 'open', toStatus: 'acknowledged' }] }))
    const got = await listTriageHistory({ ...live, fetchImpl }, 'f1')
    expect(got).toHaveLength(1)
    const [url, init] = fetchImpl.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('http://api.test/v1/findings/f1/history')
    expect(init.headers).not.toHaveProperty('Authorization')
  })

  it('keeps mock-mode changes in memory, with history, and never fetches', async () => {
    const fetchImpl = vi.fn()
    const mock = { ...live, mock: true, fetchImpl }
    const before = mockTriageHistory('f1').length
    const t = await updateTriage(mock, 'any', 'f1', { status: 'acknowledged', reason: '', assignee: 'net-team' }, 'sam')
    expect(t.status).toBe('acknowledged')
    expect(mockTriageOf('f1')?.assignee).toBe('net-team')
    const history = await listTriageHistory(mock, 'f1')
    expect(history).toHaveLength(before + 1)
    expect(history[0]).toMatchObject({ fromStatus: 'open', toStatus: 'acknowledged', toAssignee: 'net-team', claimedActor: 'sam', actor: 'admin-token' })
    expect(fetchImpl).not.toHaveBeenCalled()
  })
})

describe('downloads', () => {
  it('sends the token in a header (never the URL) and reads the filename', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(
      new Response('finding_id\r\n', { status: 200, headers: { 'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="qsafe-findings-20261204T101500Z.csv"' } }),
    )
    const file = await downloadExport({ ...live, fetchImpl }, 'tok-123', 'findings', 'csv', 'a 1')
    expect(file.filename).toBe('qsafe-findings-20261204T101500Z.csv')
    expect(await file.blob.text()).toBe('finding_id\r\n')
    const [url, init] = fetchImpl.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('http://api.test/v1/export/findings?format=csv&asset_id=a+1')
    expect(url).not.toContain('tok-123')
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok-123')
  })

  it('requests the latest CBOM of an asset and reports errors', async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse({ error: 'missing or wrong admin token' }, 401))
    const err = await downloadCbom({ ...live, fetchImpl }, 'bad', 'a/1').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(401)
    expect(String(fetchImpl.mock.calls[0]?.[0])).toBe('http://api.test/v1/assets/a%2F1/cbom')
  })

  it('builds sample exports locally in mock mode', async () => {
    const fetchImpl = vi.fn()
    const mock = { ...live, mock: true, fetchImpl }
    const csv = await downloadExport(mock, '', 'findings', 'csv')
    expect(csv.filename).toMatch(/^qsafe-findings-\d{8}T\d{6}Z\.csv$/)
    expect((await csv.blob.text()).split('\r\n')[0]).toContain('triage_status')
    const json = JSON.parse(await (await downloadExport(mock, '', 'inventory', 'json', 'a1')).blob.text())
    expect(json.kind).toBe('inventory')
    expect(json.items.every((c: { assetId: string }) => c.assetId === 'a1')).toBe(true)
    const cbom = JSON.parse(await (await downloadCbom(mock, '', 'a1')).blob.text())
    expect(cbom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6' })
    expect(fetchImpl).not.toHaveBeenCalled()
  })

  it('sanitises Content-Disposition filenames', () => {
    expect(filenameFromDisposition('attachment; filename="../../etc/passwd"', 'x')).toBe('....etcpasswd')
    expect(filenameFromDisposition(null, 'fallback.csv')).toBe('fallback.csv')
    expect(filenameFromDisposition('attachment', 'fallback.csv')).toBe('fallback.csv')
  })
})

describe('csv', () => {
  it('neutralises formulas like ingest does', () => {
    for (const v of ['=1+1', '+1', '-1', '@SUM(A1)', '\tx', '\rx']) expect(safeCell(v)).toBe(`'${v}`)
    expect(safeCell('a=b')).toBe('a=b')
  })

  it('quotes commas, quotes and newlines', () => {
    expect(toCsv(['a', 'b'], [['x,y', 'say "hi"\nthere'], ['=cmd', '']])).toBe('a,b\r\n"x,y","say ""hi""\nthere"\r\n\'=cmd,\r\n')
  })
})
