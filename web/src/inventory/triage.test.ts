// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { describe, expect, it } from 'vitest'
import { needsReason, statusOf, triageInfo, triageProblem, triageRank } from './triage'

describe('triage rules', () => {
  it('requires a reason for resolved and suppressed only', () => {
    expect(needsReason('resolved')).toBe(true)
    expect(needsReason('suppressed')).toBe(true)
    expect(needsReason('acknowledged')).toBe(false)
    expect(triageProblem({ status: 'suppressed', reason: '   ' })).toEqual({ code: 'reason', status: 'suppressed' })
    expect(triageProblem({ status: 'resolved', reason: 'patched' })).toBeNull()
    expect(triageProblem({ status: 'in_progress', reason: '' })).toBeNull()
  })

  it('rejects unknown statuses and overlong text', () => {
    expect(triageProblem({ status: 'gone' as never, reason: '' })).toEqual({ code: 'pick' })
    expect(triageProblem({ status: 'open', reason: 'x'.repeat(2001) })).toEqual({ code: 'reasonLong', max: 2000 })
    expect(triageProblem({ status: 'open', reason: '', assignee: 'y'.repeat(201) })).toEqual({ code: 'assigneeLong', max: 200 })
  })

  it('treats findings from older ingest versions as open and orders open first', () => {
    expect(statusOf({})).toBe('open')
    expect(triageInfo(undefined).id).toBe('open')
    expect(triageRank('open')).toBeLessThan(triageRank('in_progress'))
    expect(triageRank('in_progress')).toBeLessThan(triageRank('suppressed'))
  })
})
