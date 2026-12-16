// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Triage rules shared by the findings view and its tests. Ingest enforces the
// same rules (store/triage.go); checking here only gives faster feedback.
import type { Finding, TriageChange, TriageStatus } from '../api/types'

// Labels are the i18n keys triage.<id>.
export const TRIAGE_STATUSES: readonly { id: TriageStatus; tone: '' | 'good' | 'warn' | 'bad' }[] = [
  { id: 'open', tone: 'bad' },
  { id: 'acknowledged', tone: 'warn' },
  { id: 'in_progress', tone: 'warn' },
  { id: 'resolved', tone: 'good' },
  { id: 'suppressed', tone: '' },
]

export const MAX_REASON = 2000
export const MAX_ASSIGNEE = 200

export function triageInfo(status: TriageStatus | undefined) {
  return TRIAGE_STATUSES.find((s) => s.id === status) ?? TRIAGE_STATUSES[0]!
}

export function statusOf(f: Pick<Finding, 'triage'>): TriageStatus {
  return f.triage?.status ?? 'open'
}

/** Resolved and suppressed need a reason, so the history says why. */
export function needsReason(status: TriageStatus): boolean {
  return status === 'resolved' || status === 'suppressed'
}

export type TriageProblem = { code: 'pick' } | { code: 'reason'; status: TriageStatus } | { code: 'reasonLong'; max: number } | { code: 'assigneeLong'; max: number }

/** Returns the problem with the change, or null when it can be sent. */
export function triageProblem(change: TriageChange): TriageProblem | null {
  if (!TRIAGE_STATUSES.some((s) => s.id === change.status)) return { code: 'pick' }
  const reason = change.reason.trim()
  if (needsReason(change.status) && !reason) return { code: 'reason', status: change.status }
  if ([...reason].length > MAX_REASON) return { code: 'reasonLong', max: MAX_REASON }
  if (change.assignee !== undefined && [...change.assignee.trim()].length > MAX_ASSIGNEE) return { code: 'assigneeLong', max: MAX_ASSIGNEE }
  return null
}

/** Findings still needing attention come first: open, then in-flight, then closed. */
export function triageRank(status: TriageStatus): number {
  return TRIAGE_STATUSES.findIndex((s) => s.id === status)
}
