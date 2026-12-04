// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Triage rules shared by the findings view and its tests. Ingest enforces the
// same rules (store/triage.go); checking here only gives faster feedback.
import type { Finding, TriageChange, TriageStatus } from '../api/types'

export const TRIAGE_STATUSES: readonly { id: TriageStatus; label: string; tone: '' | 'good' | 'warn' | 'bad' }[] = [
  { id: 'open', label: 'Open', tone: 'bad' },
  { id: 'acknowledged', label: 'Acknowledged', tone: 'warn' },
  { id: 'in_progress', label: 'In progress', tone: 'warn' },
  { id: 'resolved', label: 'Resolved', tone: 'good' },
  { id: 'suppressed', label: 'Suppressed', tone: '' },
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

/** Returns a plain-language problem with the change, or null when it can be sent. */
export function triageProblem(change: TriageChange): string | null {
  if (!TRIAGE_STATUSES.some((s) => s.id === change.status)) return 'Pick a status.'
  const reason = change.reason.trim()
  if (needsReason(change.status) && !reason) return `Add a reason to mark this ${triageInfo(change.status).label.toLowerCase()}.`
  if ([...reason].length > MAX_REASON) return `Keep the reason under ${MAX_REASON} characters.`
  if (change.assignee !== undefined && [...change.assignee.trim()].length > MAX_ASSIGNEE) return `Keep the assignee under ${MAX_ASSIGNEE} characters.`
  return null
}

/** Findings still needing attention come first: open, then in-flight, then closed. */
export function triageRank(status: TriageStatus): number {
  return TRIAGE_STATUSES.findIndex((s) => s.id === status)
}
