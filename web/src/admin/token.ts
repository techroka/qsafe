// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// The ingest admin token (QSAFE_ADMIN_TOKEN) lives only in this tab's
// sessionStorage, never in localStorage. Shared by the agents page, triage
// and downloads, so unlocking once covers all of them in this tab.
const TOKEN_KEY = 'qsafe.adminToken'
const ACTOR_KEY = 'qsafe.actor'

function read(key: string): string {
  try {
    return sessionStorage.getItem(key) ?? ''
  } catch {
    return ''
  }
}

function write(key: string, value: string) {
  try {
    if (value) sessionStorage.setItem(key, value)
    else sessionStorage.removeItem(key)
  } catch {
    // Storage blocked: the value still works until the page reloads.
  }
}

export const loadToken = () => read(TOKEN_KEY)
export const saveToken = (token: string) => write(TOKEN_KEY, token)

/** Optional self-asserted name sent as X-QSafe-Actor with triage changes. Not authenticated. */
export const loadActor = () => read(ACTOR_KEY)
export const saveActor = (actor: string) => write(ACTOR_KEY, actor.trim())
