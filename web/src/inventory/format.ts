// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { readConfig } from '../api/config'
import type { Asset } from '../api/types'

export const config = readConfig()
export const apiHost = config.baseUrl.replace(/^[a-z]+:\/\//, '')
const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })

export function formatDate(iso: string | undefined): string | null {
  if (!iso) return null
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? null : dateFmt.format(d)
}

const PRIMITIVES: Record<string, string> = {
  'key-agree': 'key agreement',
  kem: 'KEM',
  pke: 'public-key encryption',
  ae: 'authenticated encryption',
  mac: 'MAC',
  kdf: 'KDF',
  'block-cipher': 'block cipher',
  'related-crypto-material': 'key material',
}

export function humanise(v: string | undefined): string | undefined {
  if (!v) return undefined
  return PRIMITIVES[v] ?? v.replace(/-/g, ' ')
}

export function countBy<T, K>(items: T[], key: (item: T) => K): Map<K, number> {
  const m = new Map<K, number>()
  for (const i of items) m.set(key(i), (m.get(key(i)) ?? 0) + 1)
  return m
}

export function assetName(assets: Asset[], c: { assetId: string; assetName?: string }): string {
  return c.assetName || assets.find((a) => a.id === c.assetId)?.name || c.assetId
}

/** True when an asset is the given one or runs on it, so a host's report includes its applications. */
export function inAsset(asset: Asset | undefined, id: string): boolean {
  return !!asset && (asset.id === id || asset.parentId === id)
}
