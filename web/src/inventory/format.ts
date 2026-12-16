// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { InventoryNotice } from '../api/client'
import { readConfig } from '../api/config'
import type { Asset } from '../api/types'
import type { Key } from '../i18n'

export const config = readConfig()
export const apiHost = config.baseUrl.replace(/^[a-z]+:\/\//, '')

/** Dictionary key for why sample data is shown; takes {url}. */
const NOTICE_KEYS: Record<InventoryNotice, Key> = {
  'mock-mode': 'notice.mock',
  unreachable: 'notice.unreachable',
  'token-needed': 'notice.tokenNeeded',
  'token-rejected': 'notice.tokenRejected',
}

export const noticeKey = (notice: InventoryNotice): Key => NOTICE_KEYS[notice]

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
