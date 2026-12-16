// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import type { Download } from '../api/types'

/** Saves a fetched file through a short-lived object URL (the data never leaves the browser). */
export function saveDownload({ blob, filename }: Download) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.rel = 'noopener'
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}
