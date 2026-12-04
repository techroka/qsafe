// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState } from 'react'
import { downloadCbom, downloadExport } from '../api/client'
import type { Download, ExportFormat, ExportKind } from '../api/types'
import { saveDownload } from '../admin/download'
import type { Admin } from '../admin/useAdmin'

/** Download buttons for exports (and an asset's CBOM). Exports carry decrypted data, so they need the admin token. */
export function ExportPanel({ admin, assetId, assetName }: { admin: Admin; assetId?: string; assetName?: string }) {
  const [busy, setBusy] = useState<string | null>(null)

  const get = async (key: string, work: () => Promise<Download>) => {
    setBusy(key)
    const file = await admin.run(work, undefined, 'export')
    setBusy(null)
    if (file) {
      saveDownload(file)
      admin.setNotice({ tone: 'good', text: `Downloaded ${file.filename}.`, where: 'export' })
    }
  }

  const exportButton = (what: ExportKind, format: ExportFormat, label: string) => {
    const key = `${what}.${format}`
    return (
      <button
        key={key}
        type="button"
        className="button ghost small"
        disabled={!admin.unlocked || busy !== null}
        onClick={() => void get(key, () => downloadExport(admin.config, admin.token, what, format, assetId))}
      >
        {busy === key ? 'Preparing…' : label}
      </button>
    )
  }

  return (
    <>
      <div aria-live="polite" className="agent-notice">
        {admin.notice?.where === 'export' && <p className={`toast ${admin.notice.tone}`}>{admin.notice.text}</p>}
      </div>
      <div className="panel exports">
        <div className="export-group">
          <p className="kicker">Findings</p>
          <p className="note">Every finding{assetName ? ` on ${assetName}` : ''} with its triage status, reason and assignee.</p>
          <div className="export-buttons">
            {exportButton('findings', 'csv', 'Findings CSV')}
            {exportButton('findings', 'json', 'Findings JSON')}
          </div>
        </div>
        <div className="export-group">
          <p className="kicker">Inventory</p>
          <p className="note">Crypto components{assetName ? ` on ${assetName}` : ''} with risk class and where they were seen.</p>
          <div className="export-buttons">
            {exportButton('inventory', 'csv', 'Inventory CSV')}
            {exportButton('inventory', 'json', 'Inventory JSON')}
          </div>
        </div>
        {assetId && (
          <div className="export-group">
            <p className="kicker">CBOM</p>
            <p className="note">CycloneDX 1.6 document from the latest scan of this asset.</p>
            <div className="export-buttons">
              <button
                type="button"
                className="button ghost small"
                disabled={!admin.unlocked || busy !== null}
                onClick={() => void get('cbom', () => downloadCbom(admin.config, admin.token, assetId))}
              >
                {busy === 'cbom' ? 'Preparing…' : 'Download CBOM'}
              </button>
            </div>
          </div>
        )}
        <p className="note export-foot">
          {admin.unlocked ? 'Files contain decrypted paths and evidence. Store and share them as sensitive.' : 'Unlock admin access to download. Files contain decrypted paths and evidence.'}
        </p>
      </div>
    </>
  )
}
