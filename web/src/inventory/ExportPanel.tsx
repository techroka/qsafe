// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState } from 'react'
import { downloadCbom, downloadExport } from '../api/client'
import type { Download, ExportFormat, ExportKind } from '../api/types'
import { saveDownload } from '../admin/download'
import type { Admin } from '../admin/useAdmin'
import { useI18n, type Key } from '../i18n'

/** Download buttons for exports (and an asset's CBOM). Exports carry decrypted data, so they need the admin token. */
export function ExportPanel({ admin, assetId, assetName }: { admin: Admin; assetId?: string; assetName?: string }) {
  const { t } = useI18n()
  const [busy, setBusy] = useState<string | null>(null)

  const get = async (key: string, work: () => Promise<Download>) => {
    setBusy(key)
    const file = await admin.run(work, undefined, 'export')
    setBusy(null)
    if (file) {
      saveDownload(file)
      admin.setNotice({ tone: 'good', text: t('export.downloaded', { file: file.filename }), where: 'export' })
    }
  }

  const exportButton = (what: ExportKind, format: ExportFormat, label: Key) => {
    const key = `${what}.${format}`
    return (
      <button
        key={key}
        type="button"
        className="button ghost small"
        disabled={!admin.unlocked || busy !== null}
        onClick={() => void get(key, () => downloadExport(admin.config, admin.token, what, format, assetId))}
      >
        {busy === key ? t('export.preparing') : t(label)}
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
          <p className="kicker">{t('find.title')}</p>
          <p className="note">{assetName ? t('export.findingsNoteOn', { name: assetName }) : t('export.findingsNote')}</p>
          <div className="export-buttons">
            {exportButton('findings', 'csv', 'export.findingsCsv')}
            {exportButton('findings', 'json', 'export.findingsJson')}
          </div>
        </div>
        <div className="export-group">
          <p className="kicker">{t('export.inventory')}</p>
          <p className="note">{assetName ? t('export.inventoryNoteOn', { name: assetName }) : t('export.inventoryNote')}</p>
          <div className="export-buttons">
            {exportButton('inventory', 'csv', 'export.inventoryCsv')}
            {exportButton('inventory', 'json', 'export.inventoryJson')}
          </div>
        </div>
        {assetId && (
          <div className="export-group">
            <p className="kicker">CBOM</p>
            <p className="note">{t('export.cbomNote')}</p>
            <div className="export-buttons">
              <button
                type="button"
                className="button ghost small"
                disabled={!admin.unlocked || busy !== null}
                onClick={() => void get('cbom', () => downloadCbom(admin.config, admin.token, assetId))}
              >
                {busy === 'cbom' ? t('export.preparing') : t('export.cbomDownload')}
              </button>
            </div>
          </div>
        )}
        <p className="note export-foot">{t(admin.unlocked ? 'export.sensitive' : 'export.locked')}</p>
      </div>
    </>
  )
}
