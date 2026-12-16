// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { loadInventory, type InventoryResult } from '../api/client'
import { riskOf, riskRank } from '../api/risk'
import type { QuantumRisk } from '../api/types'
import { Icon } from '../components/Icon'
import { RiskPill } from '../components/Pills'
import { useI18n } from '../i18n'
import { apiHost, config, inAsset, noticeKey } from '../inventory/format'
import { AssetsSection, ComponentsSection, FindingsSection, Readiness } from '../inventory/sections'
import { ExportPanel } from '../inventory/ExportPanel'
import { useAdmin } from '../admin/useAdmin'

export function AssetPage() {
  const { t, term, date } = useI18n()
  const { id = '' } = useParams()
  const [result, setResult] = useState<InventoryResult | null>(null)
  const admin = useAdmin(config, result?.source === 'mock')

  useEffect(() => {
    let cancelled = false
    void loadInventory(config).then((r) => {
      if (!cancelled) setResult(r)
    })
    return () => {
      cancelled = true
    }
  }, [])

  // Findings are collapsed rows; open them all for printing and put them back afterwards.
  useEffect(() => {
    let opened: HTMLDetailsElement[] = []
    const before = () => {
      const closed = [...document.querySelectorAll<HTMLDetailsElement>('.asset-report details:not([open])')]
      for (const d of closed) d.open = true
      opened.push(...closed)
    }
    const after = () => {
      for (const d of opened) d.open = false
      opened = []
    }
    window.addEventListener('beforeprint', before)
    window.addEventListener('afterprint', after)
    return () => {
      window.removeEventListener('beforeprint', before)
      window.removeEventListener('afterprint', after)
    }
  }, [])

  const report = useMemo(() => {
    if (!result) return null
    const all = result.data
    const asset = all.assets.find((a) => a.id === id)
    if (!asset) return { asset: undefined } as const
    const byId = new Map(all.assets.map((a) => [a.id, a]))
    const scoped = all.assets.filter((a) => inAsset(a, id))
    const components = all.components.filter((c) => inAsset(byId.get(c.assetId), id))
    const findings = all.findings.filter((f) => inAsset(byId.get(f.assetId), id))
    const worst = [...scoped.map((a) => a.worstRisk), ...components.map(riskOf)]
      .filter((r): r is QuantumRisk => r !== undefined && riskRank(r) >= 0)
      .sort((a, b) => riskRank(a) - riskRank(b))[0]
    return {
      asset,
      parent: asset.parentId ? byId.get(asset.parentId) : undefined,
      apps: scoped.filter((a) => a.id !== id),
      scoped,
      components,
      findings,
      worst,
      all,
    } as const
  }, [result, id])

  if (!result || !report) {
    return (
      <div className="page" aria-busy="true">
        <span className="skeleton" style={{ width: '30%' }} />
        <span className="skeleton" style={{ width: '60%', height: '2rem' }} />
      </div>
    )
  }

  if (!report.asset) {
    return (
      <div className="page">
        <section className="lost">
          <span className="ch-n">404</span>
          <h1>{t('asset.notFound')}</h1>
          <p className="lead">{t('asset.notFoundLead')}</p>
          {result.notice && <p className="warn">{t(noticeKey(result.notice), { url: config.baseUrl })}</p>}
          <Link className="arrow-link" to="/">
            {t('common.back')} <Icon name="chevron" />
          </Link>
        </section>
      </div>
    )
  }

  const { asset, parent, apps, components, findings, worst, all } = report
  const lastScan = date(
    report.scoped
      .map((a) => a.lastScanAt)
      .filter((t): t is string => Boolean(t))
      .sort()
      .at(-1),
  )

  return (
    <div className="page asset-report">
      <nav className="crumbs" aria-label={t('asset.crumbs')}>
        <Link className="arrow-link back" to="/">
          <Icon name="back" /> {t('asset.inventory')}
        </Link>
      </nav>

      <header className="head">
        <div>
          <p className="kicker source">
            <span className={result.source === 'api' ? 'led good' : 'led'} aria-hidden="true" />
            {[term('kind', asset.kind), asset.environment, result.source === 'api' ? t('source.live', { host: apiHost }) : t('source.sample')].filter(Boolean).join(' · ')}
          </p>
          <h1>{asset.name}</h1>
          <p className="lead">
            {apps.length > 0 ? t(apps.length === 1 ? 'asset.leadApps.one' : 'asset.leadApps.other', { n: apps.length, kind: term('kind', asset.kind) }) : t('asset.lead')}
          </p>
        </div>
        <div className="head-actions">
          {worst && <RiskPill risk={worst} />}
          <button type="button" className="button ghost small" onClick={() => window.print()}>
            {t('asset.print')}
          </button>
        </div>
      </header>

      <dl className="cells facts">
        <div>
          <dt>{t('fact.kind')}</dt>
          <dd>{term('kind', asset.kind)}</dd>
        </div>
        <div>
          <dt>{t('fact.environment')}</dt>
          <dd>{asset.environment || t('common.none')}</dd>
        </div>
        <div>
          <dt>{t('fact.owner')}</dt>
          <dd>{asset.owner || t('common.none')}</dd>
        </div>
        <div>
          <dt>{t('fact.organisation')}</dt>
          <dd>{asset.organisation || t('common.none')}</dd>
        </div>
        <div>
          <dt>{t(parent ? 'fact.runsOn' : 'fact.lastScan')}</dt>
          <dd>
            {parent ? (
              <Link className="inline-link" to={`/assets/${encodeURIComponent(parent.id)}`}>
                {parent.name}
              </Link>
            ) : (
              lastScan ?? t('fact.never')
            )}
          </dd>
        </div>
        {parent && (
          <div>
            <dt>{t('fact.lastScan')}</dt>
            <dd>{lastScan ?? t('fact.never')}</dd>
          </div>
        )}
      </dl>

      {result.notice && <p className="warn">{t(noticeKey(result.notice), { url: config.baseUrl })}</p>}

      <Readiness n="01" components={components} findings={findings} />
      {apps.length > 0 && <AssetsSection n="02" title={t(asset.kind === 'host' ? 'asset.appsOnHost' : 'asset.related')} assets={apps} components={components} findings={findings} />}
      <ComponentsSection n={apps.length > 0 ? '03' : '02'} components={components} assets={all.assets} />
      <FindingsSection n={apps.length > 0 ? '04' : '03'} findings={findings} assets={all.assets} admin={admin} />

      <header className="sec" id="reports">
        <span className="ch-n">{apps.length > 0 ? '05' : '04'}</span>
        <h2>{t('reports.title')}</h2>
        <span className="sec-count">{t('reports.thisAsset')}</span>
      </header>
      <ExportPanel admin={admin} assetId={asset.id} assetName={asset.name} />

      <p className="mono report-foot">
        {t('asset.footer', { date: date(new Date().toISOString()) ?? '', source: result.source === 'api' ? apiHost : t('source.sampleInline') })}
      </p>
    </div>
  )
}
