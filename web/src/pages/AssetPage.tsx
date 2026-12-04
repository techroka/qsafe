// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { loadInventory, type InventoryResult } from '../api/client'
import { riskOf, riskRank } from '../api/risk'
import { Icon } from '../components/Icon'
import { RiskPill } from '../components/Pills'
import { apiHost, config, formatDate, inAsset } from '../inventory/format'
import { AssetsSection, ComponentsSection, FindingsSection, Readiness } from '../inventory/sections'
import { ExportPanel } from '../inventory/ExportPanel'
import { useAdmin } from '../admin/useAdmin'

export function AssetPage() {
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
    const worst = components.map(riskOf).sort((a, b) => riskRank(a) - riskRank(b))[0]
    return {
      asset,
      parent: asset.parentId ? byId.get(asset.parentId) : undefined,
      apps: scoped.filter((a) => a.id !== id),
      scoped,
      components,
      findings,
      worst: asset.worstRisk ?? worst,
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
          <h1>No asset with that id.</h1>
          <p className="lead">It may have been removed, or this link came from another ingest.</p>
          <Link className="arrow-link" to="/">
            Back to the inventory <Icon name="chevron" />
          </Link>
        </section>
      </div>
    )
  }

  const { asset, parent, apps, components, findings, worst, all } = report
  const lastScan = formatDate(
    report.scoped
      .map((a) => a.lastScanAt)
      .filter((t): t is string => Boolean(t))
      .sort()
      .at(-1),
  )

  return (
    <div className="page asset-report">
      <nav className="crumbs" aria-label="Breadcrumb">
        <Link className="arrow-link back" to="/">
          <Icon name="back" /> Inventory
        </Link>
      </nav>

      <header className="head">
        <div>
          <p className="kicker source">
            <span className={result.source === 'api' ? 'led good' : 'led'} aria-hidden="true" />
            {[asset.kind, asset.environment, result.source === 'api' ? `Live · ${apiHost}` : 'Sample data'].filter(Boolean).join(' · ')}
          </p>
          <h1>{asset.name}</h1>
          <p className="lead">
            Quantum-readiness report{apps.length > 0 ? `, including ${apps.length} ${apps.length === 1 ? 'application' : 'applications'} on this ${asset.kind}` : ''}.
          </p>
        </div>
        <div className="head-actions">
          {worst && <RiskPill risk={worst} />}
          <button type="button" className="button ghost small" onClick={() => window.print()}>
            Print or save as PDF
          </button>
        </div>
      </header>

      <dl className="cells facts">
        <div>
          <dt>Kind</dt>
          <dd>{asset.kind}</dd>
        </div>
        <div>
          <dt>Environment</dt>
          <dd>{asset.environment || '–'}</dd>
        </div>
        <div>
          <dt>Owner</dt>
          <dd>{asset.owner || '–'}</dd>
        </div>
        <div>
          <dt>Organisation</dt>
          <dd>{asset.organisation || '–'}</dd>
        </div>
        <div>
          <dt>{parent ? 'Runs on' : 'Last scan'}</dt>
          <dd>
            {parent ? (
              <Link className="inline-link" to={`/assets/${encodeURIComponent(parent.id)}`}>
                {parent.name}
              </Link>
            ) : (
              lastScan ?? 'Never'
            )}
          </dd>
        </div>
        {parent && (
          <div>
            <dt>Last scan</dt>
            <dd>{lastScan ?? 'Never'}</dd>
          </div>
        )}
      </dl>

      {result.notice && <p className="warn">{result.notice}</p>}

      <Readiness n="01" components={components} findings={findings} />
      {apps.length > 0 && <AssetsSection n="02" title={asset.kind === 'host' ? 'Applications on this host' : 'Related assets'} assets={apps} components={components} findings={findings} />}
      <ComponentsSection n={apps.length > 0 ? '03' : '02'} components={components} assets={all.assets} />
      <FindingsSection n={apps.length > 0 ? '04' : '03'} findings={findings} assets={all.assets} admin={admin} />

      <header className="sec" id="reports">
        <span className="ch-n">{apps.length > 0 ? '05' : '04'}</span>
        <h2>Reports</h2>
        <span className="sec-count">this asset</span>
      </header>
      <ExportPanel admin={admin} assetId={asset.id} assetName={asset.name} />

      <p className="mono report-foot">
        Generated {formatDate(new Date().toISOString())} from {result.source === 'api' ? apiHost : 'sample data'}. QSafe is a self-assessment aid, not an
        official NACSA form, submission or certification.
      </p>
    </div>
  )
}
