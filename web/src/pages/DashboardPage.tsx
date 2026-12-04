// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useMemo, useState } from 'react'
import { loadInventory, type InventoryResult } from '../api/client'
import type { Asset } from '../api/types'
import { Icon } from '../components/Icon'
import { Select } from '../components/Select'
import { apiHost, config, formatDate, inAsset } from '../inventory/format'
import { AssetsSection, ComponentsSection, FindingsSection, Readiness } from '../inventory/sections'
import { ExportPanel } from '../inventory/ExportPanel'
import { useAdmin } from '../admin/useAdmin'

export function DashboardPage() {
  const [result, setResult] = useState<InventoryResult | null>(null)

  useEffect(() => {
    let cancelled = false
    void loadInventory(config).then((r) => {
      if (!cancelled) setResult(r)
    })
    return () => {
      cancelled = true
    }
  }, [])

  return (
    <div className="page">
      <header className="head">
        <div>
          <p className="kicker source">
            {result ? (
              <>
                <span className={result.source === 'api' ? 'led good' : 'led'} aria-hidden="true" />
                {result.source === 'api' ? `Live · ${apiHost}` : 'Sample data'}
              </>
            ) : (
              <>
                <span className="led busy" aria-hidden="true" />
                Connecting · {apiHost}
              </>
            )}
          </p>
          <h1>Crypto inventory</h1>
          <p className="lead">What your agents found, how exposed it is to quantum attacks, and what to migrate first.</p>
        </div>
      </header>
      {result ? (
        <Inventory result={result} />
      ) : (
        <div className="metrics" aria-busy="true" style={{ marginTop: '2rem' }}>
          {[0, 1, 2].map((i) => (
            <div key={i} className="panel metric">
              <span className="skeleton" style={{ width: '40%' }} />
              <span className="skeleton" style={{ width: '75%' }} />
              <span className="skeleton" style={{ width: '30%', height: '2rem' }} />
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

type Filter = { kind: 'asset' | 'env'; value: string }

function Inventory({ result }: { result: InventoryResult }) {
  const all = result.data
  const [filters, setFilters] = useState<Filter[]>([])
  const admin = useAdmin(config, result.source === 'mock')

  const environments = useMemo(() => [...new Set(all.assets.map((a) => a.environment).filter(Boolean))].sort(), [all.assets])

  const data = useMemo(() => {
    const assetIds = filters.filter((f) => f.kind === 'asset').map((f) => f.value)
    const envs = filters.filter((f) => f.kind === 'env').map((f) => f.value)
    const inScope = (a: Asset | undefined) =>
      !!a &&
      (envs.length === 0 || envs.includes(a.environment)) &&
      (assetIds.length === 0 || assetIds.some((id) => inAsset(a, id)))
    const byId = new Map(all.assets.map((a) => [a.id, a]))
    return {
      assets: all.assets.filter((a) => inScope(a)),
      components: all.components.filter((c) => inScope(byId.get(c.assetId))),
      findings: all.findings.filter((f) => inScope(byId.get(f.assetId))),
    }
  }, [all, filters])

  const lastScan = formatDate(
    data.assets
      .map((a) => a.lastScanAt)
      .filter((t): t is string => Boolean(t))
      .sort()
      .at(-1),
  )

  const label = (f: Filter) => (f.kind === 'asset' ? `Asset: ${all.assets.find((a) => a.id === f.value)?.name ?? f.value}` : `Environment: ${f.value}`)
  const has = (f: Filter) => filters.some((x) => x.kind === f.kind && x.value === f.value)
  const assetOptions = all.assets.filter((a) => !has({ kind: 'asset', value: a.id }))
  const envOptions = environments.filter((e) => !has({ kind: 'env', value: e }))

  return (
    <>
      {result.notice && (
        <p className="warn" role="status">
          {result.notice}
          {!config.mock && !result.locked && (
            <>
              {' '}
              Start it with <code>make ingest</code>, then refresh.
            </>
          )}
        </p>
      )}

      <div className="filters">
        <div className="chips">
          {filters.map((f) => (
            <span key={`${f.kind}:${f.value}`} className="tag">
              {label(f)}
              <button type="button" aria-label={`Remove ${label(f)}`} onClick={() => setFilters(filters.filter((x) => x !== f))}>
                <Icon name="cross" />
              </button>
            </span>
          ))}
          {(assetOptions.length > 0 || envOptions.length > 0) && (
            <Select
              className="compact"
              label="Add filter"
              placeholder="+ Add filter"
              value=""
              options={[
                ...assetOptions.map((a) => ({ value: `asset:${a.id}`, label: a.name, group: 'Asset' })),
                ...envOptions.map((e) => ({ value: `env:${e}`, label: e, group: 'Environment' })),
              ]}
              onChange={(v) => {
                const [kind, ...rest] = v.split(':')
                if (kind === 'asset' || kind === 'env') setFilters([...filters, { kind, value: rest.join(':') }])
              }}
            />
          )}
          {filters.length > 0 && (
            <button type="button" className="text-btn" onClick={() => setFilters([])}>
              Clear all
            </button>
          )}
        </div>
        <span className="mono">{lastScan ? `Last scan ${lastScan}` : 'No scans yet'}</span>
      </div>

      <Readiness n="01" components={data.components} findings={data.findings} />
      <AssetsSection n="02" assets={data.assets} components={data.components} findings={data.findings} />
      <ComponentsSection n="03" components={data.components} assets={all.assets} />
      <FindingsSection n="04" findings={data.findings} assets={all.assets} admin={admin} />

      <header className="sec" id="reports">
        <span className="ch-n">05</span>
        <h2>Reports</h2>
        <span className="sec-count">all assets</span>
      </header>
      <ExportPanel admin={admin} />
    </>
  )
}
