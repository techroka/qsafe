// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useMemo, useState } from 'react'
import { loadInventory, type InventoryResult } from '../api/client'
import { readConfig } from '../api/config'
import { RISKS, SEVERITIES, riskInfo, riskOf, riskRank, severityRank } from '../api/risk'
import type { Asset, CryptoComponent, Finding, QuantumRisk, Severity } from '../api/types'
import { Icon } from '../components/Icon'
import { RiskPill, SeverityPill } from '../components/Pills'

const config = readConfig()
const apiHost = config.baseUrl.replace(/^[a-z]+:\/\//, '')
const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })

function formatDate(iso: string | undefined): string | null {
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

function humanise(v: string | undefined): string | undefined {
  if (!v) return undefined
  return PRIMITIVES[v] ?? v.replace(/-/g, ' ')
}

function countBy<T, K>(items: T[], key: (item: T) => K): Map<K, number> {
  const m = new Map<K, number>()
  for (const i of items) m.set(key(i), (m.get(key(i)) ?? 0) + 1)
  return m
}

function assetName(assets: Asset[], c: { assetId: string; assetName?: string }): string {
  return c.assetName || assets.find((a) => a.id === c.assetId)?.name || c.assetId
}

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

  const environments = useMemo(() => [...new Set(all.assets.map((a) => a.environment).filter(Boolean))].sort(), [all.assets])

  const data = useMemo(() => {
    const assetIds = filters.filter((f) => f.kind === 'asset').map((f) => f.value)
    const envs = filters.filter((f) => f.kind === 'env').map((f) => f.value)
    const inScope = (a: Asset | undefined) =>
      !!a &&
      (envs.length === 0 || envs.includes(a.environment)) &&
      (assetIds.length === 0 || assetIds.includes(a.id) || (a.parentId !== undefined && assetIds.includes(a.parentId)))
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
          {!config.mock && (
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
            <select
              className="add-filter"
              aria-label="Add filter"
              value=""
              onChange={(e) => {
                const [kind, ...rest] = e.target.value.split(':')
                if (kind === 'asset' || kind === 'env') setFilters([...filters, { kind, value: rest.join(':') }])
              }}
            >
              <option value="">+ Add filter</option>
              {assetOptions.length > 0 && (
                <optgroup label="Asset">
                  {assetOptions.map((a) => (
                    <option key={a.id} value={`asset:${a.id}`}>
                      {a.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {envOptions.length > 0 && (
                <optgroup label="Environment">
                  {envOptions.map((e) => (
                    <option key={e} value={`env:${e}`}>
                      {e}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
          )}
          {filters.length > 0 && (
            <button type="button" className="text-btn" onClick={() => setFilters([])}>
              Clear all
            </button>
          )}
        </div>
        <span className="mono">{lastScan ? `Last scan ${lastScan}` : 'No scans yet'}</span>
      </div>

      <Readiness components={data.components} findings={data.findings} />
      <AssetsSection assets={data.assets} components={data.components} findings={data.findings} />
      <ComponentsSection components={data.components} assets={all.assets} />
      <FindingsSection findings={data.findings} assets={all.assets} />
    </>
  )
}

function Split({ items }: { items: { key: string; n: number; label: string; attr: 'risk' | 'severity' }[] }) {
  const shown = items.filter((s) => s.n > 0)
  return (
    <div className="split" role="img" aria-label={shown.map((s) => `${s.label}: ${s.n}`).join(', ') || 'Nothing yet'}>
      {shown.map((s) => (
        <i key={s.key} {...{ [`data-${s.attr}`]: s.key }} style={{ flexGrow: s.n }} title={`${s.label}: ${s.n}`} />
      ))}
    </div>
  )
}

function Keys({ items }: { items: { key: string; n: number; label: string; attr: 'risk' | 'severity' }[] }) {
  return (
    <ul className="keys" role="list">
      {items
        .filter((s) => s.n > 0)
        .map((s) => (
          <li key={s.key} {...{ [`data-${s.attr}`]: s.key }}>
            {s.label} <span className="mono">{s.n}</span>
          </li>
        ))}
    </ul>
  )
}

function Readiness({ components, findings }: { components: CryptoComponent[]; findings: Finding[] }) {
  const byRisk = countBy(components, riskOf)
  const migrate = RISKS.filter((r) => r.migrate).reduce((n, r) => n + (byRisk.get(r.id) ?? 0), 0)
  const pct = components.length ? Math.round((migrate / components.length) * 100) : 0
  const byPrimitive = [...countBy(components, (c) => humanise(c.primitive ?? c.assetType) ?? 'other')].sort((a, b) => b[1] - a[1])
  const bySeverity = countBy(findings, (f) => f.severity)
  const max = Math.max(1, ...byPrimitive.map(([, n]) => n))

  const riskItems = RISKS.map((r) => ({ key: r.id, n: byRisk.get(r.id) ?? 0, label: r.short, attr: 'risk' as const }))
  const severityItems = SEVERITIES.map((s) => ({ key: s, n: bySeverity.get(s) ?? 0, label: s, attr: 'severity' as const }))

  return (
    <>
      <header className="sec">
        <span className="ch-n">01</span>
        <h2>Readiness</h2>
        <span className="sec-count">how exposed your systems are</span>
      </header>
      <div className="metrics">
        <section className="panel metric" aria-labelledby="m-exposure">
          <p className="kicker" id="m-exposure">
            Migration exposure
          </p>
          <p className="note">Components broken or weakened by a quantum computer, or not yet recognised.</p>
          <div className="metric-body">
            <p className="figure">
              {pct}%
              <span className="mono">
                {migrate} of {components.length}
              </span>
            </p>
            <Split items={riskItems} />
            <Keys items={riskItems} />
          </div>
        </section>
        <section className="panel metric" aria-labelledby="m-components">
          <p className="kicker" id="m-components">
            Components
          </p>
          <p className="note">Unique algorithms, protocols and keys found.</p>
          <div className="metric-body">
            <div className="figure-row">
              <p className="figure">{components.length}</p>
              <div className="minibars" role="img" aria-label={byPrimitive.map(([l, n]) => `${l}: ${n}`).join(', ')}>
                {byPrimitive.slice(0, 10).map(([l, n]) => (
                  <i key={l} style={{ height: `${Math.max(8, (n / max) * 100)}%` }} title={`${l}: ${n}`} />
                ))}
              </div>
            </div>
            <p className="mono">{byPrimitive[0] ? `Most common: ${byPrimitive[0][0]}` : 'Nothing scanned yet'}</p>
          </div>
        </section>
        <section className="panel metric" aria-labelledby="m-findings">
          <p className="kicker" id="m-findings">
            Findings
          </p>
          <p className="note">Raw observations that need a decision.</p>
          <div className="metric-body">
            <p className="figure">{findings.length}</p>
            <Split items={severityItems} />
            <Keys items={severityItems} />
          </div>
        </section>
      </div>
    </>
  )
}

function AssetsSection({ assets, components, findings }: { assets: Asset[]; components: CryptoComponent[]; findings: Finding[] }) {
  const rows = useMemo(
    () =>
      assets
        .map((a) => {
          const own = components.filter((c) => c.assetId === a.id)
          const risks = countBy(own, riskOf)
          const worst = a.worstRisk ?? [...risks.keys()].sort((x, y) => riskRank(x) - riskRank(y))[0]
          const parent = a.parentId ? assets.find((p) => p.id === a.parentId)?.name : undefined
          return {
            asset: a,
            own,
            risks,
            worst,
            parent,
            count: own.length || a.componentCount || 0,
            migrate: own.filter((c) => riskInfo(riskOf(c)).migrate).length,
            findings: findings.filter((f) => f.assetId === a.id).length,
          }
        })
        .sort((x, y) => (x.worst ? riskRank(x.worst) : 99) - (y.worst ? riskRank(y.worst) : 99) || y.count - x.count),
    [assets, components, findings],
  )

  return (
    <>
      <header className="sec">
        <span className="ch-n">02</span>
        <h2>Assets</h2>
        <span className="sec-count">{rows.length}</span>
      </header>
      {rows.length === 0 ? (
        <p className="empty">
          No assets yet. Run <code>qsafe agent scan</code> on a host to add one.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Asset</th>
                <th scope="col">Worst risk</th>
                <th scope="col" className="num">
                  Components
                </th>
                <th scope="col" className="num">
                  To migrate
                </th>
                <th scope="col" className="num">
                  Findings
                </th>
                <th scope="col" className="mix">
                  Risk mix
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.asset.id}>
                  <td>
                    <span className="name-cell">
                      <span className="led" data-risk={r.worst} aria-hidden="true" />
                      <span>
                        <span className="strong">{r.asset.name}</span>
                        <span className="sub">
                          {[r.asset.kind, r.asset.environment, r.parent && `on ${r.parent}`, formatDate(r.asset.lastScanAt)].filter(Boolean).join(' · ')}
                        </span>
                      </span>
                    </span>
                  </td>
                  <td>{r.worst ? <RiskPill risk={r.worst} /> : <span className="pill">no components</span>}</td>
                  <td className="num">{r.count}</td>
                  <td className="num">{r.migrate}</td>
                  <td className="num">{r.findings}</td>
                  <td className="mix">
                    {r.own.length > 0 ? (
                      <Split items={RISKS.map((k) => ({ key: k.id, n: r.risks.get(k.id) ?? 0, label: k.short, attr: 'risk' as const }))} />
                    ) : (
                      <span className="mono">–</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function ComponentsSection({ components, assets }: { components: CryptoComponent[]; assets: Asset[] }) {
  const [filter, setFilter] = useState<QuantumRisk | 'all' | 'migrate'>('all')
  const [query, setQuery] = useState('')
  const byRisk = countBy(components, riskOf)
  const migrate = components.filter((c) => riskInfo(riskOf(c)).migrate).length

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return components
      .filter((c) => {
        const risk = riskOf(c)
        if (filter === 'migrate' && !riskInfo(risk).migrate) return false
        if (filter !== 'all' && filter !== 'migrate' && risk !== filter) return false
        if (!q) return true
        return [c.name, c.algorithm, assetName(assets, c), c.assetType ?? '', c.primitive ?? ''].some((v) => v.toLowerCase().includes(q))
      })
      .sort((a, b) => riskRank(riskOf(a)) - riskRank(riskOf(b)) || a.name.localeCompare(b.name))
  }, [components, assets, filter, query])

  return (
    <>
      <header className="sec" id="components">
        <span className="ch-n">03</span>
        <h2>Crypto components</h2>
        <span className="sec-count">{components.length}</span>
        <div className="sec-actions">
          <select aria-label="Filter by quantum risk" value={filter} onChange={(e) => setFilter(e.target.value as typeof filter)}>
            <option value="all">All risks · {components.length}</option>
            <option value="migrate">To migrate · {migrate}</option>
            {RISKS.filter((r) => (byRisk.get(r.id) ?? 0) > 0).map((r) => (
              <option key={r.id} value={r.id}>
                {r.label} · {byRisk.get(r.id)}
              </option>
            ))}
          </select>
          <label className="search">
            <span className="sr">Search components</span>
            <Icon name="search" />
            <input type="search" placeholder="Search" value={query} onChange={(e) => setQuery(e.target.value)} />
          </label>
        </div>
      </header>
      {rows.length === 0 ? (
        <p className="empty">{components.length === 0 ? 'No components yet.' : 'Nothing matches this filter. Clear the search or pick another risk.'}</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Component</th>
                <th scope="col">Type</th>
                <th scope="col">Asset</th>
                <th scope="col" className="num">
                  Seen
                </th>
                <th scope="col">Quantum risk</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id}>
                  <td>
                    <span className="name-cell">
                      <span className="led" data-risk={riskOf(c)} aria-hidden="true" />
                      <span>
                        <span className="strong">{c.name}</span>
                        {c.algorithm && c.algorithm !== c.name && <span className="sub">{c.algorithm}</span>}
                      </span>
                    </span>
                  </td>
                  <td>
                    {humanise(c.assetType ?? c.componentType) ?? '–'}
                    {c.primitive && <span className="sub">{humanise(c.primitive)}</span>}
                  </td>
                  <td className="nowrap">{assetName(assets, c)}</td>
                  <td className="num" title={c.occurrences?.map((o) => (o.line ? `${o.location}:${o.line}` : o.location)).join('\n')}>
                    {c.occurrences ? c.occurrences.length : '–'}
                  </td>
                  <td className="nowrap">
                    <RiskPill risk={riskOf(c)} /> {c.classicalStatus && <span className="pill">classically {c.classicalStatus}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="mono table-note" role="status">
        Showing {rows.length} of {components.length}
      </p>
    </>
  )
}

function FindingsSection({ findings, assets }: { findings: Finding[]; assets: Asset[] }) {
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const counts = countBy(findings, (f) => f.severity)
  const rows = useMemo(
    () => findings.filter((f) => severity === 'all' || f.severity === severity).sort((a, b) => severityRank(a.severity) - severityRank(b.severity)),
    [findings, severity],
  )

  return (
    <>
      <header className="sec">
        <span className="ch-n">04</span>
        <h2>Findings</h2>
        <span className="sec-count">{findings.length}</span>
        <div className="sec-actions">
          <select aria-label="Filter by severity" value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)}>
            <option value="all">All severities · {findings.length}</option>
            {SEVERITIES.filter((s) => (counts.get(s) ?? 0) > 0).map((s) => (
              <option key={s} value={s}>
                {s} · {counts.get(s)}
              </option>
            ))}
          </select>
        </div>
      </header>
      {rows.length === 0 ? (
        <p className="empty">No findings. Scan a host with qsafe agent scan to collect some.</p>
      ) : (
        <div className="rows">
          {rows.map((f) => (
            <details key={f.id} className="row">
              <summary>
                <SeverityPill severity={f.severity} />
                <span className="row-text">
                  <b>{f.title}</b>
                  <i>{[assetName(assets, f), f.path].filter(Boolean).join(' · ')}</i>
                </span>
                <Icon name="down" />
              </summary>
              <div className="row-body">
                <dl className="cells">
                  <div>
                    <dt>Asset</dt>
                    <dd>{assetName(assets, f)}</dd>
                  </div>
                  {f.path && (
                    <div>
                      <dt>Path</dt>
                      <dd>{f.path}</dd>
                    </div>
                  )}
                  {f.collector && (
                    <div>
                      <dt>Collector</dt>
                      <dd>{f.collector}</dd>
                    </div>
                  )}
                  {f.quantumRisk && (
                    <div>
                      <dt>Quantum risk</dt>
                      <dd>{riskInfo(f.quantumRisk).label}</dd>
                    </div>
                  )}
                </dl>
                {f.riskReason && <p>{f.riskReason}</p>}
                {f.recommendation && (
                  <p className="lead">
                    <strong>Next step:</strong> {f.recommendation}
                  </p>
                )}
              </div>
            </details>
          ))}
        </div>
      )}
    </>
  )
}
