// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Inventory sections shared by the dashboard and the asset report.
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { RISKS, SEVERITIES, riskInfo, riskOf, riskRank, severityRank } from '../api/risk'
import type { Asset, CryptoComponent, Finding, QuantumRisk, Severity, Triage, TriageStatus } from '../api/types'
import { AdminAccess } from '../admin/AdminAccess'
import type { Admin } from '../admin/useAdmin'
import { Icon } from '../components/Icon'
import { RiskPill, SeverityPill } from '../components/Pills'
import { Select } from '../components/Select'
import { useI18n } from '../i18n'
import { assetName, countBy } from './format'
import { TRIAGE_STATUSES, statusOf, triageInfo, triageRank } from './triage'
import { TriagePanel } from './TriagePanel'

export function Split({ items }: { items: { key: string; n: number; label: string; attr: 'risk' | 'severity' }[] }) {
  const { t } = useI18n()
  const shown = items.filter((s) => s.n > 0)
  return (
    <div className="split" role="img" aria-label={shown.map((s) => `${s.label}: ${s.n}`).join(', ') || t('split.empty')}>
      {shown.map((s) => (
        <i key={s.key} {...{ [`data-${s.attr}`]: s.key }} style={{ flexGrow: s.n }} title={`${s.label}: ${s.n}`} />
      ))}
    </div>
  )
}

export function Keys({ items }: { items: { key: string; n: number; label: string; attr: 'risk' | 'severity' }[] }) {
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

export function Readiness({ n, components, findings }: { n: string; components: CryptoComponent[]; findings: Finding[] }) {
  const { t, term } = useI18n()
  const byRisk = countBy(components, riskOf)
  const migrate = RISKS.filter((r) => r.migrate).reduce((n, r) => n + (byRisk.get(r.id) ?? 0), 0)
  const pct = components.length ? Math.round((migrate / components.length) * 100) : 0
  const byPrimitive = [...countBy(components, (c) => term('prim', c.primitive ?? c.assetType ?? 'other'))].sort((a, b) => b[1] - a[1])
  const bySeverity = countBy(findings, (f) => f.severity)
  const max = Math.max(1, ...byPrimitive.map(([, n]) => n))

  const riskItems = RISKS.map((r) => ({ key: r.id, n: byRisk.get(r.id) ?? 0, label: t(`risk.${r.id}.short`), attr: 'risk' as const }))
  const severityItems = SEVERITIES.map((s) => ({ key: s, n: bySeverity.get(s) ?? 0, label: term('sev', s), attr: 'severity' as const }))

  return (
    <>
      <header className="sec">
        <span className="ch-n">{n}</span>
        <h2>{t('ready.title')}</h2>
        <span className="sec-count">{t('ready.sub')}</span>
      </header>
      <div className="metrics">
        <section className="panel metric" aria-labelledby="m-exposure">
          <p className="kicker" id="m-exposure">
            {t('ready.exposure')}
          </p>
          <p className="note">{t('ready.exposureNote')}</p>
          <div className="metric-body">
            <p className="figure">
              {pct}%
              <span className="mono">{t('ready.ofTotal', { n: migrate, total: components.length })}</span>
            </p>
            <Split items={riskItems} />
            <Keys items={riskItems} />
          </div>
        </section>
        <section className="panel metric" aria-labelledby="m-components">
          <p className="kicker" id="m-components">
            {t('ready.components')}
          </p>
          <p className="note">{t('ready.componentsNote')}</p>
          <div className="metric-body">
            <div className="figure-row">
              <p className="figure">{components.length}</p>
              <div className="minibars" role="img" aria-label={byPrimitive.map(([l, n]) => `${l}: ${n}`).join(', ')}>
                {byPrimitive.slice(0, 10).map(([l, n]) => (
                  <i key={l} style={{ height: `${Math.max(8, (n / max) * 100)}%` }} title={`${l}: ${n}`} />
                ))}
              </div>
            </div>
            <p className="mono">{byPrimitive[0] ? t('ready.mostCommon', { name: byPrimitive[0][0] }) : t('ready.nothing')}</p>
          </div>
        </section>
        <section className="panel metric" aria-labelledby="m-findings">
          <p className="kicker" id="m-findings">
            {t('ready.findings')}
          </p>
          <p className="note">{t('ready.findingsNote')}</p>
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

export function AssetsSection({
  n,
  title,
  assets,
  components,
  findings,
}: {
  n: string
  title?: string
  assets: Asset[]
  components: CryptoComponent[]
  findings: Finding[]
}) {
  const { t, term, rich, date } = useI18n()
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
        <span className="ch-n">{n}</span>
        <h2>{title ?? t('assets.title')}</h2>
        <span className="sec-count">{rows.length}</span>
      </header>
      {rows.length === 0 ? (
        <p className="empty">{rich('assets.empty', { cmd: <code>qsafe agent scan</code> })}</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('col.asset')}</th>
                <th scope="col">{t('col.worstRisk')}</th>
                <th scope="col" className="num">
                  {t('col.components')}
                </th>
                <th scope="col" className="num">
                  {t('col.toMigrate')}
                </th>
                <th scope="col" className="num">
                  {t('col.findings')}
                </th>
                <th scope="col" className="mix">
                  {t('col.riskMix')}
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
                        <Link className="strong row-link" to={`/assets/${encodeURIComponent(r.asset.id)}`}>
                          {r.asset.name}
                        </Link>
                        <span className="sub">
                          {[term('kind', r.asset.kind), r.asset.environment, r.parent && t('assets.on', { name: r.parent }), date(r.asset.lastScanAt)].filter(Boolean).join(' · ')}
                        </span>
                      </span>
                    </span>
                  </td>
                  <td>{r.worst ? <RiskPill risk={r.worst} /> : <span className="pill">{t('assets.noComponents')}</span>}</td>
                  <td className="num">{r.count}</td>
                  <td className="num">{r.migrate}</td>
                  <td className="num">{r.findings}</td>
                  <td className="mix">
                    {r.own.length > 0 ? (
                      <Split items={RISKS.map((k) => ({ key: k.id, n: r.risks.get(k.id) ?? 0, label: t(`risk.${k.id}.short`), attr: 'risk' as const }))} />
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

export function ComponentsSection({ n, components, assets }: { n: string; components: CryptoComponent[]; assets: Asset[] }) {
  const { t, term, lang } = useI18n()
  const [filter, setFilter] = useState<QuantumRisk | 'all' | 'migrate'>('all')
  const [query, setQuery] = useState('')
  const byRisk = countBy(components, riskOf)
  const migrate = components.filter((c) => riskInfo(riskOf(c)).migrate).length

  const rows = useMemo(() => {
    const q = query.trim().toLocaleLowerCase(lang)
    return components
      .filter((c) => {
        const risk = riskOf(c)
        if (filter === 'migrate' && !riskInfo(risk).migrate) return false
        if (filter !== 'all' && filter !== 'migrate' && risk !== filter) return false
        if (!q) return true
        const types = [c.assetType, c.primitive].flatMap((v) => (v ? [v, term('prim', v)] : []))
        return [c.name, c.algorithm, assetName(assets, c), ...types].some((v) => v.toLocaleLowerCase(lang).includes(q))
      })
      .sort((a, b) => riskRank(riskOf(a)) - riskRank(riskOf(b)) || a.name.localeCompare(b.name))
  }, [components, assets, filter, query, term, lang])

  return (
    <>
      <header className="sec" id="components">
        <span className="ch-n">{n}</span>
        <h2>{t('comp.title')}</h2>
        <span className="sec-count">{components.length}</span>
        <div className="sec-actions">
          <Select
            className="compact"
            label={t('comp.filter')}
            value={filter}
            onChange={(v) => setFilter(v as typeof filter)}
            options={[
              { value: 'all', label: t('comp.all', { n: components.length }) },
              { value: 'migrate', label: t('comp.migrate', { n: migrate }) },
              ...RISKS.filter((r) => (byRisk.get(r.id) ?? 0) > 0).map((r) => ({
                value: r.id,
                label: t('comp.option', { label: t(`risk.${r.id}.label`), n: byRisk.get(r.id) ?? 0 }),
              })),
            ]}
          />
          <label className="search">
            <span className="sr">{t('comp.search')}</span>
            <Icon name="search" />
            <input type="search" placeholder={t('comp.searchPlaceholder')} value={query} onChange={(e) => setQuery(e.target.value)} />
          </label>
        </div>
      </header>
      {rows.length === 0 ? (
        <p className="empty">{t(components.length === 0 ? 'comp.empty' : 'comp.noMatch')}</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('col.component')}</th>
                <th scope="col">{t('col.type')}</th>
                <th scope="col">{t('col.asset')}</th>
                <th scope="col" className="num">
                  {t('col.seen')}
                </th>
                <th scope="col">{t('col.quantumRisk')}</th>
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
                    {term('prim', c.assetType ?? c.componentType ?? '') || t('common.none')}
                    {c.primitive && <span className="sub">{term('prim', c.primitive)}</span>}
                  </td>
                  <td className="nowrap">{assetName(assets, c)}</td>
                  <td className="num" title={c.occurrences?.map((o) => (o.line ? `${o.location}:${o.line}` : o.location)).join('\n')}>
                    {c.occurrences ? c.occurrences.length : '–'}
                  </td>
                  <td className="nowrap">
                    <RiskPill risk={riskOf(c)} /> {c.classicalStatus && <span className="pill">{t('comp.classically', { status: term('classical', c.classicalStatus) })}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="mono table-note" role="status">
        {t('comp.showing', { n: rows.length, total: components.length })}
      </p>
    </>
  )
}

export function FindingsSection({ n, findings, assets, admin }: { n: string; findings: Finding[]; assets: Asset[]; admin?: Admin }) {
  const { t, term, rich, date, lang } = useI18n()
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const [status, setStatus] = useState<TriageStatus | 'all' | 'active'>('all')
  const [overrides, setOverrides] = useState<Record<string, Triage>>({})
  const [open, setOpen] = useState<Set<string>>(() => new Set())
  const merged = useMemo(() => findings.map((f) => (overrides[f.id] ? { ...f, triage: overrides[f.id] } : f)), [findings, overrides])
  const counts = countBy(merged, (f) => f.severity)
  const byStatus = countBy(merged, statusOf)
  const active = merged.filter((f) => ['open', 'acknowledged', 'in_progress'].includes(statusOf(f))).length
  const rows = useMemo(
    () =>
      merged
        .filter((f) => severity === 'all' || f.severity === severity)
        .filter((f) => status === 'all' || (status === 'active' ? !['resolved', 'suppressed'].includes(statusOf(f)) : statusOf(f) === status))
        .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || triageRank(statusOf(a)) - triageRank(statusOf(b))),
    [merged, severity, status],
  )

  return (
    <>
      <header className="sec" id="findings">
        <span className="ch-n">{n}</span>
        <h2>{t('find.title')}</h2>
        <span className="sec-count">{findings.length}</span>
        <div className="sec-actions">
          <Select
            className="compact"
            label={t('find.filterStatus')}
            value={status}
            onChange={(v) => setStatus(v as typeof status)}
            options={[
              { value: 'all', label: t('find.allStatuses', { n: merged.length }) },
              { value: 'active', label: t('find.active', { n: active }) },
              ...TRIAGE_STATUSES.filter((s) => (byStatus.get(s.id) ?? 0) > 0).map((s) => ({
                value: s.id,
                label: t('comp.option', { label: t(`triage.${s.id}`), n: byStatus.get(s.id) ?? 0 }),
              })),
            ]}
          />
          <Select
            className="compact"
            label={t('find.filter')}
            value={severity}
            onChange={(v) => setSeverity(v as typeof severity)}
            options={[
              { value: 'all', label: t('find.all', { n: findings.length }) },
              ...SEVERITIES.filter((sv) => (counts.get(sv) ?? 0) > 0).map((sv) => ({
                value: sv,
                label: t('comp.option', { label: term('sev', sv), n: counts.get(sv) ?? 0 }),
              })),
            ]}
          />
        </div>
      </header>
      {admin && (
        <>
          <AdminAccess
            token={admin.token}
            onUnlock={admin.unlock}
            onLock={admin.lock}
            id={`admin-token-${n}`}
            purpose={rich('admin.purposeTriage', { env: <code>QSAFE_ADMIN_TOKEN</code> })}
          />
          <div aria-live="polite" className="agent-notice">
            {admin.notice && admin.notice.where !== 'export' && <p className={`toast ${admin.notice.tone}`}>{admin.notice.text}</p>}
          </div>
        </>
      )}
      {rows.length === 0 ? (
        <p className="empty">{findings.length === 0 ? rich('find.empty', { cmd: <code>qsafe agent scan</code> }) : t('find.noMatch')}</p>
      ) : (
        <div className="rows findings-rows">
          {rows.map((f) => {
            const tr = triageInfo(statusOf(f))
            const trLabel = t(`triage.${tr.id}`)
            return (
              <details
                key={f.id}
                className="row"
                open={open.has(f.id)}
                onToggle={(e) => {
                  const isOpen = (e.currentTarget as HTMLDetailsElement).open
                  setOpen((prev) => {
                    if (prev.has(f.id) === isOpen) return prev
                    const next = new Set(prev)
                    if (isOpen) next.add(f.id)
                    else next.delete(f.id)
                    return next
                  })
                }}
              >
                <summary>
                  <SeverityPill severity={f.severity} />
                  <span className="row-text">
                    <b>{f.title}</b>
                    <i>{[assetName(assets, f), f.path, f.triage?.assignee && t('find.assigned', { name: f.triage.assignee })].filter(Boolean).join(' · ')}</i>
                  </span>
                  <span className={`pill triage-pill ${tr.tone}`.trim()} data-status={tr.id}>
                    {trLabel.toLocaleLowerCase(lang)}
                  </span>
                  <Icon name="down" />
                </summary>
                <div className="row-body">
                  <dl className="cells">
                    <div>
                      <dt>{t('col.asset')}</dt>
                      <dd>{assetName(assets, f)}</dd>
                    </div>
                    {f.path && (
                      <div>
                        <dt>{t('col.path')}</dt>
                        <dd>{f.path}</dd>
                      </div>
                    )}
                    {f.collector && (
                      <div>
                        <dt>{t('col.collector')}</dt>
                        <dd>{f.collector}</dd>
                      </div>
                    )}
                    {f.quantumRisk && (
                      <div>
                        <dt>{t('col.quantumRisk')}</dt>
                        <dd>{t(`risk.${riskInfo(f.quantumRisk).id}.label`)}</dd>
                      </div>
                    )}
                    <div>
                      <dt>{t('col.status')}</dt>
                      <dd>
                        {trLabel}
                        {f.triage?.updatedAt ? ` · ${date(f.triage.updatedAt) ?? ''}` : ''}
                      </dd>
                    </div>
                    {f.triage?.assignee && (
                      <div>
                        <dt>{t('col.assignee')}</dt>
                        <dd>{f.triage.assignee}</dd>
                      </div>
                    )}
                  </dl>
                  {f.triage?.reason && (
                    <p className="triage-reason">
                      <strong>{t('find.triageNote')}</strong> {f.triage.reason}
                    </p>
                  )}
                  {f.riskReason && <p>{f.riskReason}</p>}
                  {f.recommendation && (
                    <p className="lead">
                      <strong>{t('find.next')}</strong> {f.recommendation}
                    </p>
                  )}
                  {admin && open.has(f.id) && <TriagePanel finding={f} admin={admin} onSaved={(next) => setOverrides((o) => ({ ...o, [f.id]: next }))} />}
                </div>
              </details>
            )
          })}
        </div>
      )}
    </>
  )
}
