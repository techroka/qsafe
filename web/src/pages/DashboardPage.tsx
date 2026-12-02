// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useEffect, useState } from 'react'
import { loadInventory, type InventoryResult } from '../api/client'
import { readConfig } from '../api/config'
import type { Asset, CryptoComponent, Finding } from '../api/types'

export function DashboardPage() {
  const [result, setResult] = useState<InventoryResult | null>(null)

  useEffect(() => {
    let cancelled = false
    void loadInventory(readConfig()).then((r) => {
      if (!cancelled) setResult(r)
    })
    return () => {
      cancelled = true
    }
  }, [])

  if (!result) {
    return (
      <section>
        <h1>Dashboard</h1>
        <p role="status">Loading inventory…</p>
      </section>
    )
  }

  const { assets, components, findings } = result.data
  const vulnerable = components.filter((c) => !c.quantumSafe)
  const safe = components.filter((c) => c.quantumSafe)

  return (
    <div className="qs-dashboard">
      <h1>Dashboard</h1>
      {result.notice && (
        <p role="status" className="qs-notice">
          {result.notice}
        </p>
      )}

      <section aria-labelledby="counts-heading" className="qs-section">
        <h2 id="counts-heading">Inventory counts</h2>
        <dl>
          <dt>Assets</dt>
          <dd>{assets.length}</dd>
          <dt>Crypto components</dt>
          <dd>{components.length}</dd>
          <dt>Quantum-vulnerable components</dt>
          <dd>{vulnerable.length}</dd>
          <dt>Quantum-safe components</dt>
          <dd>{safe.length}</dd>
          <dt>Findings</dt>
          <dd>{findings.length}</dd>
        </dl>
      </section>

      <section aria-labelledby="assets-heading" className="qs-section">
        <h2 id="assets-heading">Assets</h2>
        <AssetsTable assets={assets} />
      </section>

      <section aria-labelledby="components-heading" className="qs-section">
        <h2 id="components-heading">Crypto components</h2>
        <h3>Quantum-vulnerable ({vulnerable.length})</h3>
        <ComponentsTable components={vulnerable} assets={assets} />
        <h3>Quantum-safe ({safe.length})</h3>
        <ComponentsTable components={safe} assets={assets} />
      </section>

      <section aria-labelledby="findings-heading" className="qs-section">
        <h2 id="findings-heading">Findings</h2>
        <FindingsTable findings={findings} assets={assets} />
      </section>
    </div>
  )
}

function assetName(assets: Asset[], id: string): string {
  return assets.find((a) => a.id === id)?.name ?? id
}

function AssetsTable({ assets }: { assets: Asset[] }) {
  if (assets.length === 0) return <p>No assets yet.</p>
  return (
    <table>
      <thead>
        <tr>
          <th scope="col">Name</th>
          <th scope="col">Kind</th>
          <th scope="col">Environment</th>
        </tr>
      </thead>
      <tbody>
        {assets.map((a) => (
          <tr key={a.id}>
            <td>{a.name}</td>
            <td>{a.kind}</td>
            <td>{a.environment}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function ComponentsTable({ components, assets }: { components: CryptoComponent[]; assets: Asset[] }) {
  if (components.length === 0) return <p>None.</p>
  return (
    <table>
      <thead>
        <tr>
          <th scope="col">Component</th>
          <th scope="col">Algorithm</th>
          <th scope="col">Asset</th>
        </tr>
      </thead>
      <tbody>
        {components.map((c) => (
          <tr key={c.id}>
            <td>{c.name}</td>
            <td>{c.algorithm}</td>
            <td>{assetName(assets, c.assetId)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function FindingsTable({ findings, assets }: { findings: Finding[]; assets: Asset[] }) {
  if (findings.length === 0) return <p>No findings.</p>
  return (
    <table>
      <thead>
        <tr>
          <th scope="col">Severity</th>
          <th scope="col">Finding</th>
          <th scope="col">Asset</th>
          <th scope="col">Recommendation</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((f) => (
          <tr key={f.id}>
            <td>{f.severity}</td>
            <td>{f.title}</td>
            <td>{assetName(assets, f.assetId)}</td>
            <td>{f.recommendation ?? ''}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
