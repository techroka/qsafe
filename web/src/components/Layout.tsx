// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { Link, Outlet } from 'react-router-dom'

export function Layout() {
  return (
    <div className="qs-app">
      <header className="qs-header">
        <p className="qs-brand">QSafe</p>
        <nav aria-label="Main">
          <ul>
            <li>
              <Link to="/">Dashboard</Link>
            </li>
            <li>
              <Link to="/onboarding/organisation">Onboarding</Link>
            </li>
          </ul>
        </nav>
      </header>
      <main className="qs-main">
        <Outlet />
      </main>
    </div>
  )
}
