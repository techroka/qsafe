// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState } from 'react'
import { Link, NavLink, Outlet } from 'react-router-dom'
import { Icon } from './Icon'
import { Mark } from './Logo'
import { applyTheme, currentTheme, type Theme } from './theme'

export function Layout() {
  const [theme, setTheme] = useState<Theme>(currentTheme)
  const next: Theme = theme === 'dark' ? 'light' : 'dark'

  return (
    <div className="app">
      <header className="shell-bar dense app-bar">
        <Link className="brand" to="/" aria-label="QSafe, back to the inventory">
          <Mark />
          <span>QSafe</span>
        </Link>
        <nav className="tabs" aria-label="Main">
          <NavLink to="/" end>
            Inventory
          </NavLink>
          <NavLink to="/agents">Agents</NavLink>
          <NavLink to="/onboarding">Onboarding</NavLink>
        </nav>
        <div className="tools">
          <button
            type="button"
            className="icon-btn theme-toggle"
            aria-label={`Switch to ${next} theme`}
            onClick={() => {
              applyTheme(next)
              setTheme(next)
            }}
          >
            <Icon name="moon" className="moon" />
            <Icon name="sun" className="sun" />
          </button>
        </div>
      </header>

      <main id="main">
        <Outlet />
      </main>

      <footer className="app-foot dense">
        <p className="note">QSafe is a self-assessment aid, not an official NACSA form, submission or certification. Output stays on your machine.</p>
        <p className="mono">Copyright 2026 The Techroka Authors</p>
      </footer>
    </div>
  )
}
