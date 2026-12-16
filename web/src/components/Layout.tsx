// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { useState } from 'react'
import { Link, NavLink, Outlet } from 'react-router-dom'
import { LANGS, useI18n, type Lang } from '../i18n'
import { Icon } from './Icon'
import { Mark } from './Logo'
import { applyTheme, currentTheme, type Theme } from './theme'

export function Layout() {
  const { t, lang, setLang } = useI18n()
  const [theme, setTheme] = useState<Theme>(currentTheme)
  const next: Theme = theme === 'dark' ? 'light' : 'dark'

  return (
    <div className="app">
      <header className="shell-bar dense app-bar">
        <Link className="brand" to="/" aria-label={t('nav.home')}>
          <Mark />
          <span>QSafe</span>
        </Link>
        <nav className="tabs" aria-label={t('nav.main')}>
          <NavLink to="/" end>
            {t('nav.inventory')}
          </NavLink>
          <NavLink to="/agents">{t('nav.agents')}</NavLink>
          <NavLink to="/onboarding">{t('nav.onboarding')}</NavLink>
        </nav>
        <div className="tools">
          <div className="seg lang-toggle" role="group" aria-label={t('lang.label')}>
            {(Object.keys(LANGS) as Lang[]).map((l) => (
              <button key={l} type="button" lang={LANGS[l].tag} aria-pressed={l === lang} aria-label={LANGS[l].name} onClick={() => setLang(l)}>
                {LANGS[l].short}
              </button>
            ))}
          </div>
          <button
            type="button"
            className="icon-btn theme-toggle"
            aria-label={t(next === 'dark' ? 'theme.toDark' : 'theme.toLight')}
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
        <p className="note">{t('footer.disclaimer')}</p>
        <p className="mono">Copyright 2026 The Techroka Authors</p>
      </footer>
    </div>
  )
}
