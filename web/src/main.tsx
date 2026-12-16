// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import '@fontsource-variable/instrument-sans'
import '@fontsource-variable/geist-mono'
import '@techroka/ui/index.css'
import './styles.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { App } from './App'
import { LangProvider } from './i18n'

const root = document.getElementById('root')
if (!root) throw new Error('Missing #root element')

createRoot(root).render(
  <StrictMode>
    <LangProvider>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </LangProvider>
  </StrictMode>,
)
