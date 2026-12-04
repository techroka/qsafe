// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { Navigate, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import { AgentsPage } from './pages/AgentsPage'
import { AssetPage } from './pages/AssetPage'
import { DashboardPage } from './pages/DashboardPage'
import { NotFoundPage } from './pages/NotFoundPage'
import { WizardPage } from './pages/WizardPage'
import { WizardProvider } from './wizard/WizardContext'

export function App() {
  return (
    <WizardProvider>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="agents" element={<AgentsPage />} />
          <Route path="assets/:id" element={<AssetPage />} />
          <Route path="onboarding" element={<Navigate to="/onboarding/organisation" replace />} />
          <Route path="onboarding/:step" element={<WizardPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </WizardProvider>
  )
}
