// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_QSAFE_API?: string
  readonly VITE_QSAFE_MOCK?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
