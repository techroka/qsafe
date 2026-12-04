// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Same storage key and attribute as the Techroka website; index.html applies it before first paint.
export type Theme = 'light' | 'dark'

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'
}

export function applyTheme(theme: Theme) {
  if (theme === 'dark') document.documentElement.dataset.theme = 'dark'
  else delete document.documentElement.dataset.theme
  try {
    localStorage.setItem('theme', theme)
  } catch {
    // storage blocked: the choice lasts for this page only
  }
}
