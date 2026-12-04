// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

declare module '@techroka/ui/anchor.js' {
  export function place(
    anchor: Element,
    panel: HTMLElement,
    options?: { side?: 'below' | 'above'; align?: 'start' | 'end'; match?: boolean },
  ): void
}
