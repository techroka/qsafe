// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <section>
      <h1>Page not found</h1>
      <p>
        <Link to="/">Back to the dashboard</Link>
      </p>
    </section>
  )
}
