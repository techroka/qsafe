// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { Link } from 'react-router-dom'
import { Icon } from '../components/Icon'

export function NotFoundPage() {
  return (
    <div className="page">
      <section className="lost">
        <span className="ch-n">404</span>
        <h1>This ground is unmapped.</h1>
        <p className="lead">The page you asked for does not exist.</p>
        <Link className="arrow-link" to="/">
          Back to the inventory <Icon name="chevron" />
        </Link>
      </section>
    </div>
  )
}
