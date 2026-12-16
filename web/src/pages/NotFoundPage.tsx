// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

import { Link } from 'react-router-dom'
import { Icon } from '../components/Icon'
import { useI18n } from '../i18n'

export function NotFoundPage() {
  const { t } = useI18n()
  return (
    <div className="page">
      <section className="lost">
        <span className="ch-n">404</span>
        <h1>{t('lost.title')}</h1>
        <p className="lead">{t('lost.lead')}</p>
        <Link className="arrow-link" to="/">
          {t('common.back')} <Icon name="chevron" />
        </Link>
      </section>
    </div>
  )
}
