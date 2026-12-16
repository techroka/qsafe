// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

/**
 * Onboarding wizard data model.
 *
 * Pure TypeScript: no React, no browser APIs. Everything here is deterministic
 * so it can be unit tested and reused by any UI. User-facing text is held as
 * dictionary keys (src/i18n) and translated by the UI.
 */

import type { Key } from '../i18n/en'

// ---------------------------------------------------------------------------
// Step ids and definitions
// ---------------------------------------------------------------------------

export const STEP_IDS = [
  'organisation',
  'where-things-run',
  'cloud',
  'on-prem',
  'code',
  'special-systems',
  'existing-tools',
  'recommendation',
  'install-verify',
] as const

export type StepId = (typeof STEP_IDS)[number]

export function isStepId(value: string | undefined): value is StepId {
  return value !== undefined && (STEP_IDS as readonly string[]).includes(value)
}

export type FieldType = 'text' | 'textarea' | 'select' | 'multiselect' | 'checkbox' | 'number'

export interface Option {
  value: string
  label: Key
}

export interface FieldDef {
  name: string
  label: Key
  type: FieldType
  required?: boolean
  options?: readonly Option[]
  /** Minimum for `number` fields (inclusive). */
  min?: number
  help?: Key
}

export interface StepDef {
  id: StepId
  title: Key
  description: Key
  fields: readonly FieldDef[]
  /** Derived steps have no inputs; their content is computed from earlier answers. */
  derived?: boolean
}

// ---------------------------------------------------------------------------
// Option lists
// ---------------------------------------------------------------------------

const SECTORS: readonly Option[] = [
  { value: 'finance', label: 'opt.sector.finance' },
  { value: 'government', label: 'opt.sector.government' },
  { value: 'healthcare', label: 'opt.sector.healthcare' },
  { value: 'energy', label: 'opt.sector.energy' },
  { value: 'telecom', label: 'opt.sector.telecom' },
  { value: 'technology', label: 'opt.sector.technology' },
  { value: 'manufacturing', label: 'opt.sector.manufacturing' },
  { value: 'retail', label: 'opt.sector.retail' },
  { value: 'other', label: 'opt.other' },
]

const SIZES: readonly Option[] = [
  { value: '1-49', label: 'opt.size.1-49' },
  { value: '50-249', label: 'opt.size.50-249' },
  { value: '250-999', label: 'opt.size.250-999' },
  { value: '1000-4999', label: 'opt.size.1000-4999' },
  { value: '5000+', label: 'opt.size.5000+' },
]

const CONTACT_ROLES: readonly Option[] = [
  { value: 'ciso', label: 'opt.role.ciso' },
  { value: 'security-architect', label: 'opt.role.security-architect' },
  { value: 'it-ops', label: 'opt.role.it-ops' },
  { value: 'compliance', label: 'opt.role.compliance' },
  { value: 'engineering', label: 'opt.role.engineering' },
  { value: 'other', label: 'opt.other' },
]

const CLOUD_PROVIDERS: readonly Option[] = [
  { value: 'aws', label: 'opt.cloud.aws' },
  { value: 'azure', label: 'opt.cloud.azure' },
  { value: 'gcp', label: 'opt.cloud.gcp' },
  { value: 'other', label: 'opt.other' },
]

const SERVER_OS: readonly Option[] = [
  { value: 'linux', label: 'opt.os.linux' },
  { value: 'windows', label: 'opt.os.windows' },
  { value: 'unix', label: 'opt.os.unix' },
  { value: 'other', label: 'opt.other' },
]

const REPO_HOSTS: readonly Option[] = [
  { value: 'github', label: 'opt.repo.github' },
  { value: 'gitlab', label: 'opt.repo.gitlab' },
  { value: 'bitbucket', label: 'opt.repo.bitbucket' },
  { value: 'self-hosted', label: 'opt.repo.self-hosted' },
  { value: 'other', label: 'opt.other' },
]

const LANGUAGES: readonly Option[] = [
  { value: 'java', label: 'opt.lang.java' },
  { value: 'go', label: 'opt.lang.go' },
  { value: 'python', label: 'opt.lang.python' },
  { value: 'javascript', label: 'opt.lang.javascript' },
  { value: 'dotnet', label: 'opt.lang.dotnet' },
  { value: 'c-cpp', label: 'opt.lang.c-cpp' },
  { value: 'rust', label: 'opt.lang.rust' },
  { value: 'other', label: 'opt.other' },
]

const CI_SYSTEMS: readonly Option[] = [
  { value: 'github-actions', label: 'opt.ci.github-actions' },
  { value: 'gitlab-ci', label: 'opt.ci.gitlab-ci' },
  { value: 'jenkins', label: 'opt.ci.jenkins' },
  { value: 'other', label: 'opt.other' },
  { value: 'none', label: 'opt.ci.none' },
]

const SIEMS: readonly Option[] = [
  { value: 'none', label: 'opt.none' },
  { value: 'splunk', label: 'opt.siem.splunk' },
  { value: 'sentinel', label: 'opt.siem.sentinel' },
  { value: 'elastic', label: 'opt.siem.elastic' },
  { value: 'other', label: 'opt.other' },
]

const CMDBS: readonly Option[] = [
  { value: 'none', label: 'opt.none' },
  { value: 'servicenow', label: 'opt.cmdb.servicenow' },
  { value: 'other', label: 'opt.other' },
]

const VULN_SCANNERS: readonly Option[] = [
  { value: 'tenable', label: 'opt.vuln.tenable' },
  { value: 'qualys', label: 'opt.vuln.qualys' },
  { value: 'rapid7', label: 'opt.vuln.rapid7' },
  { value: 'other', label: 'opt.other' },
  { value: 'none', label: 'opt.none' },
]

export const INSTALL_METHODS: readonly Option[] = [
  { value: 'host-agent', label: 'opt.install.host-agent' },
  { value: 'container', label: 'opt.install.container' },
  { value: 'network-sensor', label: 'opt.install.network-sensor' },
  { value: 'ci-step', label: 'opt.install.ci-step' },
  { value: 'manual-scan', label: 'opt.install.manual-scan' },
]

export const VERIFICATION_STATUSES = ['not-started', 'in-progress', 'verified', 'failed'] as const
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number]

const VERIFICATION_OPTIONS: readonly Option[] = [
  { value: 'not-started', label: 'opt.verify.not-started' },
  { value: 'in-progress', label: 'opt.verify.in-progress' },
  { value: 'verified', label: 'opt.verify.verified' },
  { value: 'failed', label: 'opt.verify.failed' },
]

// ---------------------------------------------------------------------------
// Step definitions (in wizard order)
// ---------------------------------------------------------------------------

export const STEPS: readonly StepDef[] = [
  {
    id: 'organisation',
    title: 'step.organisation.title',
    description: 'step.organisation.desc',
    fields: [
      { name: 'name', label: 'field.orgName', type: 'text', required: true },
      { name: 'sector', label: 'field.sector', type: 'select', required: true, options: SECTORS },
      { name: 'size', label: 'field.size', type: 'select', required: true, options: SIZES },
      { name: 'country', label: 'field.country', type: 'text', required: true },
      { name: 'contactRole', label: 'field.contactRole', type: 'select', required: true, options: CONTACT_ROLES },
    ],
  },
  {
    id: 'where-things-run',
    title: 'step.where-things-run.title',
    description: 'step.where-things-run.desc',
    fields: [
      { name: 'cloud', label: 'field.cloud', type: 'checkbox' },
      { name: 'onPrem', label: 'field.onPrem', type: 'checkbox' },
      { name: 'hybrid', label: 'field.hybrid', type: 'checkbox' },
    ],
  },
  {
    id: 'cloud',
    title: 'step.cloud.title',
    description: 'step.cloud.desc',
    fields: [
      { name: 'providers', label: 'field.providers', type: 'multiselect', required: true, options: CLOUD_PROVIDERS },
      {
        name: 'accounts',
        label: 'field.accounts',
        type: 'number',
        required: true,
        min: 1,
      },
    ],
  },
  {
    id: 'on-prem',
    title: 'step.on-prem.title',
    description: 'step.on-prem.desc',
    fields: [
      { name: 'serverOs', label: 'field.serverOs', type: 'multiselect', required: true, options: SERVER_OS },
      { name: 'networkSegments', label: 'field.networkSegments', type: 'number', required: true, min: 1 },
      { name: 'vpns', label: 'field.vpns', type: 'checkbox' },
    ],
  },
  {
    id: 'code',
    title: 'step.code.title',
    description: 'step.code.desc',
    fields: [
      { name: 'repoHosts', label: 'field.repoHosts', type: 'multiselect', required: true, options: REPO_HOSTS },
      { name: 'languages', label: 'field.languages', type: 'multiselect', required: true, options: LANGUAGES },
      { name: 'ci', label: 'field.ci', type: 'multiselect', required: true, options: CI_SYSTEMS },
    ],
  },
  {
    id: 'special-systems',
    title: 'step.special-systems.title',
    description: 'step.special-systems.desc',
    fields: [
      { name: 'hsms', label: 'field.hsms', type: 'checkbox' },
      { name: 'mainframes', label: 'field.mainframes', type: 'checkbox' },
      { name: 'otIcs', label: 'field.otIcs', type: 'checkbox' },
      { name: 'paymentSystems', label: 'field.paymentSystems', type: 'checkbox' },
      { name: 'notes', label: 'field.notes', type: 'textarea' },
    ],
  },
  {
    id: 'existing-tools',
    title: 'step.existing-tools.title',
    description: 'step.existing-tools.desc',
    fields: [
      { name: 'guardium', label: 'field.guardium', type: 'checkbox' },
      { name: 'siem', label: 'field.siem', type: 'select', options: SIEMS },
      { name: 'cmdb', label: 'field.cmdb', type: 'select', options: CMDBS },
      { name: 'vulnScanners', label: 'field.vulnScanners', type: 'multiselect', options: VULN_SCANNERS },
    ],
  },
  {
    id: 'recommendation',
    title: 'step.recommendation.title',
    description: 'step.recommendation.desc',
    fields: [],
    derived: true,
  },
  {
    id: 'install-verify',
    title: 'step.install-verify.title',
    description: 'step.install-verify.desc',
    fields: [
      { name: 'methods', label: 'field.methods', type: 'multiselect', required: true, options: INSTALL_METHODS },
      {
        name: 'verification',
        label: 'field.verification',
        type: 'select',
        required: true,
        options: VERIFICATION_OPTIONS,
      },
    ],
  },
]

export function getStep(id: StepId): StepDef {
  const step = STEPS.find((s) => s.id === id)
  if (!step) throw new Error(`Unknown step: ${id}`)
  return step
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

export type OrganisationAnswers = {
  name: string
  sector: string
  size: string
  country: string
  contactRole: string
}

export type WhereThingsRunAnswers = {
  cloud: boolean
  onPrem: boolean
  hybrid: boolean
}

export type CloudAnswers = {
  providers: string[]
  accounts: number | null
}

export type OnPremAnswers = {
  serverOs: string[]
  networkSegments: number | null
  vpns: boolean
}

export type CodeAnswers = {
  repoHosts: string[]
  languages: string[]
  ci: string[]
}

export type SpecialSystemsAnswers = {
  hsms: boolean
  mainframes: boolean
  otIcs: boolean
  paymentSystems: boolean
  notes: string
}

export type ExistingToolsAnswers = {
  guardium: boolean
  siem: string
  cmdb: string
  vulnScanners: string[]
}

/** Derived step: nothing is stored. */
export type RecommendationAnswers = Record<string, never>

export type InstallVerifyAnswers = {
  methods: string[]
  verification: VerificationStatus
}

export type WizardState = {
  organisation: OrganisationAnswers
  'where-things-run': WhereThingsRunAnswers
  cloud: CloudAnswers
  'on-prem': OnPremAnswers
  code: CodeAnswers
  'special-systems': SpecialSystemsAnswers
  'existing-tools': ExistingToolsAnswers
  recommendation: RecommendationAnswers
  'install-verify': InstallVerifyAnswers
}

export type AnswerValue = string | number | boolean | string[] | null
export type AnswerMap = Record<string, AnswerValue>

export function createInitialState(): WizardState {
  return {
    organisation: { name: '', sector: '', size: '', country: '', contactRole: '' },
    'where-things-run': { cloud: false, onPrem: false, hybrid: false },
    cloud: { providers: [], accounts: null },
    'on-prem': { serverOs: [], networkSegments: null, vpns: false },
    code: { repoHosts: [], languages: [], ci: [] },
    'special-systems': { hsms: false, mainframes: false, otIcs: false, paymentSystems: false, notes: '' },
    'existing-tools': { guardium: false, siem: '', cmdb: '', vulnScanners: [] },
    recommendation: {},
    'install-verify': { methods: [], verification: 'not-started' },
  }
}

export function getAnswers(state: WizardState, id: StepId): AnswerMap {
  return state[id]
}

/** Returns a new state with one answer replaced. The input state is not mutated. */
export function setAnswer(state: WizardState, id: StepId, name: string, value: AnswerValue): WizardState {
  return { ...state, [id]: { ...state[id], [name]: value } }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

export type ValidationCode = 'required' | 'unknown' | 'chooseOne' | 'wholeNumber' | 'placeOne'

export interface ValidationError {
  field: string
  code: ValidationCode
  /** Field label, absent for step-level errors. */
  label?: Key
  min?: number
}

function isBlank(value: AnswerValue | undefined): boolean {
  if (value === undefined || value === null) return true
  if (typeof value === 'string') return value.trim() === ''
  if (Array.isArray(value)) return value.length === 0
  return false
}

function validateField(field: FieldDef, value: AnswerValue | undefined): ValidationError | null {
  const err = (code: ValidationCode, min?: number): ValidationError => ({ field: field.name, code, label: field.label, min })
  switch (field.type) {
    case 'text':
    case 'textarea':
      if (field.required && isBlank(value)) return err('required')
      return null
    case 'select': {
      if (isBlank(value)) {
        return field.required ? err('required') : null
      }
      const allowed = (field.options ?? []).map((o) => o.value)
      if (typeof value !== 'string' || !allowed.includes(value)) {
        return err('unknown')
      }
      return null
    }
    case 'multiselect': {
      if (field.required && isBlank(value)) {
        return err('chooseOne')
      }
      if (Array.isArray(value)) {
        const allowed = (field.options ?? []).map((o) => o.value)
        if (value.some((v) => !allowed.includes(v))) {
          return err('unknown')
        }
      }
      return null
    }
    case 'number': {
      if (value === null || value === undefined) {
        return field.required ? err('required') : null
      }
      const min = field.min ?? 0
      if (typeof value !== 'number' || !Number.isInteger(value) || value < min) {
        return err('wholeNumber', min)
      }
      return null
    }
    case 'checkbox':
      return null
  }
}

/** Validates one step's answers. An empty array means the step is complete. */
export function validateStep(state: WizardState, id: StepId): ValidationError[] {
  const step = getStep(id)
  const answers = getAnswers(state, id)
  const errors: ValidationError[] = []
  for (const field of step.fields) {
    const error = validateField(field, answers[field.name])
    if (error) errors.push(error)
  }
  if (id === 'where-things-run') {
    const a = state['where-things-run']
    if (!a.cloud && !a.onPrem && !a.hybrid) {
      errors.push({ field: 'cloud', code: 'placeOne' })
    }
  }
  return errors
}

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------

/** Cloud applies when the organisation runs in the cloud, or is hybrid. */
export function hasCloud(state: WizardState): boolean {
  const a = state['where-things-run']
  return a.cloud || a.hybrid
}

/** On-prem applies when the organisation runs on-premises, or is hybrid. */
export function hasOnPrem(state: WizardState): boolean {
  const a = state['where-things-run']
  return a.onPrem || a.hybrid
}

export function isApplicable(state: WizardState, id: StepId): boolean {
  if (id === 'cloud') return hasCloud(state)
  if (id === 'on-prem') return hasOnPrem(state)
  return true
}

export function applicableSteps(state: WizardState): StepId[] {
  return STEP_IDS.filter((id) => isApplicable(state, id))
}

export function nextStep(state: WizardState, id: StepId): StepId | null {
  const list = applicableSteps(state)
  const current = STEP_IDS.indexOf(id)
  return list.find((candidate) => STEP_IDS.indexOf(candidate) > current) ?? null
}

export function prevStep(state: WizardState, id: StepId): StepId | null {
  const list = applicableSteps(state)
  const current = STEP_IDS.indexOf(id)
  return [...list].reverse().find((candidate) => STEP_IDS.indexOf(candidate) < current) ?? null
}

/** A step can be left (moving forward) only when it has no validation errors. */
export function canAdvance(state: WizardState, id: StepId): boolean {
  return validateStep(state, id).length === 0
}

/** The first applicable step that still has validation errors, or null when all are complete. */
export function firstIncompleteStep(state: WizardState): StepId | null {
  return applicableSteps(state).find((id) => !canAdvance(state, id)) ?? null
}

/**
 * Maps a requested step (for example from the URL) to the step that should
 * actually be shown: skipped steps move forward to the next applicable one, and
 * nobody can jump past the first incomplete step.
 */
export function resolveStep(state: WizardState, requested: StepId): StepId {
  const applicable = applicableSteps(state)
  const requestedIndex = STEP_IDS.indexOf(requested)
  const candidate =
    applicable.find((id) => STEP_IDS.indexOf(id) >= requestedIndex) ?? applicable[applicable.length - 1] ?? requested
  const blocked = firstIncompleteStep(state)
  if (blocked && STEP_IDS.indexOf(candidate) > STEP_IDS.indexOf(blocked)) return blocked
  return candidate
}

// ---------------------------------------------------------------------------
// Recommendation
// ---------------------------------------------------------------------------

export type CollectorId = 'host-agent' | 'tls-scanner' | 'network-sensor' | 'vuln-scanner' | 'guardium-connector'

export interface Collector {
  id: CollectorId
  name: Key
  tools: string[]
  /** True only when the platform cannot build an inventory without it. */
  required: boolean
  reasons: Key[]
}

export interface Recommendation {
  collectors: Collector[]
  /** Advice that is not a collector (manual follow-ups for special systems). */
  notes: Key[]
}

/**
 * Derives which collectors to deploy from the wizard answers. Pure function of
 * the state. Answers of steps that do not apply (for example cloud details after
 * the cloud flag was cleared) are ignored.
 */
export function recommend(state: WizardState): Recommendation {
  const cloud = hasCloud(state)
  const onPrem = hasOnPrem(state)
  const special = state['special-systems']
  const tools = state['existing-tools']
  const collectors: Collector[] = []
  const notes: Key[] = []

  if (!cloud && !onPrem) return { collectors, notes }

  // Host agent: the one collector the inventory depends on.
  const agentReasons: Key[] = []
  if (cloud) agentReasons.push('rec.hostAgent.cloud')
  if (onPrem) agentReasons.push('rec.hostAgent.onPrem')
  if (state.code.ci.some((c) => c !== 'none')) {
    agentReasons.push('rec.hostAgent.ci')
  }
  collectors.push({
    id: 'host-agent',
    name: 'rec.hostAgent',
    tools: ['Syft', 'CBOMkit-theia'],
    required: true,
    reasons: agentReasons,
  })

  // TLS scanning applies to anything that serves TLS; useful but not required.
  collectors.push({
    id: 'tls-scanner',
    name: 'rec.tls',
    tools: ['testssl.sh'],
    required: false,
    reasons: ['rec.tls.why'],
  })

  // Network sensor: on-prem segments, VPNs, or systems where an agent cannot be installed.
  const sensorReasons: Key[] = []
  if (onPrem && (state['on-prem'].networkSegments ?? 0) >= 1) {
    sensorReasons.push('rec.sensor.segments')
  }
  if (onPrem && state['on-prem'].vpns) {
    sensorReasons.push('rec.sensor.vpn')
  }
  if (special.otIcs) sensorReasons.push('rec.sensor.otIcs')
  if (special.mainframes) sensorReasons.push('rec.sensor.mainframes')
  if (sensorReasons.length > 0) {
    collectors.push({
      id: 'network-sensor',
      name: 'rec.sensor',
      tools: ['Zeek'],
      required: false,
      reasons: sensorReasons,
    })
  }

  // Vulnerability matching of the inventoried components.
  const grypeReasons: Key[] = ['rec.vuln.why']
  if (tools.vulnScanners.some((s) => s !== 'none')) {
    grypeReasons.push('rec.vuln.existing')
  }
  collectors.push({
    id: 'vuln-scanner',
    name: 'rec.vuln',
    tools: ['Grype'],
    required: false,
    reasons: grypeReasons,
  })

  // Guardium connector only for organisations that already have Guardium.
  if (tools.guardium) {
    collectors.push({
      id: 'guardium-connector',
      name: 'rec.guardium',
      tools: ['Guardium connector'],
      required: false,
      reasons: ['rec.guardium.why'],
    })
  }

  if (special.hsms) notes.push('rec.note.hsms')
  if (special.mainframes) notes.push('rec.note.mainframes')
  if (special.otIcs) notes.push('rec.note.otIcs')
  if (special.paymentSystems) notes.push('rec.note.paymentSystems')

  return { collectors, notes }
}
