// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

/**
 * Onboarding wizard data model.
 *
 * Pure TypeScript: no React, no browser APIs. Everything here is deterministic
 * so it can be unit tested and reused by any UI.
 */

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
  label: string
}

export interface FieldDef {
  name: string
  label: string
  type: FieldType
  required?: boolean
  options?: readonly Option[]
  /** Minimum for `number` fields (inclusive). */
  min?: number
  help?: string
}

export interface StepDef {
  id: StepId
  title: string
  description: string
  fields: readonly FieldDef[]
  /** Derived steps have no inputs; their content is computed from earlier answers. */
  derived?: boolean
}

// ---------------------------------------------------------------------------
// Option lists
// ---------------------------------------------------------------------------

const SECTORS: readonly Option[] = [
  { value: 'finance', label: 'Finance and insurance' },
  { value: 'government', label: 'Government and public sector' },
  { value: 'healthcare', label: 'Healthcare' },
  { value: 'energy', label: 'Energy and utilities' },
  { value: 'telecom', label: 'Telecommunications' },
  { value: 'technology', label: 'Technology' },
  { value: 'manufacturing', label: 'Manufacturing' },
  { value: 'retail', label: 'Retail' },
  { value: 'other', label: 'Other' },
]

const SIZES: readonly Option[] = [
  { value: '1-49', label: '1 to 49 people' },
  { value: '50-249', label: '50 to 249 people' },
  { value: '250-999', label: '250 to 999 people' },
  { value: '1000-4999', label: '1,000 to 4,999 people' },
  { value: '5000+', label: '5,000 or more people' },
]

const CONTACT_ROLES: readonly Option[] = [
  { value: 'ciso', label: 'CISO or security lead' },
  { value: 'security-architect', label: 'Security architect' },
  { value: 'it-ops', label: 'IT operations' },
  { value: 'compliance', label: 'Compliance or risk' },
  { value: 'engineering', label: 'Engineering lead' },
  { value: 'other', label: 'Other' },
]

const CLOUD_PROVIDERS: readonly Option[] = [
  { value: 'aws', label: 'AWS' },
  { value: 'azure', label: 'Azure' },
  { value: 'gcp', label: 'GCP' },
  { value: 'other', label: 'Other' },
]

const SERVER_OS: readonly Option[] = [
  { value: 'linux', label: 'Linux' },
  { value: 'windows', label: 'Windows Server' },
  { value: 'unix', label: 'Unix (AIX, Solaris, BSD)' },
  { value: 'other', label: 'Other' },
]

const REPO_HOSTS: readonly Option[] = [
  { value: 'github', label: 'GitHub' },
  { value: 'gitlab', label: 'GitLab' },
  { value: 'bitbucket', label: 'Bitbucket' },
  { value: 'self-hosted', label: 'Self-hosted Git' },
  { value: 'other', label: 'Other' },
]

const LANGUAGES: readonly Option[] = [
  { value: 'java', label: 'Java / Kotlin' },
  { value: 'go', label: 'Go' },
  { value: 'python', label: 'Python' },
  { value: 'javascript', label: 'JavaScript / TypeScript' },
  { value: 'dotnet', label: '.NET' },
  { value: 'c-cpp', label: 'C / C++' },
  { value: 'rust', label: 'Rust' },
  { value: 'other', label: 'Other' },
]

const CI_SYSTEMS: readonly Option[] = [
  { value: 'github-actions', label: 'GitHub Actions' },
  { value: 'gitlab-ci', label: 'GitLab CI' },
  { value: 'jenkins', label: 'Jenkins' },
  { value: 'other', label: 'Other' },
  { value: 'none', label: 'No CI system' },
]

const SIEMS: readonly Option[] = [
  { value: 'none', label: 'None' },
  { value: 'splunk', label: 'Splunk' },
  { value: 'sentinel', label: 'Microsoft Sentinel' },
  { value: 'elastic', label: 'Elastic' },
  { value: 'other', label: 'Other' },
]

const CMDBS: readonly Option[] = [
  { value: 'none', label: 'None' },
  { value: 'servicenow', label: 'ServiceNow' },
  { value: 'other', label: 'Other' },
]

const VULN_SCANNERS: readonly Option[] = [
  { value: 'tenable', label: 'Tenable' },
  { value: 'qualys', label: 'Qualys' },
  { value: 'rapid7', label: 'Rapid7' },
  { value: 'other', label: 'Other' },
  { value: 'none', label: 'None' },
]

export const INSTALL_METHODS: readonly Option[] = [
  { value: 'host-agent', label: 'Host agent (package or script)' },
  { value: 'container', label: 'Container or Kubernetes workload' },
  { value: 'network-sensor', label: 'Network sensor on a mirror or tap port' },
  { value: 'ci-step', label: 'CI pipeline step' },
  { value: 'manual-scan', label: 'Manual scan from an operator workstation' },
]

export const VERIFICATION_STATUSES = ['not-started', 'in-progress', 'verified', 'failed'] as const
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number]

const VERIFICATION_OPTIONS: readonly Option[] = [
  { value: 'not-started', label: 'Not started' },
  { value: 'in-progress', label: 'In progress' },
  { value: 'verified', label: 'Verified: data is arriving' },
  { value: 'failed', label: 'Failed' },
]

// ---------------------------------------------------------------------------
// Step definitions (in wizard order)
// ---------------------------------------------------------------------------

export const STEPS: readonly StepDef[] = [
  {
    id: 'organisation',
    title: 'Your organisation',
    description: 'Basic details so we can tailor guidance to your sector and size.',
    fields: [
      { name: 'name', label: 'Organisation name', type: 'text', required: true },
      { name: 'sector', label: 'Sector', type: 'select', required: true, options: SECTORS },
      { name: 'size', label: 'Size', type: 'select', required: true, options: SIZES },
      { name: 'country', label: 'Country', type: 'text', required: true },
      { name: 'contactRole', label: 'Your role', type: 'select', required: true, options: CONTACT_ROLES },
    ],
  },
  {
    id: 'where-things-run',
    title: 'Where things run',
    description: 'Select every place your systems run. Hybrid means both cloud and on-premises, connected.',
    fields: [
      { name: 'cloud', label: 'We run workloads in the cloud', type: 'checkbox' },
      { name: 'onPrem', label: 'We run systems on-premises', type: 'checkbox' },
      { name: 'hybrid', label: 'Hybrid: cloud and on-premises, connected', type: 'checkbox' },
    ],
  },
  {
    id: 'cloud',
    title: 'Cloud',
    description: 'Which cloud providers do you use?',
    fields: [
      { name: 'providers', label: 'Providers', type: 'multiselect', required: true, options: CLOUD_PROVIDERS },
      {
        name: 'accounts',
        label: 'Number of accounts, subscriptions or projects',
        type: 'number',
        required: true,
        min: 1,
      },
    ],
  },
  {
    id: 'on-prem',
    title: 'On-premises',
    description: 'Describe your on-premises estate.',
    fields: [
      { name: 'serverOs', label: 'Server operating systems', type: 'multiselect', required: true, options: SERVER_OS },
      { name: 'networkSegments', label: 'Number of network segments', type: 'number', required: true, min: 1 },
      { name: 'vpns', label: 'We operate VPNs (site-to-site or remote access)', type: 'checkbox' },
    ],
  },
  {
    id: 'code',
    title: 'Code and pipelines',
    description: 'Where your source code lives and how it is built.',
    fields: [
      { name: 'repoHosts', label: 'Repository hosts', type: 'multiselect', required: true, options: REPO_HOSTS },
      { name: 'languages', label: 'Main languages', type: 'multiselect', required: true, options: LANGUAGES },
      { name: 'ci', label: 'CI systems', type: 'multiselect', required: true, options: CI_SYSTEMS },
    ],
  },
  {
    id: 'special-systems',
    title: 'Special systems',
    description: 'Systems that usually need extra care. All optional.',
    fields: [
      { name: 'hsms', label: 'Hardware security modules (HSMs)', type: 'checkbox' },
      { name: 'mainframes', label: 'Mainframes', type: 'checkbox' },
      { name: 'otIcs', label: 'OT / ICS (operational technology)', type: 'checkbox' },
      { name: 'paymentSystems', label: 'Payment systems', type: 'checkbox' },
      { name: 'notes', label: 'Notes', type: 'textarea' },
    ],
  },
  {
    id: 'existing-tools',
    title: 'Existing tools',
    description: 'Tools you already run, so we can reuse them instead of duplicating work. All optional.',
    fields: [
      { name: 'guardium', label: 'We already use IBM Guardium', type: 'checkbox' },
      { name: 'siem', label: 'SIEM', type: 'select', options: SIEMS },
      { name: 'cmdb', label: 'CMDB', type: 'select', options: CMDBS },
      { name: 'vulnScanners', label: 'Vulnerability scanners', type: 'multiselect', options: VULN_SCANNERS },
    ],
  },
  {
    id: 'recommendation',
    title: 'Recommendation',
    description: 'Collectors we suggest based on your answers. This step is read-only.',
    fields: [],
    derived: true,
  },
  {
    id: 'install-verify',
    title: 'Install and verify',
    description: 'Choose how you will install the collectors and track whether data is arriving.',
    fields: [
      { name: 'methods', label: 'Install methods', type: 'multiselect', required: true, options: INSTALL_METHODS },
      {
        name: 'verification',
        label: 'Verification status',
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

export interface ValidationError {
  field: string
  message: string
}

function isBlank(value: AnswerValue | undefined): boolean {
  if (value === undefined || value === null) return true
  if (typeof value === 'string') return value.trim() === ''
  if (Array.isArray(value)) return value.length === 0
  return false
}

function validateField(field: FieldDef, value: AnswerValue | undefined): ValidationError | null {
  const label = field.label
  switch (field.type) {
    case 'text':
    case 'textarea':
      if (field.required && isBlank(value)) return { field: field.name, message: `${label} is required.` }
      return null
    case 'select': {
      if (isBlank(value)) {
        return field.required ? { field: field.name, message: `${label} is required.` } : null
      }
      const allowed = (field.options ?? []).map((o) => o.value)
      if (typeof value !== 'string' || !allowed.includes(value)) {
        return { field: field.name, message: `${label} has an unknown value.` }
      }
      return null
    }
    case 'multiselect': {
      if (field.required && isBlank(value)) {
        return { field: field.name, message: `${label}: choose at least one.` }
      }
      if (Array.isArray(value)) {
        const allowed = (field.options ?? []).map((o) => o.value)
        if (value.some((v) => !allowed.includes(v))) {
          return { field: field.name, message: `${label} has an unknown value.` }
        }
      }
      return null
    }
    case 'number': {
      if (value === null || value === undefined) {
        return field.required ? { field: field.name, message: `${label} is required.` } : null
      }
      const min = field.min ?? 0
      if (typeof value !== 'number' || !Number.isInteger(value) || value < min) {
        return { field: field.name, message: `${label} must be a whole number of at least ${min}.` }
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
      errors.push({ field: 'cloud', message: 'Select at least one place where your systems run.' })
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
  name: string
  tools: string[]
  /** True only when the platform cannot build an inventory without it. */
  required: boolean
  reasons: string[]
}

export interface Recommendation {
  collectors: Collector[]
  /** Advice that is not a collector (manual follow-ups for special systems). */
  notes: string[]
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
  const notes: string[] = []

  if (!cloud && !onPrem) return { collectors, notes }

  // Host agent: the one collector the inventory depends on.
  const agentReasons: string[] = []
  if (cloud) agentReasons.push('Cloud virtual machines and container hosts need a software inventory.')
  if (onPrem) agentReasons.push('On-premises servers need a software inventory.')
  if (state.code.ci.some((c) => c !== 'none')) {
    agentReasons.push('Syft can also run as a CI step to inventory build artefacts.')
  }
  collectors.push({
    id: 'host-agent',
    name: 'Host agent',
    tools: ['Syft', 'CBOMkit-theia'],
    required: true,
    reasons: agentReasons,
  })

  // TLS scanning applies to anything that serves TLS; useful but not required.
  collectors.push({
    id: 'tls-scanner',
    name: 'TLS endpoint scanner',
    tools: ['testssl.sh'],
    required: false,
    reasons: ['Checks the protocols and certificates your TLS endpoints actually offer.'],
  })

  // Network sensor: on-prem segments, VPNs, or systems where an agent cannot be installed.
  const sensorReasons: string[] = []
  if (onPrem && (state['on-prem'].networkSegments ?? 0) >= 1) {
    sensorReasons.push('Passive monitoring of on-premises network segments shows crypto in use on the wire.')
  }
  if (onPrem && state['on-prem'].vpns) {
    sensorReasons.push('VPN traffic is a common place for long-lived, quantum-vulnerable key exchange.')
  }
  if (special.otIcs) sensorReasons.push('OT / ICS systems rarely allow agents; passive observation avoids touching them.')
  if (special.mainframes) sensorReasons.push('Mainframes are usually easier to observe on the network than to install on.')
  if (sensorReasons.length > 0) {
    collectors.push({
      id: 'network-sensor',
      name: 'Network sensor',
      tools: ['Zeek'],
      required: false,
      reasons: sensorReasons,
    })
  }

  // Vulnerability matching of the inventoried components.
  const grypeReasons = ['Matches inventoried software against known vulnerabilities.']
  if (tools.vulnScanners.some((s) => s !== 'none')) {
    grypeReasons.push('Your existing scanners can stay; this only matches components found by the agent.')
  }
  collectors.push({
    id: 'vuln-scanner',
    name: 'Vulnerability matcher',
    tools: ['Grype'],
    required: false,
    reasons: grypeReasons,
  })

  // Guardium connector only for organisations that already have Guardium.
  if (tools.guardium) {
    collectors.push({
      id: 'guardium-connector',
      name: 'Guardium connector',
      tools: ['Guardium connector'],
      required: false,
      reasons: ['You already run Guardium; import from it instead of collecting the same data twice.'],
    })
  }

  if (special.hsms) notes.push('HSMs: key inventories usually need an export from the vendor tooling; plan a manual review.')
  if (special.mainframes) notes.push('Mainframes: plan a manual review of cryptographic configuration.')
  if (special.otIcs) notes.push('OT / ICS: agree a change window and scope with the plant owners before any active scanning.')
  if (special.paymentSystems) notes.push('Payment systems: involve your payment compliance team before scanning.')

  return { collectors, notes }
}
