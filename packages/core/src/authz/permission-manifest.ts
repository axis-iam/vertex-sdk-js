import { parseManagementJson } from '../client/organization-http.js'
import { PortalOpenApiTokenError } from '../client/portal-open-api-error.js'
import { parseMachineToken } from '../client/user-directory-http.js'

export const PERMISSIONS_SYNC_SCOPE = 'permissions:sync' as const

export type PermissionManifestMode = 'validate' | 'upsert'
export type PermissionManifestOperation = 'CREATE' | 'UPDATE' | 'UNCHANGED' | 'RESURRECT' | 'CONFLICT'
export type PermissionManifestDriftKind = 'MANUAL_COLLISION' | 'CODE_PROVENANCE_MISSING' | 'CODE_OWNER_COLLISION' | 'ABSENT_DECLARATION'
export type PermissionManifestSource = 'CODE' | 'MANUAL'

export interface PermissionManifestDeclaration {
  resource: string
  action: string
  name: string
  description: string | null
}

export interface PermissionManifest {
  manifestId: string
  revision: string
  permissions: readonly PermissionManifestDeclaration[]
}

export interface PreparedPermissionManifest extends PermissionManifest {
  mode: PermissionManifestMode
  fingerprint: string
  permissions: readonly PermissionManifestDeclaration[]
}

export interface PermissionManifestItem {
  key: string
  operation: PermissionManifestOperation
  reason: 'DECLARATION_ACCEPTED' | Exclude<PermissionManifestDriftKind, 'ABSENT_DECLARATION'>
}

export interface PermissionManifestDrift {
  key: string
  kind: PermissionManifestDriftKind
  source: PermissionManifestSource
}

export interface PermissionManifestCounts {
  created: number
  updated: number
  unchanged: number
  resurrected: number
  conflict: number
  drift: number
}

export interface PermissionManifestResult {
  mode: PermissionManifestMode
  manifestId: string
  revision: string
  fingerprint: string
  applied: boolean
  results: readonly PermissionManifestItem[]
  drift: readonly PermissionManifestDrift[]
  counts: PermissionManifestCounts
}

export interface PermissionManifestClientConfig {
  issuerEndpoint: string
  portalApiEndpoint: string
  clientId: string
  clientSecret: string
  timeoutMs?: number
  tokenSkewSeconds?: number
  maxRetries?: number
  maxRetryDelayMs?: number
  commandTimeoutMs?: number
  observer?: (event: PermissionManifestObservation) => void
}

export interface PermissionManifestObservation { mode: PermissionManifestMode; outcome: 'SUCCESS' | 'ERROR'; status: number; durationMs: number }

export interface PermissionManifestRequestOptions {
  signal?: AbortSignal
}

export type PermissionManifestStartupMode = 'DISABLED' | 'CI_VALIDATE' | 'DEPLOYMENT_UPSERT' | 'DEVELOPMENT_STARTUP'
export type PermissionManifestFailurePolicy = 'FAIL_FAST' | 'CONTINUE'

export interface PermissionManifestStartupOptions {
  mode?: PermissionManifestStartupMode
  failurePolicy?: PermissionManifestFailurePolicy
  idempotencyKey?: string
  onContinueError?: (event: PermissionManifestContinueEvent) => void
  signal?: AbortSignal
}

export interface PermissionManifestContinueEvent {
  mode: 'DEVELOPMENT_STARTUP'
  outcome: 'CONTINUED'
  status: number
  code: string
}

export interface PermissionManifestStartupResult {
  /** True once this invocation enters the issuer or Portal transport, even if sending fails. */
  networkAttempted: boolean
  continued: boolean
  result: PermissionManifestResult | null
}

// Keep the attempt local to one startup, including when the client uses the other module format.
const STARTUP_ATTEMPT = Symbol.for('@axis-iam/vertex/permission-manifest/startup-attempt')
interface CommandOptions extends PermissionManifestRequestOptions {
  [STARTUP_ATTEMPT]?: { networkAttempted: boolean }
}

interface MachineToken {
  accessToken: string
  expiresAtMs: number
}

const MANIFEST_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/
const REVISION = /^[A-Za-z0-9._:@/+~-]{1,128}$/
const SEGMENT = /^[a-z0-9_-]{1,128}$/
const SHA256 = /^[0-9a-f]{64}$/
const IDEMPOTENCY_KEY = /^[\x21-\x7e]{8,128}$/
const RETRY_STATUSES = new Set([408, 429, 502, 503, 504])
const OAUTH_ERRORS = new Set(['invalid_client', 'invalid_scope', 'invalid_request', 'unauthorized_client', 'unsupported_grant_type', 'invalid_grant', 'temporarily_unavailable', 'server_error'])
// Portal error strings can contain arbitrary diagnostics. Only publish known codes to callbacks and logs.
const CONTINUE_CODES = new Set([
  ...OAUTH_ERRORS, 'COMMAND_TIMEOUT', 'INVALID_JSON_RESPONSE', 'INVALID_ERROR_RESPONSE', 'INVALID_MANIFEST_RESPONSE',
  'INVALID_TOKEN_SCOPE', 'INVALID_TOKEN_RESPONSE', 'CONFLICT', 'DENIED', 'UNAVAILABLE',
  'MANUAL_COLLISION', 'CODE_OWNER_COLLISION', 'CODE_PROVENANCE_MISSING', 'DUPLICATE_PERMISSION_KEY',
  'IDEMPOTENCY_CAPACITY_EXCEEDED', 'IDEMPOTENCY_KEY_REQUIRED', 'IDEMPOTENCY_KEY_REUSED',
  'INVALID_MANIFEST_FINGERPRINT', 'INVALID_MANIFEST_ID', 'INVALID_MANIFEST_MODE', 'INVALID_MANIFEST_REVISION',
  'INVALID_MANIFEST_STRING', 'INVALID_PERMISSION_KEY', 'MANIFEST_FINGERPRINT_MISMATCH', 'MANIFEST_NOT_CANONICAL',
  'MANIFEST_SIZE_EXCEEDED', 'MANIFEST_STRING_NOT_NFC', 'PERMISSION_MANIFEST_MACHINE_TOKEN_REJECTED',
  'PERMISSION_MANIFEST_MACHINE_TOKEN_REQUIRED', 'PERMISSION_MANIFEST_NOT_FOUND', 'PERMISSION_SYNC_CONCURRENT_MODIFICATION',
  'BROWSER_MUTATION_FORBIDDEN', 'RATE_LIMITED', 'RATE_LIMIT_UNAVAILABLE',
])
const OPERATIONS = new Set<PermissionManifestOperation>(['CREATE', 'UPDATE', 'UNCHANGED', 'RESURRECT', 'CONFLICT'])
const ITEM_REASONS = new Set<PermissionManifestItem['reason']>(['DECLARATION_ACCEPTED', 'MANUAL_COLLISION', 'CODE_PROVENANCE_MISSING', 'CODE_OWNER_COLLISION'])
const DRIFT_KINDS = new Set<PermissionManifestDriftKind>(['MANUAL_COLLISION', 'CODE_PROVENANCE_MISSING', 'CODE_OWNER_COLLISION', 'ABSENT_DECLARATION'])
const SOURCES = new Set<PermissionManifestSource>(['CODE', 'MANUAL'])

export class PermissionManifestError extends Error {
  readonly status: number
  readonly code: string
  readonly correlationId?: string
  readonly retryAfterSeconds?: number
  readonly details: unknown

  constructor(message: string, status: number, code: string, details?: unknown, correlationId?: string, retryAfterSeconds?: number) {
    super(message)
    this.name = 'PermissionManifestError'
    this.status = status
    this.code = code
    this.details = details
    this.correlationId = correlationId
    this.retryAfterSeconds = retryAfterSeconds
  }

  static fromResponse(status: number, body: unknown, retryAfter: string | null): PermissionManifestError {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return new PermissionManifestError('Invalid permission manifest error response', status, 'INVALID_ERROR_RESPONSE')
    const payload = body as Record<string, unknown>
    if (!exactKeys(payload, ['status', 'error', 'message', 'timestamp'], ['details', 'correlationId']) || payload.status !== status || typeof payload.error !== 'string' || !payload.error
      || typeof payload.message !== 'string' || !payload.message || typeof payload.timestamp !== 'string' || !payload.timestamp
      || (payload.correlationId !== undefined && (typeof payload.correlationId !== 'string' || !payload.correlationId))) {
      return new PermissionManifestError('Invalid permission manifest error response', status, 'INVALID_ERROR_RESPONSE')
    }
    return new PermissionManifestError(payload.message, status, payload.error, body, payload.correlationId, parseRetryAfter(retryAfter))
  }
}

export async function preparePermissionManifest(manifest: PermissionManifest, mode: PermissionManifestMode): Promise<PreparedPermissionManifest> {
  if (mode !== 'validate' && mode !== 'upsert') throw new TypeError('permission manifest mode must be validate or upsert')
  if (!MANIFEST_ID.test(manifest.manifestId)) throw new TypeError('permission manifest manifestId is invalid')
  if (!REVISION.test(manifest.revision)) throw new TypeError('permission manifest revision is invalid')
  if (!Array.isArray(manifest.permissions) || manifest.permissions.length > 1000) throw new TypeError('permission manifest permissions must contain at most 1000 declarations')

  const { manifestId, revision } = manifest
  const permissions = manifest.permissions.map(validateDeclaration).sort((left, right) => compareKeys(key(left), key(right)))
  for (let index = 1; index < permissions.length; index += 1) {
    if (key(permissions[index - 1]!) === key(permissions[index]!)) throw new TypeError('permission manifest contains a duplicate permission key')
  }
  const fingerprint = await sha256(canonicalManifest(permissions))
  return { mode, manifestId, revision, fingerprint, permissions }
}

export async function permissionDeclarationRevision(declaration: PermissionManifestDeclaration): Promise<string> {
  return sha256(canonicalDeclaration(validateDeclaration(declaration)))
}

export class PermissionManifestClient {
  private readonly issuerEndpoint: string
  private readonly portalApiEndpoint: string
  private readonly clientId: string
  private readonly clientSecret: string
  private readonly timeoutMs: number
  private readonly tokenSkewSeconds: number
  private readonly maxRetries: number
  private readonly maxRetryDelayMs: number
  private readonly commandTimeoutMs: number
  private readonly observer?: (event: PermissionManifestObservation) => void
  private cache: { token?: MachineToken } = {}

  constructor(config: PermissionManifestClientConfig) {
    this.issuerEndpoint = endpoint(config.issuerEndpoint, 'issuerEndpoint')
    this.portalApiEndpoint = endpoint(config.portalApiEndpoint, 'portalApiEndpoint')
    this.clientId = required(config.clientId, 'clientId')
    this.clientSecret = required(config.clientSecret, 'clientSecret')
    this.timeoutMs = positive(config.timeoutMs ?? 5000, 'timeoutMs')
    this.tokenSkewSeconds = nonNegative(config.tokenSkewSeconds ?? 30, 'tokenSkewSeconds')
    this.maxRetries = nonNegativeInteger(config.maxRetries ?? 2, 'maxRetries')
    this.maxRetryDelayMs = positive(config.maxRetryDelayMs ?? 5000, 'maxRetryDelayMs')
    this.commandTimeoutMs = positive(config.commandTimeoutMs ?? 15000, 'commandTimeoutMs')
    this.observer = config.observer
    if (this.timeoutMs > 5000 || this.commandTimeoutMs > 15000) throw new TypeError('permission manifest timeout exceeds the frozen contract')
  }

  clearTokenCache(): void { this.cache = {} }

  async validate(manifest: PermissionManifest, options: PermissionManifestRequestOptions = {}): Promise<PermissionManifestResult> {
    return this.execute(manifest, 'validate', undefined, options)
  }

  async upsert(manifest: PermissionManifest, idempotencyKey: string, options: PermissionManifestRequestOptions = {}): Promise<PermissionManifestResult> {
    requireIdempotencyKey(idempotencyKey)
    return this.execute(manifest, 'upsert', idempotencyKey, options)
  }

  private async execute(manifest: PermissionManifest, mode: PermissionManifestMode, idempotencyKey: string | undefined, options: CommandOptions) {
    const started = performance.now()
    const budget: CommandBudget = {
      attempts: 3, deadline: started + this.commandTimeoutMs, signal: options.signal,
      startup: options[STARTUP_ATTEMPT],
    }
    const prepared = await preparePermissionManifest(manifest, mode)
    let result: PermissionManifestResult
    try {
      const token = await this.machineToken(budget)
      const headers: Record<string, string> = { Authorization: `Bearer ${token.accessToken}`, 'Content-Type': 'application/json', Accept: 'application/json' }
      if (idempotencyKey !== undefined) headers['Idempotency-Key'] = idempotencyKey
      const url = this.portalApiEndpoint + '/open/v1/permission-manifests:sync'
      result = await this.requestWithRetry(url, { headers, body: JSON.stringify(prepared) }, budget, (response, bytes) => {
        const body = parseBody(response, bytes, 'manifest')
        if (response.status !== 200) throw PermissionManifestError.fromResponse(response.status, body, response.headers.get('Retry-After'))
        return parseResult(body, prepared)
      })
    } catch (error) {
      const status = error instanceof PermissionManifestError ? error.status : 0
      notify(this.observer, { mode, outcome: 'ERROR', status, durationMs: performance.now() - started })
      throw error
    }
    notify(this.observer, { mode, outcome: 'SUCCESS', status: 200, durationMs: performance.now() - started })
    return result
  }

  private async machineToken(budget: CommandBudget): Promise<MachineToken> {
    const cache = this.cache
    if (cache.token && cache.token.expiresAtMs > Date.now()) return cache.token
    const body = new URLSearchParams({ grant_type: 'client_credentials', scope: PERMISSIONS_SYNC_SCOPE })
    const token = await this.requestWithRetry(this.issuerEndpoint + '/oauth2/token', {
      headers: { Authorization: 'Basic ' + basicAuth(this.clientId, this.clientSecret), 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: body.toString(),
    }, budget, parseToken)
    checkDeadline(budget)
    const issued = { accessToken: token.accessToken, expiresAtMs: Date.now() + Math.max(0, token.expiresIn - this.tokenSkewSeconds) * 1000 }
    // Clearing detaches outstanding issuances. A later completion cannot replace a newer cached ticket.
    if (cache === this.cache) this.cache = { token: issued }
    return issued
  }

  private async requestWithRetry<T>(url: string, request: ManifestRequest, budget: CommandBudget, decode: Decoder<T>): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      checkDeadline(budget)
      if (budget.attempts === 0) throw timeoutError()
      budget.attempts--
      const canRetry = attempt < this.maxRetries && budget.attempts > 0
      const deadline = Math.min(budget.deadline, performance.now() + this.timeoutMs)
      const result = await sendAttempt(url, request, budget, deadline, canRetry, decode)
      if (!result.retry) return result.value
      const hint = result.retryAfterSeconds
      const delay = hint === undefined ? 250 * (2 ** attempt) : hint * 1000
      await waitWithinBudget(Math.min(delay, this.maxRetryDelayMs), budget)
    }
  }
}

interface CommandBudget {
  attempts: number
  deadline: number
  signal?: AbortSignal
  startup?: CommandOptions[typeof STARTUP_ATTEMPT]
}
interface ManifestRequest { headers: Record<string, string>; body: string }
type Decoder<T> = (response: Response, bytes: ArrayBuffer) => T

type Attempt<T> = { retry: false; value: T } | { retry: true; retryAfterSeconds?: number }

async function sendAttempt<T>(url: string, request: ManifestRequest, budget: CommandBudget, deadline: number,
  canRetry: boolean, decode: Decoder<T>): Promise<Attempt<T>> {
  const controller = new AbortController()
  const cancel = () => controller.abort(budget.signal?.reason)
  const timer = setTimeout(() => controller.abort(timeoutError()), Math.ceil(deadline - performance.now()))
  budget.signal?.addEventListener('abort', cancel, { once: true })
  // Bound both awaits even when a custom fetch implementation ignores the signal.
  const interrupted = new Promise<never>((_, reject) => {
    controller.signal.onabort = () => reject(controller.signal.reason)
  })
  let response: Response | undefined
  try {
    // A fresh one-shot body prevents Node fetch from replaying a POST on 421.
    const body = new Blob([request.body])
    const init: RequestInit & { duplex: 'half' } = {
      method: 'POST', headers: { ...request.headers, 'Content-Length': String(body.size) },
      body: body.stream(), duplex: 'half', redirect: 'manual', credentials: 'omit', signal: controller.signal,
    }
    checkDeadline(budget, deadline)
    if (budget.startup) budget.startup.networkAttempted = true
    response = await Promise.race([fetch(url, init), interrupted])
    checkDeadline(budget, deadline)
    if (canRetry && RETRY_STATUSES.has(response.status)) {
      return { retry: true, retryAfterSeconds: parseRetryAfter(response.headers.get('Retry-After')) }
    }
    const bytes = await Promise.race([response.arrayBuffer(), interrupted])
    checkDeadline(budget, deadline)
    const value = decode(response, bytes)
    checkDeadline(budget, deadline)
    return { retry: false, value }
  } catch (error) {
    checkDeadline(budget, deadline)
    if (controller.signal.aborted) throw controller.signal.reason
    if (error instanceof PermissionManifestError) throw error
    if (response) {
      const hint = parseRetryAfter(response.headers.get('Retry-After'))
      throw new PermissionManifestError('Incomplete permission manifest response', response.status, 'INVALID_JSON_RESPONSE', undefined, undefined, hint)
    }
    if (!canRetry) throw error
    return { retry: true }
  } finally {
    clearTimeout(timer)
    controller.signal.onabort = null
    if (response && !response.bodyUsed) controller.abort()
    budget.signal?.removeEventListener('abort', cancel)
  }
}

// Notifications are best effort. Neither a synchronous throw nor a rejected promise changes the command.
function notify<T>(callback: ((event: T) => void) | undefined, event: T): void {
  if (!callback) return
  try {
    void Promise.resolve(callback(event)).catch(() => undefined)
  } catch {
    // The command has already settled.
  }
}

function continueEvent(error: unknown): PermissionManifestContinueEvent {
  const event: PermissionManifestContinueEvent = {
    mode: 'DEVELOPMENT_STARTUP', outcome: 'CONTINUED', status: 0, code: 'UNEXPECTED_ERROR',
  }
  if (error instanceof PermissionManifestError) {
    event.status = error.status
    event.code = CONTINUE_CODES.has(error.code) ? error.code : 'INVALID_ERROR_RESPONSE'
  }
  return event
}

export async function runPermissionManifestStartup(client: PermissionManifestClient, manifest: PermissionManifest, options: PermissionManifestStartupOptions = {}): Promise<PermissionManifestStartupResult> {
  const mode = options.mode ?? 'DISABLED'
  if (mode === 'DISABLED') return { networkAttempted: false, continued: false, result: null }
  if (mode === 'DEVELOPMENT_STARTUP') {
    if (options.failurePolicy !== 'FAIL_FAST' && options.failurePolicy !== 'CONTINUE') throw new TypeError('DEVELOPMENT_STARTUP requires explicit failurePolicy')
    if (options.failurePolicy === 'CONTINUE' && typeof options.onContinueError !== 'function') throw new TypeError('DEVELOPMENT_STARTUP with CONTINUE requires onContinueError')
  } else if (mode !== 'CI_VALIDATE' && mode !== 'DEPLOYMENT_UPSERT') {
    throw new TypeError('unknown permission manifest startup mode')
  }
  const attempt = { networkAttempted: false }
  const request: CommandOptions = { signal: options.signal, [STARTUP_ATTEMPT]: attempt }
  const onContinue = mode === 'DEVELOPMENT_STARTUP' && options.failurePolicy === 'CONTINUE' ? options.onContinueError : undefined
  try {
    const result = mode === 'CI_VALIDATE'
      ? await client.validate(manifest, request)
      : await client.upsert(manifest, requireStartupIdempotencyKey(options.idempotencyKey), request)
    return { networkAttempted: attempt.networkAttempted, continued: false, result }
  } catch (error) {
    if (!onContinue) throw error
    notify(onContinue, continueEvent(error))
    return { networkAttempted: attempt.networkAttempted, continued: true, result: null }
  }
}

function validateDeclaration(value: PermissionManifestDeclaration): PermissionManifestDeclaration {
  if (!value || !SEGMENT.test(value.resource) || !SEGMENT.test(value.action)) throw new TypeError('permission manifest contains an invalid concrete permission key')
  validateText(value.name, 128, 'name')
  if (value.description !== null) validateText(value.description, 512, 'description')
  for (const [field, text] of Object.entries(value)) {
    if (typeof text === 'string') requireNfc(text, field)
  }
  return { resource: value.resource, action: value.action, name: value.name, description: value.description }
}

function validateText(value: string, max: number, field: string): void {
  if (typeof value !== 'string' || !value || value.length > max || value.trim() !== value || /[\u0000-\u001f\u007f-\u009f]/.test(value)) throw new TypeError(`permission manifest ${field} is invalid`)
}

function requireNfc(value: string, field: string): void {
  if (value.normalize('NFC') !== value || /[\ud800-\udfff]/u.test(value.replace(/[\ud800-\udbff][\udc00-\udfff]/g, ''))) throw new TypeError(`permission manifest ${field} must already be NFC and valid Unicode`)
}

function canonicalManifest(permissions: readonly PermissionManifestDeclaration[]): string {
  return `{"permissions":[${permissions.map(canonicalDeclaration).join(',')}]}`
}

function canonicalDeclaration(value: PermissionManifestDeclaration): string {
  return `{"action":${JSON.stringify(value.action)},"description":${value.description === null ? 'null' : JSON.stringify(value.description)},"name":${JSON.stringify(value.name)},"resource":${JSON.stringify(value.resource)}}`
}

function parseResult(value: unknown, request: PreparedPermissionManifest): PermissionManifestResult {
  if (!isRecord(value)) throw invalidResult(value)
  const payload = value
  if (!exactKeys(payload, ['mode', 'manifestId', 'revision', 'fingerprint', 'applied', 'results', 'drift', 'counts']) || (payload.mode !== 'validate' && payload.mode !== 'upsert') || payload.mode !== request.mode || payload.manifestId !== request.manifestId
    || payload.revision !== request.revision || payload.fingerprint !== request.fingerprint || !SHA256.test(payload.fingerprint as string)
    || typeof payload.applied !== 'boolean' || payload.applied !== (request.mode === 'upsert') || !Array.isArray(payload.results) || !Array.isArray(payload.drift)) {
    throw new PermissionManifestError('Invalid permission manifest result', 0, 'INVALID_MANIFEST_RESPONSE', value)
  }
  const results = payload.results.map(parseItem)
  const drift = payload.drift.map(parseDrift)
  if (results.length !== request.permissions.length || results.some((item, index) => item.key !== key(request.permissions[index]!)) ||
      !isStrictlySorted(drift.map((item) => item.key))) throw invalidResult(value)
  if (!matchesDrift(results, drift, payload.applied)) throw invalidResult(value)
  if (!isRecord(payload.counts)) throw invalidResult(value)
  const countsPayload = payload.counts
  if (!exactKeys(countsPayload, ['created', 'updated', 'unchanged', 'resurrected', 'conflict', 'drift'])) throw invalidResult(value)
  const counts: PermissionManifestCounts = {
    created: count(countsPayload.created), updated: count(countsPayload.updated), unchanged: count(countsPayload.unchanged),
    resurrected: count(countsPayload.resurrected), conflict: count(countsPayload.conflict), drift: count(countsPayload.drift),
  }
  const actual = { created: 0, updated: 0, unchanged: 0, resurrected: 0, conflict: 0, drift: drift.length }
  for (const item of results) actual[operationCount(item.operation)] += 1
  if (Object.keys(actual).some((field) => actual[field as keyof typeof actual] !== counts[field as keyof PermissionManifestCounts])) throw invalidResult(value)
  return { mode: payload.mode, manifestId: request.manifestId, revision: request.revision, fingerprint: request.fingerprint, applied: payload.applied, results, drift, counts }
}

function matchesDrift(results: PermissionManifestItem[], drift: PermissionManifestDrift[], applied: boolean): boolean {
  const byKey = new Map(drift.map(entry => [entry.key, entry]))
  for (const item of results) {
    const entry = byKey.get(item.key)
    if (item.operation !== 'CONFLICT') {
      if (item.reason !== 'DECLARATION_ACCEPTED' || entry) return false
      continue
    }
    if (applied || entry?.kind !== item.reason) return false
    const source = item.reason === 'MANUAL_COLLISION' ? 'MANUAL' : 'CODE'
    if (entry.source !== source) return false
    byKey.delete(item.key)
  }
  // Only permissions outside this declaration set can remain in the drift report.
  for (const entry of byKey.values()) {
    if (entry.kind !== 'ABSENT_DECLARATION' || entry.source !== 'CODE') return false
  }
  return true
}

function parseItem(value: unknown): PermissionManifestItem {
  if (!isRecord(value)) throw invalidResult(value)
  const payload = value
  if (!exactKeys(payload, ['key', 'operation', 'reason']) || typeof payload.key !== 'string' || !validKey(payload.key) || !OPERATIONS.has(payload.operation as PermissionManifestOperation) || !ITEM_REASONS.has(payload.reason as PermissionManifestItem['reason'])) throw invalidResult(value)
  return { key: payload.key, operation: payload.operation as PermissionManifestOperation, reason: payload.reason as PermissionManifestItem['reason'] }
}

function parseDrift(value: unknown): PermissionManifestDrift {
  if (!isRecord(value)) throw invalidResult(value)
  const payload = value
  if (!exactKeys(payload, ['key', 'kind', 'source']) || typeof payload.key !== 'string' || !validKey(payload.key) || !DRIFT_KINDS.has(payload.kind as PermissionManifestDriftKind) || !SOURCES.has(payload.source as PermissionManifestSource)) throw invalidResult(value)
  return { key: payload.key, kind: payload.kind as PermissionManifestDriftKind, source: payload.source as PermissionManifestSource }
}

function operationCount(operation: PermissionManifestOperation): Exclude<keyof PermissionManifestCounts, 'drift'> {
  const mapping: Record<PermissionManifestOperation, Exclude<keyof PermissionManifestCounts, 'drift'>> = {
    CREATE: 'created', UPDATE: 'updated', UNCHANGED: 'unchanged', RESURRECT: 'resurrected', CONFLICT: 'conflict',
  }
  return mapping[operation]
}

function count(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw invalidResult(value)
  return value
}

function validKey(value: string): boolean { const parts = value.split(':'); return parts.length === 2 && SEGMENT.test(parts[0]!) && SEGMENT.test(parts[1]!) }
function isStrictlySorted(values: readonly string[]): boolean { return values.every((value, index) => index === 0 || values[index - 1]! < value) }
function invalidResult(value: unknown): PermissionManifestError { return new PermissionManifestError('Invalid permission manifest result', 0, 'INVALID_MANIFEST_RESPONSE', value) }
function key(value: PermissionManifestDeclaration): string { return `${value.resource}:${value.action}` }
function compareKeys(left: string, right: string): number { return left < right ? -1 : left > right ? 1 : 0 }
async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}
function isRecord(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value) }
function exactKeys(value: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean { const allowed = new Set([...required, ...optional]); return required.every(key => Object.prototype.hasOwnProperty.call(value, key)) && Object.keys(value).every(key => allowed.has(key)) }
function endpoint(value: string, field: string): string { return required(value, field).replace(/\/+$/, '') }
function required(value: string, field: string): string { if (typeof value !== 'string' || !value.trim()) throw new TypeError(`permission manifest ${field} is required`); return value.trim() }
function positive(value: number, field: string): number { if (!Number.isFinite(value) || value <= 0) throw new TypeError(`permission manifest ${field} must be positive`); return value }
function nonNegative(value: number, field: string): number { if (!Number.isFinite(value) || value < 0) throw new TypeError(`permission manifest ${field} must be non-negative`); return value }
function nonNegativeInteger(value: number, field: string): number { if (!Number.isSafeInteger(value) || value < 0) throw new TypeError(`permission manifest ${field} must be a non-negative integer`); return value }
function requireIdempotencyKey(value: string): void { if (typeof value !== 'string' || !IDEMPOTENCY_KEY.test(value)) throw new TypeError('Idempotency-Key must be 8-128 visible ASCII characters') }
function requireStartupIdempotencyKey(value: string | undefined): string { if (value === undefined) throw new TypeError('permission manifest upsert requires idempotencyKey'); requireIdempotencyKey(value); return value }
function parseRetryAfter(value: string | null): number | undefined { if (value === null || !/^[1-9][0-9]{0,4}$/.test(value)) return undefined; const seconds = Number(value); return seconds <= 86400 ? seconds : undefined }
function basicAuth(clientId: string, clientSecret: string): string {
  const bytes = new TextEncoder().encode(`${clientId}:${clientSecret}`)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}
function parseBody(response: Response, bytes: ArrayBuffer, target: 'token' | 'manifest'): unknown {
  const { status } = response
  const hint = parseRetryAfter(response.headers.get('Retry-After'))
  if (status >= 300 && status < 400) {
    throw new PermissionManifestError('Permission manifest redirect rejected', status, 'INVALID_ERROR_RESPONSE', undefined, undefined, hint)
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    return parseManagementJson(text)
  } catch (error) {
    if (target === 'manifest' && status === 200 && error instanceof SyntaxError && error.message.startsWith('duplicate JSON member')) {
      throw invalidResult(undefined)
    }
    throw new PermissionManifestError('IAM returned malformed JSON', status, 'INVALID_JSON_RESPONSE', undefined, undefined, hint)
  }
}

function parseToken(response: Response, bytes: ArrayBuffer) {
  const body = parseBody(response, bytes, 'token')
  const { status } = response
  const hint = parseRetryAfter(response.headers.get('Retry-After'))
  const failure = (code: string) => new PermissionManifestError('Permission manifest machine token request failed', status, code, undefined, undefined, hint)
  if (!response.ok) {
    if (isRecord(body) && typeof body.error === 'string' && OAUTH_ERRORS.has(body.error) &&
        Object.keys(body).every(field => ['error', 'error_description', 'error_uri'].includes(field) && typeof body[field] === 'string')) {
      throw failure(body.error)
    }
    throw failure('INVALID_ERROR_RESPONSE')
  }
  if (status !== 200 || response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
    throw failure('INVALID_TOKEN_RESPONSE')
  }
  try {
    return parseMachineToken(body, PERMISSIONS_SYNC_SCOPE, 'required')
  } catch (error) {
    if (!(error instanceof PortalOpenApiTokenError)) throw error
    throw failure(error.code === 'invalid_scope' ? 'INVALID_TOKEN_SCOPE' : 'INVALID_TOKEN_RESPONSE')
  }
}

function timeoutError(): PermissionManifestError {
  return new PermissionManifestError('Permission manifest command budget exhausted', 0, 'COMMAND_TIMEOUT')
}

function checkDeadline(budget: CommandBudget, deadline = budget.deadline): void {
  if (budget.signal?.aborted) throw budget.signal.reason
  if (performance.now() >= deadline) throw timeoutError()
}

async function waitWithinBudget(ms: number, budget: CommandBudget): Promise<void> {
  checkDeadline(budget)
  if (performance.now() + ms >= budget.deadline) throw timeoutError()
  const { signal } = budget
  await new Promise<void>((resolve, reject) => {
    const cancel = () => {
      clearTimeout(timer)
      reject(signal?.reason)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', cancel)
      resolve()
    }, ms)
    signal?.addEventListener('abort', cancel, { once: true })
  })
}
