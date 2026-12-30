import type { PrimaryAuthentication, MfaProofMethod } from './authentication-transaction.js'
import type { CreateIdentityOperation, CompleteIdentityOperation, IdentityProofPurpose, StartRegistration } from './identity.js'
import type { MfaOperationReauthentication, MfaOperationType } from './account-security-operations.js'
import { invitationSessionRoute } from './invitation-journeys.js'
import type { InvitationSessionRequest } from './invitation-journeys.js'
import { isInstant, isRecord } from './authorization-error.js'
import { exactRecord, parseStrictJSON } from './iam-client.js'

export class UnsupportedOperationError extends Error {
  readonly code = 'UNSUPPORTED_OPERATION'
  constructor() { super('This operation is unavailable in server_session mode'); this.name = 'UnsupportedOperationError' }
}
export class SessionTransportError extends Error {
  constructor(readonly code: string, readonly status = 0, readonly retryAfterSeconds?: number) { super(code); this.name = 'SessionTransportError' }
}

export interface CurrentAccountOrganization {
  organizationId: string
  name: string
  slug: string
  role: 'OWNER' | 'ADMIN' | 'MEMBER'
  joinedAt: string
  current: true
}

// Organization uses Java String.isBlank. Preserve the original text, including non-breaking spaces.
const javaBlank = /^[\t-\r\u001c-\u0020\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]*$/u
function organizationLabel(value: unknown): value is string {
  return typeof value === 'string' && !javaBlank.test(value) && !/[\u0000\ud800-\udfff]/u.test(value) && [...value].length <= 255
}

/** Decoded current selection from a SessionTransport. List entries may instead be non-current. */
export function parseCurrentAccountOrganization(value: unknown): CurrentAccountOrganization | null {
  if (value === null) return null
  const fields = ['organizationId', 'name', 'slug', 'role', 'joinedAt', 'current']
  let selection: Record<string, unknown>
  try {
    // Snapshot custom transport values here so a failing accessor cannot expose its error.
    selection = { ...exactRecord(value, fields, 'current organization') }
  } catch {
    throw new SessionTransportError('SESSION_RESPONSE_INVALID')
  }
  const { organizationId, name, slug, role, joinedAt, current } = selection
  if (typeof organizationId !== 'string' || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(organizationId) ||
      !organizationLabel(name) || !organizationLabel(slug) ||
      (role !== 'OWNER' && role !== 'ADMIN' && role !== 'MEMBER') ||
      typeof joinedAt !== 'string' || !joinedAt.endsWith('Z') || !isInstant(joinedAt) || current !== true) {
    throw new SessionTransportError('SESSION_RESPONSE_INVALID')
  }
  return { organizationId, name, slug, role, joinedAt, current }
}

// Only public Server and Console codes may cross the current organization error boundary.
const organizationErrorCodes = new Set([
  'BAD_REQUEST', 'UNAUTHORIZED', 'FORBIDDEN', 'NOT_FOUND', 'CONFLICT', 'INTERNAL_ERROR',
  'INVALID_TOKEN', 'TOKEN_REVOKED', 'SESSION_REVOKED', 'INVALID_AUTHENTICATION_CONTEXT', 'TOKEN_BINDING_REQUIRED',
  'AUTHORIZATION_UNAVAILABLE', 'SESSION_VALIDATION_UNAVAILABLE', 'TOKEN_REVOCATION_UNAVAILABLE',
  'TOO_MANY_REQUESTS', 'too_many_requests', 'invalid_client', 'invalid_grant',
  'CONSOLE_SESSION_REQUIRED', 'CONSOLE_SESSION_EXPIRED', 'CONSOLE_REAUTHENTICATION_REQUIRED',
  'CONSOLE_SESSION_CHANGED', 'CONSOLE_REQUEST_BINDING_REJECTED', 'CONSOLE_REQUEST_REJECTED',
  'CONSOLE_ROUTE_NOT_REGISTERED', 'CONSOLE_STEP_UP_NOT_REGISTERED', 'CONSOLE_QUERY_NOT_REGISTERED',
  'CONSOLE_HEADER_NOT_REGISTERED', 'CONSOLE_BODY_NOT_REGISTERED', 'CONSOLE_BODY_TOO_LARGE',
  'CONSOLE_CONTENT_TYPE_REQUIRED', 'CONSOLE_JSON_REQUIRED', 'CONSOLE_INVALID_JSON', 'CONSOLE_INVALID_MEDIA_TYPE',
  'CONSOLE_RESPONSE_TOO_LARGE', 'CONSOLE_UPSTREAM_REDIRECT_REJECTED',
  'CONSOLE_BUSINESS_UNAVAILABLE', 'CONSOLE_BUSINESS_INTERRUPTED',
  'IAM_CONSOLE_INVALID_RESPONSE', 'IAM_CONSOLE_OPERATION_REJECTED', 'IAM_CONSOLE_UNAVAILABLE', 'IAM_CONSOLE_INTERRUPTED',
])

/** Validate the HTTP envelope before a transport discards it or applies session metadata. */
export async function readCurrentAccountOrganization(response: Response): Promise<CurrentAccountOrganization | null> {
  const { status, headers } = response
  if (!response.ok) {
    const retry = headers.get('Retry-After')
    const seconds = retry !== null && /^\d+$/.test(retry) && Number.isSafeInteger(Number(retry)) ? Number(retry) : undefined
    const body: unknown = await response.json().catch(() => null)
    const code = isRecord(body) ? body.error ?? body.code : undefined
    const safeCode = typeof code === 'string' && organizationErrorCodes.has(code) ? code : 'SESSION_REQUEST_FAILED'
    throw new SessionTransportError(safeCode, status, seconds)
  }
  const media = headers.get('Content-Type')
  if (status !== 200 || !media || !/^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(media)) {
    // Reject at the headers without leaving an unread stream open or waiting for its producer.
    void response.body?.cancel().catch(() => {})
    throw new SessionTransportError('SESSION_RESPONSE_INVALID', status)
  }
  const bytes = await response.arrayBuffer().catch(() => { throw new SessionTransportError('SESSION_REQUEST_FAILED') })
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    return parseCurrentAccountOrganization(parseStrictJSON(text))
  } catch {
    // JSON parser diagnostics can contain private response bytes and field names.
    throw new SessionTransportError('SESSION_RESPONSE_INVALID', status)
  }
}

export type ProviderRegistrationProof =
  | { registrationGrantToken: string; registrationAccessCode?: never }
  | { registrationAccessCode: string; registrationGrantToken?: never }
  | { registrationGrantToken?: never; registrationAccessCode?: never }

/** Exact strict authorize DTO. Proofs gate registration; they never authenticate. */
export function providerAuthorization(providerId: string, proof: ProviderRegistrationProof = {}) {
  if (!providerId || Object.keys(proof).some(k => !['registrationGrantToken', 'registrationAccessCode'].includes(k)))
    throw new SessionTransportError('REGISTRATION_GRANT_INVALID')
  const { registrationGrantToken, registrationAccessCode } = proof
  if (registrationGrantToken !== undefined && registrationAccessCode !== undefined)
    throw new SessionTransportError('REGISTRATION_GRANT_INVALID')
  for (const [value, max] of [[registrationGrantToken, 2048], [registrationAccessCode, 128]] as const)
    if (value !== undefined && (typeof value !== 'string' || !value.trim() || value.length > max))
      throw new SessionTransportError('REGISTRATION_GRANT_INVALID')
  return { providerId, ...proof }
}

type EmptyAction = 'bootstrap' | 'session' | 'login' | 'complete' | 'cancel' | 'logout' | 'workspaces'
  | 'authMethods' | 'authPolicy' | 'profile' | 'security' | 'identifiers' | 'loginMethods' | 'providers'
  | 'sessions' | 'revokeOtherSessions' | 'organizations' | 'currentOrganization' | 'permissions'
  | 'mfaStatus' | 'credentials' | 'recoveryRemaining'
  | 'webauthnEnroll' | 'transfers' | 'mfaCapabilities'
export type SessionRequest =
  | InvitationSessionRequest
  | { action: EmptyAction; purposeRef?: string }
  | { action: 'authenticate'; body: PrimaryAuthentication }
  | { action: 'magic'; body: { transactionId: string; proof: string; state: string } }
  | { action: 'challenge'; body: { method: 'EMAIL_OTP' | 'SMS_OTP' | 'EMAIL_MAGIC_LINK'; identifier: PrimaryAuthentication['identifier'] } }
  | { action: 'authorize'; body: { providerId: string } & ProviderRegistrationProof }
  | { action: 'mfa'; body: { method: MfaProofMethod; code: string } }
  | { action: 'workspace'; body: { workspaceId: string; owner: string; version: number } }
  | { action: 'updateProfile'; body: { displayName?: string; avatarUrl?: string } }
  | { action: 'changePassword'; body: { currentPassword: string; newPassword: string }; purposeRef?: string }
  | { action: 'revokeSession' | 'removeCredential'; id: string; purposeRef?: string }
  | { action: 'switchOrganization'; body: { organizationId: string } }
  | { action: 'checkPermission'; body: { permission: string; organizationId?: string | null } }
  | { action: 'identityCreate'; body: CreateIdentityOperation | { type: 'ACCOUNT_DELETE'; expectedLoginMethodVersion: number; payload: Record<string, never> }; idempotencyKey: string }
  | { action: 'identityGet' | 'identityCancel'; ref: string }
  | { action: 'identityReauthenticate'; ref: string; body: { method: 'PASSWORD'; password: string } | { method: 'EMAIL_OTP'; challengeRef: string; code: string } }
  | { action: 'identityCurrentChallenge'; ref: string; body: { identifierId: string } }
  | { action: 'identityStepUpStart'; ref: string }
  | { action: 'identityStepUpVerify'; ref: string; body: { challengeRef: string; code: string } }
  | { action: 'identityWebAuthnStart'; ref: string; body: { challengeRef: string } }
  | { action: 'identityWebAuthnVerify'; ref: string; body: { challengeRef: string; requestRef: string; credential: string } }
  | { action: 'identityChallenge'; ref: string; body: { targetProofMethod: 'EMAIL_OTP' | 'PHONE_OTP' } }
  | { action: 'identityComplete'; ref: string; body: CompleteIdentityOperation }
  | { action: 'identityTransfer'; ref: string; body: { decision: 'ACCEPT' | 'REJECT' } }
  | { action: 'identityAuthorize'; ref: string; body: { purpose: IdentityProofPurpose; methodId?: string } }
  | { action: 'mfaOperationCreate'; body: { requestId: string; type: MfaOperationType; expectedLoginMethodVersion: number } }
  | { action: 'mfaOperationGet' | 'mfaOperationBegin' | 'mfaOperationProviderCallback' | 'mfaOperationCancel'; ref: string }
  | { action: 'mfaOperationReauthenticate'; ref: string; body: MfaOperationReauthentication }
  | { action: 'mfaOperationChallenge'; ref: string; body: { method: 'EMAIL_OTP'; identifierId: string } }
  | { action: 'mfaOperationAuthorize'; ref: string; body: { methodId: string } }
  | { action: 'mfaOperationStepUpStart'; ref: string }
  | { action: 'mfaOperationStepUpVerify'; ref: string; body: { challengeRef: string; code: string } }
  | { action: 'mfaOperationWebAuthnStart'; ref: string; body: { challengeRef: string } }
  | { action: 'mfaOperationWebAuthnVerify'; ref: string; body: { challengeRef: string; requestRef: string; credential: string } }
  | { action: 'mfaOperationComplete'; ref: string; body: { code?: string } }
  | { action: 'registrationStart'; body: Omit<StartRegistration, 'organizationInvitationToken'>; idempotencyKey: string }
  | { action: 'registrationGet' | 'registrationChallenge' | 'registrationCancel'; ref: string }
  | { action: 'registrationComplete'; ref: string; body: { code: string } }
  | { action: 'resetRequest'; body: { email: string } }
  | { action: 'resetComplete'; body: { token: string; newPassword: string } }
  | { action: 'stepUpStart'; body: { trigger: string; reason: string } }
  | { action: 'stepUpVerify'; body: { ref: string; code: string } }
  | { action: 'stepUpWebAuthn'; body: { ref: string } }
  | { action: 'stepUpWebAuthnVerify'; body: { ref: string; credential: string } }
  | { action: 'enrollmentReauth'; body: { method: 'webauthn'; password: string } }
  | { action: 'webauthnVerify'; body: { ref: string; credential: string } }
  | { action: 'recoveryVerify'; body: { code: string } }

/** Implementations own Cookie/CSRF only. No arbitrary URL, header or bearer-token escape hatch. */
export interface SessionTransport { request(request: SessionRequest): Promise<unknown> }

const ref = (value: string) => {
  if (!/^[A-Za-z0-9_-]{43}$/.test(value)) throw new SessionTransportError('SESSION_REF_INVALID')
  return value
}
const segment = (value: string) => {
  if (!value || value === '.' || value === '..') throw new SessionTransportError('SESSION_PATH_INVALID')
  return encodeURIComponent(value)
}

function operationBody(input: SessionRequest): void {
  const action = input.action
  if (!action.startsWith('mfaOperation') && !['identityCurrentChallenge', 'identityStepUpStart', 'identityStepUpVerify', 'identityWebAuthnStart', 'identityWebAuthnVerify', 'identityReauthenticate'].includes(action)) return
  const invalid = (): never => { throw new SessionTransportError('INVALID_OPERATION_PAYLOAD') }
  const raw: unknown = 'body' in input ? input.body : {}
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) invalid()
  const body = raw as Record<string, unknown>
  const exact = (keys: string[], required = keys) => {
    if (Object.keys(body).some(key => !keys.includes(key)) || required.some(key => !(key in body))) invalid()
  }
  const nonblank = (key: string, max = Number.MAX_SAFE_INTEGER) => {
    const value = body[key]
    if (typeof value !== 'string' || !value.trim() || value.length > max) invalid()
  }
  const opaque = (key: string) => { if (typeof body[key] !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body[key])) invalid() }
  const code = () => { if (typeof body.code !== 'string' || !/^\d{6}$/.test(body.code)) invalid() }
  switch (action) {
    case 'mfaOperationCreate':
      exact(['requestId', 'type', 'expectedLoginMethodVersion']); opaque('requestId')
      if (!['TOTP_ENROLL', 'TOTP_DISABLE', 'RECOVERY_CODES_GENERATE'].includes(String(body.type)) || typeof body.expectedLoginMethodVersion !== 'number' || !Number.isSafeInteger(body.expectedLoginMethodVersion) || body.expectedLoginMethodVersion < 0) invalid()
      return
    case 'identityReauthenticate': case 'mfaOperationReauthenticate':
      if (body.method === 'PASSWORD') { exact(['method', 'password']); nonblank('password', 128) }
      else if (body.method === 'EMAIL_OTP') { exact(['method', 'challengeRef', 'code']); opaque('challengeRef'); code() }
      else invalid()
      return
    case 'identityCurrentChallenge': case 'mfaOperationChallenge':
      exact(action === 'identityCurrentChallenge' ? ['identifierId'] : ['method', 'identifierId'])
      if (action === 'mfaOperationChallenge' && body.method !== 'EMAIL_OTP') invalid()
      if (typeof body.identifierId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(body.identifierId)) invalid()
      return
    case 'mfaOperationAuthorize': exact(['methodId']); nonblank('methodId'); return
    case 'identityStepUpVerify': case 'mfaOperationStepUpVerify': exact(['challengeRef', 'code']); opaque('challengeRef'); code(); return
    case 'identityWebAuthnStart': case 'mfaOperationWebAuthnStart': exact(['challengeRef']); opaque('challengeRef'); return
    case 'identityWebAuthnVerify': case 'mfaOperationWebAuthnVerify':
      exact(['challengeRef', 'requestRef', 'credential']); opaque('challengeRef'); opaque('requestRef'); nonblank('credential', 65536); return
    case 'mfaOperationComplete': exact(['code'], []); if ('code' in body) code(); return
    default: exact([])
  }
}
const routes = {
  bootstrap: ['GET', '/session/bootstrap'], session: ['GET', '/session'], login: ['POST', '/session/login'],
  authenticate: ['POST', '/session/login/authenticate'], challenge: ['POST', '/session/login/challenges'],
  magic: ['POST', '/session/login/magic'],
  authorize: ['POST', '/session/login/authorize'], mfa: ['POST', '/session/login/mfa'],
  complete: ['POST', '/session/login/complete'], cancel: ['POST', '/session/login/cancel'], logout: ['POST', '/session/logout'],
  workspaces: ['GET', '/session/workspaces'], workspace: ['POST', '/session/workspace'],
  authMethods: ['GET', '/auth-methods'], authPolicy: ['GET', '/auth-policy'],
  profile: ['GET', '/api/self/profile'], updateProfile: ['PATCH', '/api/self/profile'],
  security: ['GET', '/api/self/security'], identifiers: ['GET', '/api/self/identifiers'],
  loginMethods: ['GET', '/api/self/login-methods'], providers: ['GET', '/api/self/linkable-identity-providers'],
  sessions: ['GET', '/api/self/sessions'], revokeOtherSessions: ['DELETE', '/api/api/v1/auth/sessions'],
  organizations: ['GET', '/api/api/v1/auth/me/organizations'], currentOrganization: ['GET', '/api/api/v1/auth/me/organizations/current'],
  switchOrganization: ['POST', '/api/api/v1/auth/me/organizations/current'], permissions: ['GET', '/api/api/v1/auth/me/permissions'],
  checkPermission: ['POST', '/api/api/v1/auth/me/permissions:check'], changePassword: ['POST', '/api/api/v1/auth/password/change'],
  identityCreate: ['POST', '/identity-operations'], transfers: ['POST', '/identity-operations/transfers'],
  registrationStart: ['POST', '/registration'], resetRequest: ['POST', '/password-reset/request'], resetComplete: ['POST', '/password-reset/complete'],
  stepUpStart: ['POST', '/step-up/start'], stepUpVerify: ['POST', '/step-up/verify'],
  stepUpWebAuthn: ['POST', '/step-up/webauthn/start'], stepUpWebAuthnVerify: ['POST', '/step-up/webauthn/verify'],
  mfaStatus: ['GET', '/api/api/v1/auth/mfa/status'], credentials: ['GET', '/api/api/v1/auth/mfa/webauthn/credentials'],
  recoveryRemaining: ['GET', '/api/api/v1/auth/mfa/recovery-codes/remaining'], recoveryVerify: ['POST', '/api/api/v1/auth/mfa/recovery-codes/verify'],
  enrollmentReauth: ['POST', '/mfa/enrollment/reauth'], webauthnEnroll: ['POST', '/mfa/webauthn/register/start'],
  webauthnVerify: ['POST', '/mfa/webauthn/register/finish'],
  mfaCapabilities: ['GET', '/mfa/capabilities'],
} as const

/** Same-origin adapter for the delivered finite Console contract, also replaceable by customer BFFs. */
export class CookieSessionTransport implements SessionTransport {
  private csrf: string | null = null
  private revision = 0
  private writePending = false
  private readonly base: URL
  constructor(config: { origin: string; basePath?: string }) {
    this.base = new URL(config.basePath ?? '/console', config.origin)
    const origin = new URL(config.origin)
    if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password ||
      this.base.origin !== origin.origin || this.base.search || this.base.hash ||
      (typeof location !== 'undefined' && origin.origin !== location.origin))
      throw new SessionTransportError('SESSION_ORIGIN_INVALID')
  }
  async request(input: SessionRequest): Promise<unknown> {
    operationBody(input)
    if (input.action === 'authorize') providerAuthorization(input.body.providerId, {
      ...(input.body.registrationGrantToken !== undefined ? { registrationGrantToken: input.body.registrationGrantToken } : {}),
      ...(input.body.registrationAccessCode !== undefined ? { registrationAccessCode: input.body.registrationAccessCode } : {}),
    } as ProviderRegistrationProof)
    let method: string, path: string
    if (input.action.startsWith('invitation')) {
      ;[method, path] = invitationSessionRoute(input as InvitationSessionRequest)
    } else if (input.action.startsWith('identity') && 'ref' in input) {
      const actions: Record<string, string> = { identityGet: '', identityCancel: '/cancel', identityReauthenticate: '/reauthenticate',
        identityCurrentChallenge: '/current-account/challenges', identityStepUpStart: '/step-up/start', identityStepUpVerify: '/step-up/verify', identityWebAuthnStart: '/step-up/webauthn/start', identityWebAuthnVerify: '/step-up/webauthn/verify', identityChallenge: '/challenges', identityComplete: '/complete', identityTransfer: '/confirm-transfer', identityAuthorize: '/authorize' }
      const suffix = actions[input.action]
      if (suffix === undefined) throw new UnsupportedOperationError()
      method = input.action === 'identityGet' ? 'GET' : 'POST'
      path = '/identity-operations/' + ref(input.ref) + suffix
    } else if (input.action.startsWith('mfaOperation') && 'ref' in input) {
      const actions: Record<string, string> = {
        mfaOperationGet: '',
        mfaOperationReauthenticate: '/reauthenticate',
        mfaOperationChallenge: '/challenges',
        mfaOperationAuthorize: '/authorize',
        mfaOperationProviderCallback: '/provider-callback',
        mfaOperationStepUpStart: '/step-up/start',
        mfaOperationStepUpVerify: '/step-up/verify',
        mfaOperationWebAuthnStart: '/step-up/webauthn/start',
        mfaOperationWebAuthnVerify: '/step-up/webauthn/verify',
        mfaOperationBegin: '/begin',
        mfaOperationComplete: '/complete',
        mfaOperationCancel: '/cancel',
      }
      const suffix = actions[input.action]
      if (suffix === undefined) throw new UnsupportedOperationError()
      method = input.action === 'mfaOperationGet' ? 'GET' : 'POST'
      path = '/mfa/operations/' + ref(input.ref) + suffix
    } else if (input.action === 'mfaOperationCreate') {
      method = 'POST'
      path = '/mfa/operations'
    } else if (input.action.startsWith('registration') && 'ref' in input) {
      const actions: Record<string, string> = { registrationGet: '', registrationCancel: '/cancel', registrationChallenge: '/challenges', registrationComplete: '/complete' }
      const suffix = actions[input.action]
      if (suffix === undefined) throw new UnsupportedOperationError()
      method = input.action === 'registrationGet' ? 'GET' : 'POST'; path = '/registration/' + ref(input.ref) + suffix
    } else if (input.action === 'revokeSession' || input.action === 'removeCredential') {
      method = 'DELETE'; path = '/api/api/v1/auth/' + (input.action === 'revokeSession' ? 'sessions/' : 'mfa/webauthn/credentials/') + segment(input.id)
    } else {
      const route = routes[input.action as keyof typeof routes]
      if (!route) throw new UnsupportedOperationError()
      ;[method, path] = route
    }
    const write = method !== 'GET'
    if (write && (!this.csrf || (this.writePending && input.action !== 'logout'))) throw new SessionTransportError(this.writePending ? 'SESSION_ACTION_PENDING' : 'SESSION_CSRF_REQUIRED')
    if (input.action === 'logout') ++this.revision
    const revision = this.revision
    if (write) this.writePending = true
    try {
      const headers: Record<string, string> = { Accept: 'application/json' }
      if (write) { headers['X-CSRF-Token'] = this.csrf!; headers['Content-Type'] = 'application/json' }
      if ('idempotencyKey' in input) headers['Idempotency-Key'] = input.idempotencyKey
      if ('purposeRef' in input && input.purposeRef) headers['X-Console-Step-Up-Ref'] = ref(input.purposeRef)
      const response = await fetch(this.base.href.replace(/\/$/, '') + path, {
        method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        ...(write ? { body: JSON.stringify('body' in input ? input.body : {}) } : {}),
      })
      if (input.action === 'currentOrganization') {
        const selection = await readCurrentAccountOrganization(response)
        if (revision !== this.revision) throw new SessionTransportError('SESSION_INVALIDATED')
        return selection
      }
      if (!response.ok) {
        let code = 'SESSION_REQUEST_FAILED'
        const data: unknown = await response.json().catch(() => null)
        if (data && typeof data === 'object' && 'error' in data && typeof data.error === 'string' && /^[A-Z0-9_]+$/.test(data.error)) code = data.error
        const retry = response.headers.get('Retry-After')
        const seconds = retry !== null && /^\d+$/.test(retry) && Number.isSafeInteger(Number(retry)) ? Number(retry) : undefined
        throw new SessionTransportError(code, response.status, seconds)
      }
      const data: unknown = response.status === 204 ? undefined : await response.json()
      if (revision !== this.revision) throw new SessionTransportError('SESSION_INVALIDATED')
      if (data && typeof data === 'object' && 'csrfToken' in data && typeof data.csrfToken === 'string') this.csrf = ref(data.csrfToken)
      if (input.action === 'cancel' || input.action === 'logout') { this.csrf = null; ++this.revision; this.writePending = false }
      return data
    } catch (error) {
      if (input.action === 'currentOrganization' && !(error instanceof SessionTransportError)) {
        throw new SessionTransportError('SESSION_REQUEST_FAILED')
      }
      throw error
    } finally { if (write && (revision === this.revision || input.action === 'logout')) this.writePending = false }
  }
}

/** Finite C0 application contract. Console keeps its existing transport and default. */
export class ConnectedAppSessionTransport implements SessionTransport {
  private readonly cookie: CookieSessionTransport
  constructor(config: { origin: string; basePath?: string }) {
    this.cookie = new CookieSessionTransport({ ...config, basePath: config.basePath ?? '/auth' })
  }
  request(request: SessionRequest): Promise<unknown> {
    if (!['bootstrap', 'session', 'login', 'authenticate', 'challenge', 'authorize', 'mfa',
      'complete', 'cancel', 'magic', 'logout', 'authMethods', 'authPolicy',
      'registrationStart', 'registrationGet', 'registrationChallenge', 'registrationComplete',
      'registrationCancel', 'resetRequest', 'resetComplete'].includes(request.action))
      throw new UnsupportedOperationError()
    return this.cookie.request(request).then(result => {
    if (['registrationStart', 'registrationGet', 'registrationChallenge', 'registrationComplete', 'registrationCancel'].includes(request.action)) {
      if (!result || typeof result !== 'object' || Array.isArray(result))
        throw new SessionTransportError('SESSION_RESPONSE_INVALID')
      const value = result as Record<string, unknown>
      if (Object.keys(value).some(key => !['registrationId', 'status', 'expiresAt', 'nextAction', 'nextChallengeAt'].includes(key)) ||
        typeof value.registrationId !== 'string') throw new SessionTransportError('SESSION_RESPONSE_INVALID')
      const { registrationId, ...safe } = value
      // Explicit C0 → existing React/Console model adaptation, only at this transport.
      return { ...safe, ref: ref(registrationId) }
    }
    return result
    })
  }
}
