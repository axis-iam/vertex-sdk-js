import { isInstant, isRecord } from './authorization-error.js'
import { parseStrictJSON } from './iam-client.js'
import { parseManagementJson } from './organization-http.js'
import { PortalOpenApiError, PortalOpenApiTokenError } from './portal-open-api-error.js'
import { sendDirectoryRequest, type DirectoryRequest, type DirectoryResponse } from './user-directory-transport.js'

export const USERS_READ_SCOPE = 'users:read'

type Target = 'token' | 'portal' | 'member' | 'assignment'

const protocolErrors = {
  token: 'invalid_token_response',
  portal: 'invalid_user_directory_response',
  member: 'invalid_organization_response',
  assignment: 'invalid_role_assignment_response',
}

const portalCodes: Record<number, readonly string[]> = {
  400: ['VALIDATION_ERROR', 'BAD_REQUEST'],
  401: ['UNAUTHORIZED', 'TOKEN_REVOKED', 'INVALID_TOKEN', 'OPEN_API_MACHINE_TOKEN_REQUIRED', 'OPEN_API_INVALID_AUDIENCE'],
  403: ['FORBIDDEN', 'OPEN_API_SCOPE_INSUFFICIENT', 'OPEN_API_MACHINE_TOKEN_REQUIRED', 'OPEN_API_APP_ID_REQUIRED', 'OPEN_API_CLIENT_ID_REQUIRED'],
  404: ['NOT_FOUND'],
  429: ['RATE_LIMITED', 'TOO_MANY_REQUESTS'],
  500: ['INTERNAL_ERROR'],
  503: ['SERVICE_UNAVAILABLE', 'TOKEN_REVOCATION_UNAVAILABLE', 'SESSION_VALIDATION_UNAVAILABLE', 'AUTHORIZATION_UNAVAILABLE'],
}
const oauthCodes = ['invalid_scope', 'invalid_client', 'invalid_request', 'unauthorized_client',
  'unsupported_grant_type', 'temporarily_unavailable', 'server_error']

function errorCode(target: Target, status: number, body: unknown): string {
  if (target === 'token') {
    if (isRecord(body) && typeof body.error === 'string' && oauthCodes.includes(body.error) &&
        Object.keys(body).every(key => ['error', 'error_description', 'error_uri'].includes(key) && typeof body[key] === 'string')) {
      return body.error
    }
    return 'token_request_failed'
  }
  if (isRecord(body) && Object.keys(body).length === 5 && body.status === status &&
      typeof body.error === 'string' && (portalCodes[status]?.includes(body.error) ||
        (target === 'member' && status === 409 && body.error === 'CONFLICT')) &&
      typeof body.message === 'string' && body.message.trim() && isInstant(body.timestamp) &&
      isRecord(body.details) && Object.values(body.details).every(value => typeof value === 'string')) {
    return body.error
  }
  return 'HTTP_' + status
}

export function parseRetryAfter(header: string | null | undefined): string | undefined {
  return header && /^\d{1,10}$/.test(header) && Number(header) <= 2_147_483_647 ? header : undefined
}

function failure(target: Target, code: string, response?: DirectoryResponse) {
  const retry = parseRetryAfter(response?.retryAfter)
  if (target === 'token') return new PortalOpenApiTokenError('Machine token request failed', code, response?.status, undefined, retry)
  if (code === protocolErrors.member) {
    return new PortalOpenApiError('Invalid organization management response', 0, code)
  }
  const messages = {
    member: 'Organization member request failed',
    portal: 'User directory request failed',
    assignment: 'Role assignment request failed',
  }
  return new PortalOpenApiError(messages[target], response?.status ?? 0, code, undefined, retry)
}

export function checkDirectoryEndpoint(endpoint: string): void {
  let url: URL
  try {
    url = new URL(endpoint)
  } catch {
    throw new TypeError('Invalid directory endpoint')
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || /[?#\\\s]/.test(endpoint)) {
    throw new TypeError('Invalid directory endpoint')
  }
}

async function readResponse(target: Target, url: string, init: DirectoryRequest, timeoutMs: number) {
  const controller = new AbortController()
  const cancel = () => controller.abort()
  const signal = init.signal
  if (signal?.aborted) throw failure(target, 'request_aborted')
  signal?.addEventListener('abort', cancel, { once: true })
  const timer = setTimeout(cancel, timeoutMs)
  let response: DirectoryResponse | undefined
  try {
    response = await sendDirectoryRequest(url, { ...init, signal: controller.signal })
    return { response, bytes: await response.arrayBuffer() }
  } catch {
    const code = signal?.aborted ? 'request_aborted' : controller.signal.aborted ? 'request_timeout' : 'transport_error'
    throw failure(target, code, response)
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', cancel)
  }
}

// Valid UTF-8 can still contain JSON escapes that decode to unpaired UTF-16 surrogates.
function checkDirectoryStrings(value: unknown): void {
  if (typeof value === 'string' && /[\ud800-\udfff]/u.test(value)) {
    throw new SyntaxError('Invalid Unicode in directory response')
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, member] of Object.entries(value)) {
      checkDirectoryStrings(key)
      checkDirectoryStrings(member)
    }
  }
}

export async function directoryRequest<T>(target: Target, url: string, init: DirectoryRequest,
  timeoutMs: number, decode: (body: unknown) => T): Promise<T> {
  const { response, bytes } = await readResponse(target, url, init, timeoutMs)
  const protocolError = protocolErrors[target]
  const mediaType = response.contentType?.split(';', 1)[0].trim().toLowerCase()
  const success = response.status >= 200 && response.status < 300
  let body: unknown
  try {
    if (mediaType === 'application/json') {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
      const parsed = parseResponse(text, target, success)
      checkDirectoryStrings(parsed)
      body = parsed
    }
  } catch {
    // An unreadable error envelope still carries a usable HTTP status.
    if (success) throw failure(target, protocolError, response)
  }
  if (!success) throw failure(target, errorCode(target, response.status, body), response)
  if (response.status !== 200) throw failure(target, protocolError, response)
  try {
    return decode(body)
  } catch (error) {
    if (error instanceof PortalOpenApiTokenError) throw failure(target, error.code, response)
    throw failure(target, protocolError, response)
  }
}

function parseResponse(text: string, target: Target, success: boolean): unknown {
  if (target === 'assignment') return parseManagementJson(text, 'integerTokens')
  if (success) return parseManagementJson(text)
  return parseStrictJSON(text)
}

export function parseMachineToken(body: unknown, expectedScope: string, echo: 'required' | 'optional') {
  if (!isRecord(body) || 'error' in body || 'error_description' in body || 'error_uri' in body) {
    throw new PortalOpenApiTokenError('Invalid machine token response', 'invalid_token_response', 200)
  }
  if (typeof body.access_token !== 'string' || !/^[a-zA-Z0-9._~+/-]+=*$/.test(body.access_token) ||
      typeof body.token_type !== 'string' || body.token_type.toLowerCase() !== 'bearer') {
    const code = echo === 'required' ? 'invalid_token_response' : 'missing_bearer_token'
    throw new PortalOpenApiTokenError('Expected a bearer token', code, 200)
  }
  if (typeof body.expires_in !== 'number' || !Number.isFinite(body.expires_in) || body.expires_in <= 0 ||
      body.expires_in * 1000 > Number.MAX_SAFE_INTEGER - Date.now() ||
      (echo === 'required' && !Number.isSafeInteger(body.expires_in))) {
    throw new PortalOpenApiTokenError('Invalid token lifetime', 'invalid_token_response', 200)
  }
  if ((echo === 'required' || 'scope' in body) && body.scope !== expectedScope) {
    throw new PortalOpenApiTokenError('Expected the requested scope', 'invalid_scope', 200)
  }
  return { accessToken: body.access_token, expiresIn: body.expires_in }
}
