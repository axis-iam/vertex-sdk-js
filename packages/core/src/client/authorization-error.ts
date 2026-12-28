/** A failed live check. A business denial is a successful AuthorizationResponse. */
export class AuthorizationError extends Error {
  constructor(
    readonly kind: 'http' | 'protocol',
    readonly status: number,
    readonly code?: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(kind === 'http' ? 'Authorization request failed' : 'Invalid authorization response')
    this.name = 'AuthorizationError'
  }
}

// Only expose codes produced by the Server's user authorization and authentication paths.
const serverCodes: Record<number, readonly string[]> = {
  400: ['BAD_REQUEST', 'VALIDATION_ERROR', 'UNTRUSTED_AUTHORIZATION_CONTEXT'],
  401: ['UNAUTHORIZED', 'INVALID_TOKEN', 'INVALID_AUTHENTICATION_CONTEXT', 'SESSION_REVOKED', 'TOKEN_REVOKED'],
  403: ['FORBIDDEN'],
  404: ['NOT_FOUND'],
  500: ['INTERNAL_ERROR'],
  503: ['AUTHORIZATION_UNAVAILABLE', 'TOKEN_REVOCATION_UNAVAILABLE', 'SESSION_VALIDATION_UNAVAILABLE'],
}
const sessionCodes = ['INVALID_AUTHENTICATION_CONTEXT', 'TOKEN_BINDING_REQUIRED', 'TOKEN_REVOKED', 'SESSION_REVOKED']

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function isInstant(value: unknown): boolean {
  if (typeof value !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) ||
      !Number.isFinite(Date.parse(value))) return false
  // Date.parse normalizes some impossible dates, e.g. February 30.
  const date = value.slice(0, 10)
  return new Date(date).toISOString().startsWith(date)
}

function trustedCode(status: number, body: unknown): string | undefined {
  if (!isRecord(body) || typeof body.message !== 'string' || !body.message.trim()) return undefined
  const count = Object.keys(body).length
  // SessionValidationFilter also emits a two-field 401 instead of ErrorResponse.
  if (status === 401 && count === 2 && typeof body.code === 'string' && sessionCodes.includes(body.code)) {
    return body.code
  }
  if (count !== 5 || body.status !== status || typeof body.error !== 'string' ||
      !serverCodes[status]?.includes(body.error) || !isInstant(body.timestamp) ||
      !isRecord(body.details) || !Object.values(body.details).every(value => typeof value === 'string')) {
    return undefined
  }
  return body.error
}

export function authorizationHttpError(response: Response, body: unknown): AuthorizationError {
  const mediaType = response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase()
  const code = mediaType === 'application/json' ? trustedCode(response.status, body) : undefined
  const retry = response.headers.get('Retry-After')
  const seconds = retry !== null && /^[0-9]{1,10}$/.test(retry) && Number(retry) <= 2_147_483_647
    ? Number(retry) : undefined
  return new AuthorizationError('http', response.status, code, seconds)
}
