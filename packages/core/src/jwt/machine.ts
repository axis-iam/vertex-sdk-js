import type { JWTPayload } from 'jose'

const exactScope = /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/
const applicationId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export interface MachinePrincipal {
  readonly subject: string
  readonly applicationId: string
  readonly clientId: string
  readonly scopes: readonly string[]
}

export function isMachineToken(payload: JWTPayload): boolean {
  return payload.token_use === 'machine' || payload.grant_type === 'client_credentials'
    || (typeof payload.sub === 'string' && payload.sub.startsWith('client:'))
}

export function machineFromVerifiedJwt(payload: JWTPayload): MachinePrincipal {
  const clientId = payload.client_id
  const scopes = payload.scp
  const scope = payload.scope
  if (payload.token_use !== 'machine' || payload.grant_type !== 'client_credentials'
    || typeof clientId !== 'string' || !clientId || payload.azp !== clientId
    || payload.sub !== `client:${clientId}` || typeof payload.app_id !== 'string'
    || !applicationId.test(payload.app_id) || typeof payload.jti !== 'string' || !payload.jti
    || !(typeof payload.aud === 'string' || (Array.isArray(payload.aud) && payload.aud.length === 1))
    || !Number.isInteger(payload.iat) || !Number.isInteger(payload.exp)
    || payload.exp! - payload.iat! !== 300 || payload.iat! > Date.now() / 1000 + 30
    || typeof scope !== 'string' || !Array.isArray(scopes)
    || scopes.some(value => typeof value !== 'string' || !exactScope.test(value))
    || Object.keys(payload).some(key => ['sid', 'roles', 'permissions', 'org_id', 'org_role', 'workspace_id', 'email', 'act'].includes(key))) {
    throw new TypeError('Invalid machine identity')
  }
  const declared = scope.split(' ')
  if (declared.length === 0 || declared.some(value => !exactScope.test(value))
    || new Set(declared).size !== declared.length || new Set(scopes).size !== scopes.length
    || declared.length !== scopes.length || declared.some(value => !scopes.includes(value))) {
    throw new TypeError('Invalid machine scopes')
  }
  return Object.freeze({ subject: payload.sub, applicationId: payload.app_id, clientId, scopes: Object.freeze([...declared]) })
}

export function hasMachineScope(principal: MachinePrincipal, scope: string): boolean {
  return exactScope.test(scope) && principal.scopes.includes(scope)
}

export function trustedIssuer(value: string): URL {
  const url = new URL(value)
  if (url.username || url.password || url.search || url.hash
    || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))) {
    throw new TypeError('A trusted HTTPS issuer or local development issuer is required')
  }
  return url
}

export interface MachineAccessToken {
  readonly accessToken: string
  readonly expiresAt: number
  readonly scopes: readonly string[]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export class MachineTokenError extends Error {
  constructor(readonly status: 401 | 503) { super('Machine token request failed'); this.name = 'MachineTokenError' }
}

export class ClientCredentialsTokenClient {
  readonly #endpoint: string
  readonly #authorization: string
  readonly #scopes: readonly string[]

  constructor(config: { issuer: string; clientId: string; clientSecret: string; scopes: readonly string[] }) {
    trustedIssuer(config.issuer)
    if (!config.clientId.trim() || !config.clientSecret.trim() || config.clientId.includes(':')
      || config.scopes.length === 0 || config.scopes.some(scope => !exactScope.test(scope))
      || new Set(config.scopes).size !== config.scopes.length) throw new TypeError('Machine credentials and distinct exact scopes are required')
    this.#endpoint = `${config.issuer.replace(/\/$/, '')}/oauth2/token`
    this.#authorization = `Basic ${btoa(`${config.clientId}:${config.clientSecret}`)}`
    this.#scopes = Object.freeze([...config.scopes].sort())
  }

  async requestToken(signal?: AbortSignal): Promise<MachineAccessToken> {
    const requestedAt = Date.now()
    let response: Response
    try {
      response = await fetch(this.#endpoint, {
        method: 'POST', redirect: 'error', signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(5000)]) : AbortSignal.timeout(5000),
        headers: { Authorization: this.#authorization, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'client_credentials', scope: this.#scopes.join(' ') }),
      })
    } catch { throw new MachineTokenError(503) }
    if (!response.ok) { await response.body?.cancel(); throw new MachineTokenError(response.status >= 500 ? 503 : 401) }
    const reader = response.body?.getReader()
    if (!reader) throw new MachineTokenError(503)
    const decoder = new TextDecoder()
    let text = ''
    let bytes = 0
    try {
      for (;;) {
        const chunk = await reader.read()
        if (chunk.done) break
        bytes += chunk.value.byteLength
        if (bytes > 65536) { await reader.cancel(); throw new MachineTokenError(503) }
        text += decoder.decode(chunk.value, { stream: true })
      }
      text += decoder.decode()
      const wire: unknown = JSON.parse(text)
      if (!isRecord(wire)) throw new MachineTokenError(503)
      const fields = wire
      if (typeof fields.access_token !== 'string' || !fields.access_token.trim()
        || typeof fields.token_type !== 'string' || fields.token_type.toLowerCase() !== 'bearer'
        || typeof fields.expires_in !== 'number' || !Number.isInteger(fields.expires_in) || fields.expires_in <= 0 || fields.expires_in > 300
        || typeof fields.scope !== 'string' || fields.scope.split(' ').sort().join(' ') !== this.#scopes.join(' ')
        || 'refresh_token' in fields || 'id_token' in fields) throw new MachineTokenError(503)
      const token = { accessToken: fields.access_token, expiresAt: requestedAt + fields.expires_in * 1000, scopes: this.#scopes }
      Object.defineProperty(token, 'accessToken', { enumerable: false })
      return Object.freeze(token)
    } catch (error) {
      if (error instanceof MachineTokenError) throw error
      throw new MachineTokenError(503)
    } finally { reader.releaseLock() }
  }
}
