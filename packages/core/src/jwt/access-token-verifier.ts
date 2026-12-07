import type { IamSdkConfig } from '../config.js'
import { JwtVerifier, AuthenticationDependencyError, parseRolesClaim, type IamJwtPayload } from './verifier.js'
import { isMachineToken, machineFromVerifiedJwt, trustedIssuer } from './machine.js'

export interface ServerResourceConfig extends IamSdkConfig {
  issuer?: string
  acceptedTokenFormats?: readonly ('JWT' | 'OPAQUE')[]
  introspection?: { endpoint: string; clientId: string; clientSecret: string }
}

export class AccessTokenVerifier extends JwtVerifier {
  readonly #formats: ReadonlySet<string>
  readonly #issuer: string
  readonly #audience: string
  readonly #machines: boolean
  readonly #endpoint?: string
  readonly #authorization?: string

  constructor(config: ServerResourceConfig) {
    super(config, config.issuer ?? config.endpoint)
    this.#issuer = trustedIssuer(config.issuer ?? config.endpoint).toString().replace(/\/+$/, '')
    this.#audience = config.resourceAudience
    this.#machines = config.allowMachineTokens === true
    this.#formats = new Set(config.acceptedTokenFormats ?? ['JWT'])
    if (this.#formats.size === 0 || [...this.#formats].some(format => !['JWT', 'OPAQUE'].includes(format))) throw new TypeError('Accepted token formats are required')
    if (this.#formats.has('OPAQUE')) {
      const credentials = config.introspection
      if (!credentials || !credentials.clientId.trim() || credentials.clientId.includes(':') || !credentials.clientSecret.trim()) throw new TypeError('Opaque introspection credentials are required')
      trustedIssuer(credentials.endpoint)
      this.#endpoint = credentials.endpoint
      this.#authorization = `Basic ${btoa(`${credentials.clientId}:${credentials.clientSecret}`)}`
    }
  }

  override async verify(token: string, signal?: AbortSignal): Promise<IamJwtPayload> {
    if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
      if (!this.#formats.has('JWT')) throw new TypeError('JWT is not accepted')
      return super.verify(token)
    }
    if (!/^av_at_v1_[A-Za-z0-9_-]{43}$/.test(token) || !this.#formats.has('OPAQUE')) throw new TypeError('Invalid access token representation')
    let wire: unknown
    try {
      const response = await fetch(this.#endpoint!, {
        method: 'POST', redirect: 'error', cache: 'no-store',
        signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(1000)]) : AbortSignal.timeout(1000),
        headers: { Authorization: this.#authorization!, 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', 'Cache-Control': 'no-store' },
        body: new URLSearchParams({ token }),
      })
      if (response.status !== 200) { await response.body?.cancel(); throw new AuthenticationDependencyError() }
      const reader = response.body?.getReader()
      if (!reader) throw new AuthenticationDependencyError()
      let bytes = 0
      let text = ''
      const decoder = new TextDecoder()
      try {
        for (;;) {
          const chunk = await reader.read()
          if (chunk.done) break
          bytes += chunk.value.byteLength
          if (bytes > 65536) { await reader.cancel(); throw new AuthenticationDependencyError() }
          text += decoder.decode(chunk.value, { stream: true })
        }
        wire = JSON.parse(text + decoder.decode())
      } finally { reader.releaseLock() }
    } catch { throw new AuthenticationDependencyError() }
    if (typeof wire !== 'object' || wire === null || Array.isArray(wire) || !('active' in wire) || typeof wire.active !== 'boolean') throw new AuthenticationDependencyError()
    if (!wire.active) throw new TypeError('Inactive access token')
    const claims: Record<string, unknown> = { ...wire }
    const now = Date.now() / 1000
    if (claims.iss !== this.#issuer || !Array.isArray(claims.aud) || !claims.aud.includes(this.#audience)
      || typeof claims.sub !== 'string' || !claims.sub || typeof claims.client_id !== 'string' || !claims.client_id
      || claims.azp !== claims.client_id || typeof claims.jti !== 'string' || !claims.jti
      || typeof claims.app_id !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(claims.app_id)
      || typeof claims.iat !== 'number' || !Number.isInteger(claims.iat) || claims.iat > now
      || typeof claims.exp !== 'number' || !Number.isInteger(claims.exp) || claims.exp <= now || claims.exp <= claims.iat) throw new TypeError('Invalid access token binding')
    const payload = { ...claims, sub: claims.sub }
    if (isMachineToken(payload)) {
      if (!this.#machines) throw new TypeError('Machine tokens are not enabled')
      machineFromVerifiedJwt(payload)
    } else {
      if (typeof claims.sid !== 'string' || !claims.sid || !/^[0-9a-f-]{36}$/i.test(claims.sub)) throw new TypeError('User session binding is required')
      parseRolesClaim(claims.roles)
    }
    return payload
  }
}
