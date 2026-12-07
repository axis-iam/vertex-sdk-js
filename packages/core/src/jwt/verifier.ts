import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose'
import type { JWTPayload, JWTVerifyResult } from 'jose'
import type { IamSdkConfig } from '../config.js'
import { isMachineToken, machineFromVerifiedJwt, trustedIssuer } from './machine.js'

export class AuthenticationDependencyError extends Error {
  constructor() { super('Authentication service unavailable'); this.name = 'AuthenticationDependencyError' }
}

export type { JWTPayload }

/** Verified JWT claims from IAM server */
export interface IamJwtPayload extends JWTPayload {
  sub: string
  roles?: string[]
  app_id?: string
  azp?: string
  client_id?: string
  org_id?: string
  org_role?: string
  workspace_id?: string
  acr?: string
  act?: { sub: string; session_id?: string }
}

/** Parse the optional roles claim without normalizing malformed token data. */
export function parseRolesClaim(value: unknown): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.some(role => typeof role !== 'string' || role.trim() === '')) {
    throw new TypeError('Invalid roles claim')
  }
  return [...value]
}

/**
 * JWT verifier using JWKS from IAM server.
 * Caches JWKS keys per jose defaults, with configurable refresh interval.
 */
export class JwtVerifier {
  private jwks: ReturnType<typeof createRemoteJWKSet>

  constructor(private config: Pick<IamSdkConfig, 'endpoint' | 'resourceAudience' | 'jwksRefreshMs' | 'allowMachineTokens'>, private issuer = config.endpoint) {
    trustedIssuer(config.endpoint)
    trustedIssuer(issuer)
    if (!config.resourceAudience.trim()) throw new TypeError('Resource audience is required')
    this.jwks = createRemoteJWKSet(
      new URL(`${config.endpoint}/oauth2/jwks`),
      { cacheMaxAge: config.jwksRefreshMs ?? 3_600_000 },
    )
  }

  /** Verify a JWT and return decoded payload */
  async verify(token: string): Promise<IamJwtPayload> {
    let result: JWTVerifyResult
    try {
      const machine = isMachineToken(decodeJwt(token))
      result = await jwtVerify(token, this.jwks, {
        issuer: this.issuer, audience: this.config.resourceAudience,
        algorithms: ['ES256', 'RS256'], clockTolerance: machine ? 30 : 0,
      })
    } catch (error) {
      if (error instanceof Error && 'code' in error && typeof error.code === 'string'
        && ['ERR_JWKS_TIMEOUT', 'ERR_JWKS_INVALID', 'ERR_JOSE_GENERIC', 'ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN', 'ETIMEDOUT'].includes(error.code)) {
        throw new AuthenticationDependencyError()
      }
      throw error
    }
    if (isMachineToken(result.payload)) {
      if (!this.config.allowMachineTokens || result.protectedHeader.alg !== 'ES256') throw new TypeError('Machine tokens are not enabled')
      machineFromVerifiedJwt(result.payload)
    }
    if (typeof result.payload.sub !== 'string' || !result.payload.sub.trim()) throw new TypeError('Missing subject')
    return { ...result.payload, sub: result.payload.sub }
  }
}
