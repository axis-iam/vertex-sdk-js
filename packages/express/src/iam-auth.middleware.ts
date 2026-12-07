import type { Request, Response, NextFunction, RequestHandler } from 'express'
import {
  AccessTokenVerifier,
  IamClient,
  HttpPermissionResolver,
  parseRolesClaim,
  isMachineToken,
  machineFromVerifiedJwt,
  AuthenticationDependencyError,
  type ServerResourceConfig,
} from '@axis-iam/vertex/server'

/**
 * Express middleware: verify JWT and resolve permissions.
 * Populates `req.user` with JWT payload + permissions array.
 *
 * @example
 * ```ts
 * app.use(iamAuth({
 *   endpoint: '...',
 *   clientId: process.env.IAM_CLIENT_ID!, // WEB/M2M confidential ApplicationClient.clientId
 *   clientSecret: process.env.IAM_CLIENT_SECRET!,
 *   resourceAudience: process.env.IAM_RESOURCE_AUDIENCE!, // Application.resourceAudience
 * }))
 * ```
 */
export function iamAuth(config: ServerResourceConfig): RequestHandler {
  const verifier = new AccessTokenVerifier(config)
  const client = new IamClient(config)
  const resolver = new HttpPermissionResolver(client, config)

  return async (req: Request, res: Response, next: NextFunction) => {
    delete req.user
    delete req.machine
    try {
      const token = extractBearer(req)
      if (!token) {
        res.status(401).json({ error: 'Missing bearer token' })
        return
      }

      const payload = await verifier.verify(token)
      if (isMachineToken(payload)) {
        req.machine = machineFromVerifiedJwt(payload)
        next()
        return
      }
      const appId = payload.app_id?.trim()
      if (!appId) {
        res.status(401).json({ error: 'Missing app_id claim' })
        return
      }
      const roles = parseRolesClaim(payload.roles)
      let perms: Set<string>
      if (roles.length === 0) {
        perms = new Set()
      } else {
        try {
          perms = await resolver.resolve(appId, roles)
        } catch {
          res.status(503).json({ error: 'Permission service unavailable' })
          return
        }
      }

      req.user = { ...payload, permissions: [...perms] }
      next()
    } catch (error) {
      if (error instanceof AuthenticationDependencyError) { res.status(503).json({ error: 'Authentication service unavailable' }); return }
      res.status(401).json({ error: 'Invalid or expired token' })
    }
  }
}

function extractBearer(req: Request): string | null {
  const auth = req.headers.authorization
  if (!auth?.startsWith('Bearer ')) return null
  return auth.slice(7)
}
