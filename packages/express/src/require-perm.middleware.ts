import type { Request, Response, NextFunction, RequestHandler } from 'express'
import { hasPermission, toAuthority, type PermissionKey } from '@axis-iam/vertex'

/**
 * Express middleware: check a required permission on `req.user.permissions`.
 * Must be used AFTER `iamAuth()`.
 *
 * @example
 * ```ts
 * app.get('/posts', requirePerm(MyPermissions.POSTS_READ), handler)
 * ```
 */
export function requirePerm(perm: PermissionKey): RequestHandler {
  const authority = toAuthority(perm)

  return (req: Request, res: Response, next: NextFunction) => {
    if (req.machine) { res.status(403).json({ error: 'User identity required' }); return }
    const user = req.user
    if (!user) {
      res.status(401).json({ error: 'Not authenticated' })
      return
    }
    if (!hasPermission(user.permissions ?? [], authority)) {
      res.status(403).json({ error: `Missing permission: ${authority}` })
      return
    }
    next()
  }
}

export function requireMachineScope(scope: string): RequestHandler {
  if (!/^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/.test(scope)) throw new TypeError('Exact machine scope is required')
  return (req, res, next) => {
    if (!req.machine) { res.status(req.user ? 403 : 401).json({ error: 'Machine identity required' }); return }
    if (!req.machine.scopes.includes(scope)) { res.status(403).json({ error: 'Insufficient scope' }); return }
    next()
  }
}

export function requireUser(): RequestHandler {
  return (req, res, next) => {
    if (req.machine) { res.status(403).json({ error: 'User identity required' }); return }
    if (!req.user) { res.status(401).json({ error: 'User identity required' }); return }
    next()
  }
}
