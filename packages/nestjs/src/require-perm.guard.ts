import { Injectable, CanActivate, ExecutionContext, ForbiddenException, UnauthorizedException, Inject } from '@nestjs/common'
import { Reflector } from '@nestjs/core'
import { hasPermission, toAuthority, type PermissionKey } from '@axis-iam/vertex'
import { REQUIRE_PERM_METADATA } from './constants.js'
import { REQUIRE_MACHINE_SCOPE_METADATA } from './require-perm.decorator.js'
import type { MachinePrincipal } from '@axis-iam/vertex/server'

/**
 * Guard that checks the @RequirePerm metadata against req.user.permissions.
 * Must run AFTER IamAuthGuard (which populates req.user).
 */
@Injectable()
export class RequirePermGuard implements CanActivate {
  constructor(@Inject(Reflector) private reflector: Reflector) {}

  canActivate(ctx: ExecutionContext): boolean {
    const request = ctx.switchToHttp().getRequest<{ user?: { permissions?: string[] }; machine?: MachinePrincipal }>()
    const machineScope = this.reflector.get<string | undefined>(REQUIRE_MACHINE_SCOPE_METADATA, ctx.getHandler())
    const required = this.reflector.get<PermissionKey | undefined>(
      REQUIRE_PERM_METADATA,
      ctx.getHandler(),
    )
    if (machineScope && required) throw new ForbiddenException('Conflicting identity requirements')
    if (machineScope) {
      if (!request.machine) {
        if (request.user) throw new ForbiddenException('Machine identity required')
        throw new UnauthorizedException()
      }
      if (!request.machine.scopes.includes(machineScope)) throw new ForbiddenException('Insufficient scope')
      return true
    }
    if (!required) return true // No permission required

    if (request.machine) throw new ForbiddenException('User identity required')
    const user = request.user as { permissions?: string[] } | undefined
    if (!user) throw new UnauthorizedException()

    const authority = toAuthority(required)
    if (!hasPermission(user.permissions ?? [], authority)) {
      throw new ForbiddenException(`Missing permission: ${authority}`)
    }

    return true
  }
}
