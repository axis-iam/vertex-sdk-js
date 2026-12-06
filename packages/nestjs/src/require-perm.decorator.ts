import { SetMetadata } from '@nestjs/common'
import type { PermissionKey } from '@axis-iam/vertex'
import { REQUIRE_PERM_METADATA, IS_PUBLIC_METADATA } from './constants.js'

/**
 * Require a specific permission on a route handler.
 *
 * @example
 * ```ts
 * @Get('posts')
 * @RequirePerm(MyPermissions.POSTS_READ)
 * list() { return this.postsService.findAll() }
 * ```
 */
export const RequirePerm = (perm: PermissionKey) =>
  SetMetadata(REQUIRE_PERM_METADATA, perm)

export const REQUIRE_MACHINE_SCOPE_METADATA = 'iam:machine_scope'
export const RequireMachineScope = (scope: string) => {
  if (!/^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/.test(scope)) throw new TypeError('Exact machine scope is required')
  return SetMetadata(REQUIRE_MACHINE_SCOPE_METADATA, scope)
}

/**
 * Mark a route as public (skip authentication).
 */
export const Public = () => SetMetadata(IS_PUBLIC_METADATA, true)
