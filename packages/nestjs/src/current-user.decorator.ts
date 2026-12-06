import { createParamDecorator, ForbiddenException, UnauthorizedException, type ExecutionContext } from '@nestjs/common'

/**
 * Extract the authenticated user from the request.
 *
 * @example
 * ```ts
 * @Get('me')
 * getProfile(@CurrentUser() user: IamJwtPayload & { permissions: string[] }) {
 *   return { userId: user.sub }
 * }
 * ```
 */
export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext) => {
    const request = ctx.switchToHttp().getRequest()
    if (request.machine) throw new ForbiddenException('User identity required')
    return request.user
  },
)

export const CurrentMachine = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const request = ctx.switchToHttp().getRequest()
  if (!request.machine) {
    if (request.user) throw new ForbiddenException('Machine identity required')
    throw new UnauthorizedException()
  }
  return request.machine
})
