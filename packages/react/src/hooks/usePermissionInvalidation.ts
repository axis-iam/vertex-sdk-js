import { createContext, useContext, useLayoutEffect, useMemo } from 'react'
import { hasPermission, SessionTransportError } from '@axis-iam/vertex'
import { PermissionContextError } from '../core/account-permissions'
import { IamApiError, type AccountPermissionCheckResponse, type AccountPermissionSummary, type IamUser } from '../core/types'

type Scope = string | null
export interface PermissionRequest {
  scope: Scope
  order: number
}
interface PermissionUpdate extends PermissionRequest {
  summary: AccountPermissionSummary | null
  error: Error | null
  changed: boolean
}
type Listener = (update: PermissionUpdate) => void

export interface PermissionCheck extends PermissionRequest {
  accepts: (response: AccountPermissionCheckResponse) => boolean
  retiredBy: (update: PermissionUpdate) => boolean
}

function sortedSet(values: string[]) {
  return [...new Set(values)].sort()
}

function grants({ roles, permissions }: Pick<AccountPermissionSummary, 'roles' | 'permissions'>) {
  return JSON.stringify([sortedSet(roles), sortedSet(permissions)])
}

// Each Provider generation has its own clock. Issue order, not completion order,
// determines which reads and checks a membership change can retire.
export class PermissionObservations {
  private sequence = 0
  private readonly contents = new Map<Scope, string | null>()
  private readonly confirmed = new Map<Scope, number>()
  readonly listeners = new Set<Listener>()

  constructor(user?: IamUser | null) {
    if (user) this.contents.set(user.authenticationContext.organizationId, grants(user))
  }

  start(scope: Scope): PermissionRequest {
    return { scope, order: ++this.sequence }
  }

  startCheck(scope: Scope, permission: string): PermissionCheck {
    const request = this.start(scope)
    // Either response can arrive first. A role can gain or lose this grant
    // without changing its key. Only the check supplies the public decision.
    let observed: string | undefined
    function agrees(roles: string[], allowed: boolean) {
      const key = JSON.stringify([sortedSet(roles), allowed])
      observed ??= key
      return observed === key
    }
    return {
      ...request,
      accepts: response => agrees(response.roles, response.allowed),
      retiredBy(update) {
        if (update.scope !== scope || update.order < request.order) return false
        const { summary } = update
        return update.changed || !summary || !agrees(summary.roles, hasPermission(summary.permissions, permission))
      },
    }
  }

  confirm({ scope, order }: PermissionRequest) {
    this.confirmed.set(scope, Math.max(order, this.confirmed.get(scope) ?? 0))
  }

  publish(request: PermissionRequest, summary: AccountPermissionSummary) {
    const previous = this.contents.get(request.scope)
    const next = grants(summary)
    this.contents.set(request.scope, next)
    this.confirm(request)
    const changed = previous !== undefined && previous !== next
    this.listeners.forEach(listener => listener({ ...request, summary, error: null, changed }))
  }

  invalidate(request: PermissionRequest, error: Error) {
    const lostAccess = error instanceof PermissionContextError ||
      ((error instanceof IamApiError || error instanceof SessionTransportError) &&
        (error.status === 401 || error.status === 403 || error.status === 404))
    if (!lostAccess) return 'local'
    if (request.order < (this.confirmed.get(request.scope) ?? 0)) return 'stale'
    this.contents.set(request.scope, null)
    this.listeners.forEach(listener => listener({ ...request, summary: null, error, changed: true }))
    return 'published'
  }
}

export const PermissionInvalidations = createContext<PermissionObservations | null>(null)

export function usePermissionInvalidation(listener: Listener) {
  const shared = useContext(PermissionInvalidations)
  const observations = useMemo(() => shared ?? new PermissionObservations(), [shared, listener])
  useLayoutEffect(() => {
    observations.listeners.add(listener)
    return () => { observations.listeners.delete(listener) }
  }, [observations, listener])
  return observations
}
