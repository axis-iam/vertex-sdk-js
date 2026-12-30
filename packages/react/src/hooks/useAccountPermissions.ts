import { useCallback, useEffect, useMemo } from 'react'
import { SessionInvalidatedError } from '@axis-iam/vertex'
import type {
  AccountPermissionCheckInput,
  AccountPermissionCheckResponse,
  AccountPermissionSummary,
} from '../core/types'
import { IamApiError, IamConfigurationError } from '../core/types'
import { assertPermissionTarget, permissionCheckInput, PermissionContextError } from '../core/account-permissions'
import { usePermissionInvalidation, type PermissionCheck, type PermissionRequest } from './usePermissionInvalidation'
import { useAccountRequestState } from './useAccountRequestState'

export interface UseAccountPermissionsOptions {
  enabled?: boolean
  organizationId?: string | null
}

export interface UseAccountPermissionsResult {
  summary: AccountPermissionSummary | null
  lastCheck: AccountPermissionCheckResponse | null
  isLoading: boolean
  isChecking: boolean
  error: Error | null
  refetch: (organizationId?: string | null) => Promise<AccountPermissionSummary | null>
  checkPermission: (input: AccountPermissionCheckInput) => Promise<AccountPermissionCheckResponse>
}

export function useAccountPermissions(options: UseAccountPermissionsOptions = {}): UseAccountPermissionsResult {
  const { enabled = true, organizationId = null } = options
  const invalidOptions = 'orgId' in options || typeof enabled !== 'boolean'
  const { client, isAuthenticated, isLoaded, context, begin, patch, value } = useAccountRequestState({
    summary: null as AccountPermissionSummary | null,
    lastCheck: null as AccountPermissionCheckResponse | null,
    isLoading: enabled,
    isChecking: false,
    summaryError: null as Error | null,
    checkError: null as Error | null,
  }, invalidOptions ? undefined : organizationId)
  const applicationId = context?.applicationId
  const principalOrganization = context?.organizationId

  // The latest read and check may have different explicit targets.
  const targets = useMemo<{ summary?: PermissionRequest; check?: PermissionCheck }>(() => ({}), [begin])
  const observations = usePermissionInvalidation(useCallback(update => {
    const { scope, order, summary, error, changed } = update
    if (targets.summary?.scope === scope) {
      if (targets.summary.order <= order) {
        patch(begin('summary'), { summary, summaryError: error, isLoading: false })
      } else if (changed) {
        // Replace obsolete content without ending a newer read still in flight.
        patch(begin('content'), { summary })
      }
    }
    if (targets.check?.retiredBy(update)) {
      patch(begin('check'), { lastCheck: null, checkError: targets.summary?.scope === scope ? null : error, isChecking: false })
    }
  }, [targets, begin, patch]))

  const assertContext = useCallback((result: AccountPermissionSummary | AccountPermissionCheckResponse, target: string | null) => {
    const expectedOrganization = target ?? principalOrganization
    if (applicationId !== undefined && result.applicationId !== applicationId) {
      throw new IamConfigurationError('Permission context mismatch')
    }
    if (expectedOrganization !== undefined && result.organizationId !== expectedOrganization) {
      throw new PermissionContextError()
    }
  }, [applicationId, principalOrganization])

  const refetch = useCallback(async (target: string | null = organizationId) => {
    const request = begin('summary')
    if (!request.isCurrent()) return null
    if (!isAuthenticated) {
      patch(request, { summary: null, summaryError: authenticationRequired(), isLoading: false })
      return null
    }

    const scope = target ?? principalOrganization ?? null
    const read = observations.start(scope)
    targets.summary = undefined
    patch(request, current => ({
      isLoading: true, summaryError: null,
      summary: current.summary?.organizationId === scope ? current.summary : null,
    }))
    try {
      if (invalidOptions) throw new IamConfigurationError('Invalid permission options')
      assertPermissionTarget(target)
      targets.summary = read
      // The cookie client checks its current organization locally, without sending a query parameter.
      const expected = client.mode === 'server_session' ? target ?? principalOrganization : target
      const next = await client.getAccountPermissionSummary(expected)
      if (!request.isCurrent()) return null
      assertContext(next, target)
      observations.publish(read, next)
      return next
    } catch (err) {
      if (!request.isCurrent()) return null
      const error = err instanceof Error ? err : new Error('Account permissions are unavailable')
      const outcome = observations.invalidate(read, error)
      if (outcome === 'local') patch(request, { summary: null, summaryError: error, isLoading: false })
      if (outcome === 'stale') patch(request, { isLoading: false })
      return null
    }
  }, [begin, patch, client, isAuthenticated, organizationId, principalOrganization, assertContext, targets, observations, invalidOptions])

  const checkPermission = useCallback(async (input: AccountPermissionCheckInput) => {
    const request = begin('check')
    request.assertCurrent()
    targets.check = undefined
    patch(request, { isChecking: true, lastCheck: null, checkError: null })
    try {
      if (!isAuthenticated) throw authenticationRequired()
      if (invalidOptions) throw new IamConfigurationError('Invalid permission options')
      const { permission, organizationId: target = organizationId } = permissionCheckInput(input, organizationId)
      const check = observations.startCheck(target ?? principalOrganization ?? null, permission)
      targets.check = check
      const next = await client.checkAccountPermission({ permission, organizationId: target })
      request.assertCurrent()
      assertContext(next, target)
      if (next.permission !== permission) throw new IamConfigurationError('Permission check mismatch')
      if (!check.accepts(next)) {
        patch(begin('check'), { lastCheck: null, checkError: null, isChecking: false })
        throw new SessionInvalidatedError()
      }
      observations.confirm(check)
      patch(request, { lastCheck: next, isChecking: false })
      return next
    } catch (err) {
      request.assertCurrent()
      const error = err instanceof Error ? err : new Error('Account permission could not be checked')
      const outcome = targets.check ? observations.invalidate(targets.check, error) : 'local'
      if (outcome === 'stale') {
        patch(request, { isChecking: false })
        throw new SessionInvalidatedError()
      }
      if (outcome === 'local') patch(request, { lastCheck: null, checkError: error, isChecking: false })
      throw error
    }
  }, [begin, patch, client, isAuthenticated, organizationId, principalOrganization, assertContext, targets, observations, invalidOptions])

  useEffect(() => {
    if (enabled && isLoaded) void refetch()
    else patch(begin('summary'), { isLoading: enabled })
  }, [enabled, isLoaded, refetch, begin, patch])

  return {
    summary: value.summary,
    lastCheck: value.lastCheck,
    isLoading: value.isLoading,
    isChecking: value.isChecking,
    error: value.checkError ?? value.summaryError,
    refetch,
    checkPermission,
  }
}

function authenticationRequired() {
  return new IamApiError('Authentication is required', { status: 401, code: 'UNAUTHENTICATED' })
}
