import { IamConfigurationError } from './types'
import type { AccountPermissionCheckInput, AccountPermissionCheckResponse, AccountPermissionSummary } from './types'

export class PermissionContextError extends IamConfigurationError {
  constructor() { super('Permission context mismatch') }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/\s/.test(value)
}

function isPermission(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9_-]{1,128}:[a-z0-9_-]{1,128}$/.test(value)
}

export function assertPermissionTarget(target: unknown): asserts target is string | null | undefined {
  if (target !== undefined && target !== null && !isIdentifier(target)) {
    throw new IamConfigurationError('Invalid permission organization')
  }
}

export function permissionCheckInput(value: unknown, defaultOrganization?: string | null): AccountPermissionCheckInput {
  if (!isRecord(value) || 'orgId' in value || Object.keys(value).some(key => key !== 'permission' && key !== 'organizationId')) {
    throw new IamConfigurationError('Invalid permission check input')
  }
  const { permission, organizationId = defaultOrganization } = value
  if (!isPermission(permission)) throw new IamConfigurationError('Invalid permission check input')
  assertPermissionTarget(organizationId)
  return organizationId === undefined ? { permission } : { permission, organizationId }
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(item => typeof item === 'string' && item.trim().length > 0)
}

function permissionContext(data: Record<string, unknown>) {
  const { applicationId, organizationId, roles } = data
  if (!isIdentifier(applicationId) || (organizationId !== null && !isIdentifier(organizationId)) || !isStringArray(roles)) {
    throw new IamConfigurationError('IAM permissions response was malformed')
  }
  return { applicationId, organizationId, roles: [...roles] }
}

export function normalizePermissionResponse(data: unknown): AccountPermissionSummary {
  if (!isRecord(data) || !isStringArray(data.permissions)) {
    throw new IamConfigurationError('IAM permissions response was malformed')
  }
  return { ...permissionContext(data), permissions: [...data.permissions] }
}

export function permissionCheckResponse(data: unknown, input: AccountPermissionCheckInput): AccountPermissionCheckResponse {
  if (!isRecord(data) || !isPermission(data.permission) || typeof data.allowed !== 'boolean') {
    throw new IamConfigurationError('IAM permission check response was malformed')
  }
  const context = permissionContext(data)
  if (input.organizationId != null && context.organizationId !== input.organizationId) throw new PermissionContextError()
  if (data.permission !== input.permission) throw new IamConfigurationError('Permission check mismatch')
  return { ...context, permission: data.permission, allowed: data.allowed }
}
