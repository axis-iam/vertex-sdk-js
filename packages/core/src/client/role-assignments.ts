import { isInstant, isRecord } from './authorization-error.js'
import { exactRecord } from './iam-client.js'
import type { AuthorizationPageMetadata, AuthorizationPageOptions } from './portal-open-api-client.js'

export type RoleAssignmentListOptions = AuthorizationPageOptions & { signal?: AbortSignal } & (
  | { assignmentScope?: 'APPLICATION'; organizationId?: never }
  | { assignmentScope: 'ORGANIZATION'; organizationId: string }
)

export interface RoleAssignment {
  id: string
  userId: string
  roleId: string
  organizationId: string | null
  /** Indicates the presence of a condition, independent of its current outcome. */
  conditional: boolean
  createdAt: string
  updatedAt: string
}

export interface RoleAssignmentPage {
  content: RoleAssignment[]
  page: AuthorizationPageMetadata
}

const maxPageInt = 2_147_483_647
const optionKeys = ['assignmentScope', 'organizationId', 'page', 'size', 'signal']

function uuid(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)) {
    throw new TypeError('Expected a UUID for role assignment lookup')
  }
  return value.toLowerCase()
}

export function roleAssignmentQuery(roleId: string, options: unknown) {
  if (!isRecord(options) || Object.prototype.toString.call(options) !== '[object Object]' ||
      Object.keys(options).some(key => !optionKeys.includes(key))) {
    throw new TypeError('Unsupported role assignment options')
  }
  const { assignmentScope, organizationId, page, size, signal } = options
  if (signal !== undefined && !(signal instanceof AbortSignal)) throw new TypeError('Expected an AbortSignal')
  if (assignmentScope !== undefined && assignmentScope !== 'APPLICATION' && assignmentScope !== 'ORGANIZATION') {
    throw new TypeError('Invalid assignment scope')
  }
  if ((assignmentScope === 'ORGANIZATION') !== (organizationId !== undefined)) {
    throw new TypeError('Only ORGANIZATION requires an organization ID')
  }
  const number = page === undefined ? 0 : page
  const limit = size === undefined ? 20 : size
  if (typeof number !== 'number' || !Number.isSafeInteger(number) || number < 0 ||
      typeof limit !== 'number' || !Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
      number * limit > maxPageInt) {
    throw new TypeError('Invalid role assignment page or size')
  }
  const role = uuid(roleId)
  const organization = organizationId === undefined ? null : uuid(organizationId)
  const params = new URLSearchParams()
  if (assignmentScope !== undefined) params.set('assignmentScope', assignmentScope)
  if (organization !== null) params.set('organizationId', organization)
  if (page !== undefined) params.set('page', String(page))
  if (size !== undefined) params.set('size', String(size))
  const query = params.toString()
  const path = '/open/v1/roles/' + role + '/assignments' + (query ? '?' + query : '')
  return { path, role, assignmentScope, organization, number, size: limit, signal }
}

type Query = ReturnType<typeof roleAssignmentQuery>

function isUtcInstant(value: unknown): value is string {
  return typeof value === 'string' && value.endsWith('Z') && isInstant(value)
}

function parseAssignment(value: unknown, query: Query): RoleAssignment {
  const fields = exactRecord(value, ['id', 'userId', 'roleId', 'organizationId', 'conditional', 'createdAt', 'updatedAt'], 'role assignment')
  const { conditional, createdAt, updatedAt } = fields
  const roleId = uuid(fields.roleId)
  const organizationId = fields.organizationId === null ? null : uuid(fields.organizationId)
  if (roleId !== query.role || (query.assignmentScope !== undefined && organizationId !== query.organization) ||
      typeof conditional !== 'boolean' || !isUtcInstant(createdAt) || !isUtcInstant(updatedAt)) {
    throw new TypeError('Invalid role assignment')
  }
  return { id: uuid(fields.id), userId: uuid(fields.userId), roleId, organizationId, conditional, createdAt, updatedAt }
}

export function parseRoleAssignmentPage(value: unknown, query: Query): RoleAssignmentPage {
  const { content, page } = exactRecord(value, ['content', 'page'], 'role assignments')
  const { number, size, totalElements, totalPages } = exactRecord(page, ['number', 'size', 'totalElements', 'totalPages'], 'role assignment page')
  // Spring narrows the page count to an int even when the underlying total is a long.
  if (!Array.isArray(content) || number !== query.number || size !== query.size ||
      typeof totalElements !== 'number' || !Number.isSafeInteger(totalElements) || totalElements < 0 ||
      totalPages !== Math.min(maxPageInt, Math.ceil(totalElements / size)) ||
      content.length !== Math.max(0, Math.min(size, totalElements - number * size))) {
    throw new TypeError('Invalid role assignment page')
  }
  const rows = content.map((item: unknown) => parseAssignment(item, query))
  if (new Set(rows.map(row => row.id)).size !== rows.length) throw new TypeError('Duplicate role assignment')
  return { content: rows, page: { number, size, totalElements, totalPages } }
}
