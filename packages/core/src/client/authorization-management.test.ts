import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as transport from './user-directory-transport.js'
import {
  PortalOpenApiClient, ROLES_READ_SCOPE, ROLES_WRITE_SCOPE, PERMISSIONS_READ_SCOPE,
  PERMISSIONS_WRITE_SCOPE, ROLE_PERMISSIONS_READ_SCOPE, ROLE_PERMISSIONS_WRITE_SCOPE,
  USER_ROLES_READ_SCOPE, USER_ROLES_WRITE_SCOPE, ROLE_ASSIGNMENTS_READ_SCOPE,
  type AuthorizationPageOptions, type RoleAssignment, type RoleAssignmentListOptions,
} from '../server.js'

const roleId = '123e4567-e89b-42d3-a456-426614174000'
const permissionId = '223e4567-e89b-42d3-a456-426614174000'
const userId = '323e4567-e89b-42d3-a456-426614174000'
const assignmentId = '423e4567-e89b-42d3-a456-426614174000'
const timestamp = '2026-07-15T00:00:00Z'
const page = { size: 20, number: 0, totalElements: 1, totalPages: 1 }
const role = { id: roleId, key: 'admin', name: 'Admin', description: null, system: false, version: 1, createdAt: timestamp, updatedAt: timestamp }
const permission = { id: permissionId, resource: 'orders', action: 'read', key: 'orders:read', name: 'Read orders', description: null, source: 'MANUAL', version: 1, createdAt: timestamp, updatedAt: timestamp }
const assignment = { id: assignmentId, userId, roleId, organizationId: null, conditionExpression: null, conditionDescription: null, version: 1, createdAt: timestamp, updatedAt: timestamp }

describe('authorization management helpers', () => {
  afterEach(() => vi.restoreAllMocks())

  it('uses all eight exact scopes, methods, paths, and concurrency headers', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []
    const tokenScopes: string[] = []
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input); calls.push({ url, init })
      if (url.endsWith('/oauth2/token')) {
        const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope')!
        tokenScopes.push(scope)
        return json({ access_token: scope.replace(/:/g, '-') + '-token', token_type: 'Bearer', expires_in: 3600, scope })
      }
      const path = new URL(url).pathname; const method = init?.method
      if (method === 'DELETE') return new Response(null, { status: 204 })
      if (path.endsWith('/permissions') && path.includes(`/roles/${roleId}`)) {
        return method === 'GET' ? json({ content: [{ roleId, permissionId, createdAt: timestamp }], page }, 200, { ETag: '"1"' }) : json({ roleId, permissionIds: [permissionId], version: 2 }, 200, { ETag: '"2"' })
      }
      if (path.includes(`/users/${userId}/roles`)) return path.endsWith('/roles') && method === 'GET' ? json({ content: [assignment], page }) : json(assignment, method === 'POST' ? 201 : 200, { ETag: '"1"' })
      if (path.startsWith('/open/v1/permissions')) return path === '/open/v1/permissions' && method === 'GET' ? json({ content: [permission], page }) : json(permission, method === 'POST' ? 201 : 200, { ETag: '"1"' })
      return path === '/open/v1/roles' && method === 'GET' ? json({ content: [role], page }) : json(role, method === 'POST' ? 201 : 200, { ETag: '"1"' })
    })
    const client = new PortalOpenApiClient({ issuer: 'https://auth.test', portalEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret', tokenSkewSeconds: 0 })
    await client.listRoles(); await client.getRole(roleId); await client.createRole({ key: 'admin', name: 'Admin' }, { idempotencyKey: 'role-key' }); await client.updateRole(roleId, { name: 'Admin 2' }, '"1"'); await client.deleteRole(roleId, '"2"')
    await client.listPermissions(); await client.getPermission(permissionId); await client.createPermission({ resource: 'orders', action: 'read', name: 'Read' }, { idempotencyKey: 'permission-key' }); await client.updatePermission(permissionId, { name: 'Read 2' }, '"1"'); await client.deletePermission(permissionId, '"2"')
    await client.listRolePermissions(roleId); await client.replaceRolePermissions(roleId, [permissionId], '"1"')
    await client.listUserRoles(userId); await client.createUserRole(userId, { roleId, condition: null }, { idempotencyKey: 'assignment-key' }); await client.updateUserRole(userId, assignmentId, { condition: { expression: "department == 'sales'", description: null } }, '"1"'); await client.deleteUserRole(userId, assignmentId, '"2"')
    expect(new Set(tokenScopes)).toEqual(new Set([ROLES_READ_SCOPE, ROLES_WRITE_SCOPE, PERMISSIONS_READ_SCOPE, PERMISSIONS_WRITE_SCOPE, ROLE_PERMISSIONS_READ_SCOPE, ROLE_PERMISSIONS_WRITE_SCOPE, USER_ROLES_READ_SCOPE, USER_ROLES_WRITE_SCOPE]))
    expect(calls.some((call) => (call.init?.headers as Record<string,string>)?.['Idempotency-Key'] === 'role-key')).toBe(true)
    expect(calls.filter((call) => ['PATCH','PUT','DELETE'].includes(call.init?.method ?? '')).every((call) => (call.init?.headers as Record<string,string>)?.['If-Match']?.startsWith('"'))).toBe(true)
  })

  it('rejects invalid grants, page bounds, ETags, and malformed pages', async () => {
    const client = new PortalOpenApiClient({ issuer: 'https://auth.test', portalEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    await expect(client.createPermission({ resource: '*', action: 'read', name: 'bad' })).rejects.toMatchObject({ code: 'invalid_permission_key' })
    await expect(client.listRoles({ size: 101 })).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    await expect(client.updateRole(roleId, { name: 'x' }, 'W/"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => String(input).endsWith('/oauth2/token') ? json({ access_token: 't', token_type: 'Bearer', expires_in: 3600, scope: new URLSearchParams(await new Response(init?.body).text()).get('scope') }) : json({ content: [] }))
    await expect(client.listRoles()).rejects.toMatchObject({ code: 'invalid_authorization_response' })
  })

  it('binds object responses to the requested path identity', async () => {
    let responseBody: unknown = role
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => String(input).endsWith('/oauth2/token')
      ? json({ access_token: 't', token_type: 'Bearer', expires_in: 3600, scope: new URLSearchParams(await new Response(init?.body).text()).get('scope') })
      : json(responseBody, 200, { ETag: '"1"' }))
    const client = new PortalOpenApiClient({ issuer: 'https://auth.test', portalEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    const wrongId = '523e4567-e89b-42d3-a456-426614174000'
    responseBody = { ...role, id: wrongId }
    await expect(client.getRole(roleId)).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    await expect(client.updateRole(roleId, { name: 'x' }, '"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { ...permission, id: wrongId }
    await expect(client.getPermission(permissionId)).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    await expect(client.updatePermission(permissionId, { name: 'x' }, '"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { roleId: wrongId, permissionIds: [permissionId], version: 0 }
    await expect(client.replaceRolePermissions(roleId, [permissionId], '"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { ...assignment, userId: wrongId }
    await expect(client.createUserRole(userId, { roleId })).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { ...assignment, roleId: wrongId }
    await expect(client.createUserRole(userId, { roleId })).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { ...assignment, userId: wrongId }
    await expect(client.updateUserRole(userId, assignmentId, { condition: null }, '"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { ...assignment, id: wrongId }
    await expect(client.updateUserRole(userId, assignmentId, { condition: null }, '"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { roleId, permissionIds: [permissionId] }
    await expect(client.replaceRolePermissions(roleId, [permissionId], '"1"')).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { id: assignmentId, userId, roleId, organizationId: null, conditionExpression: null, conditionDescription: null, createdAt: timestamp, updatedAt: timestamp }
    await expect(client.createUserRole(userId, { roleId })).rejects.toMatchObject({ code: 'invalid_authorization_response' })
    responseBody = { ...role, version: 0, system: false }
    await expect(client.getRole(roleId)).resolves.toMatchObject({ id: roleId, system: false, version: 0 })
    responseBody = { ...permission, version: 0 }
    await expect(client.getPermission(permissionId)).resolves.toMatchObject({ id: permissionId, version: 0 })
    responseBody = { roleId, permissionIds: [permissionId], version: 0 }
    await expect(client.replaceRolePermissions(roleId, [permissionId], '"0"')).resolves.toMatchObject({ roleId, version: 0 })
    responseBody = { ...assignment, version: 0 }
    await expect(client.createUserRole(userId, { roleId })).resolves.toMatchObject({ id: assignmentId, version: 0 })
    await expect(client.updateUserRole(userId, assignmentId, { condition: null }, '"0"')).resolves.toMatchObject({ id: assignmentId, version: 0 })
    responseBody = { content: [], page: { size: 20, number: 0, totalElements: 0, totalPages: 0 } }
    await expect(client.listRoles()).resolves.toMatchObject({ content: [], page: { number: 0, totalElements: 0, totalPages: 0 } })
  })

  it.each([
    ['role UUID', '/open/v1/roles?page=0&size=20', { content: [{ ...role, id: 'not-a-uuid' }], page }],
    ['role timestamp', '/open/v1/roles?page=0&size=20', { content: [{ ...role, createdAt: 'yesterday' }], page }],
    ['role calendar timestamp', '/open/v1/roles?page=0&size=20', { content: [{ ...role, createdAt: '2026-02-30T00:00:00Z' }], page }],
    ['page size', '/open/v1/roles?page=0&size=20', { content: [role], page: { ...page, size: 1000 } }],
    ['page content consistency', '/open/v1/roles?page=0&size=20', { content: [role], page: { ...page, size: 1, totalElements: 0, totalPages: 0 } }],
    ['page number bounds', '/open/v1/roles?page=0&size=20', { content: [role], page: { size: 1, number: 1, totalElements: 1, totalPages: 1 } }],
    ['underfilled page', '/open/v1/roles?page=0&size=20', { content: [role], page: { size: 2, number: 0, totalElements: 2, totalPages: 1 } }],
    ['missing page number', '/open/v1/roles?page=0&size=20', { content: [], page: { size: 20, totalElements: 0, totalPages: 0 } }],
    ['missing page totalElements', '/open/v1/roles?page=0&size=20', { content: [], page: { size: 20, number: 0, totalPages: 0 } }],
    ['missing page totalPages', '/open/v1/roles?page=0&size=20', { content: [], page: { size: 20, number: 0, totalElements: 0 } }],
    ['missing role system', '/open/v1/roles?page=0&size=20', { content: [{ ...role, system: undefined }], page }],
    ['missing role version', '/open/v1/roles?page=0&size=20', { content: [{ ...role, version: undefined }], page }],
    ['permission source', '/open/v1/permissions?page=0&size=20', { content: [{ ...permission, source: 'CUSTOM' }], page }],
    ['permission grant', '/open/v1/permissions?page=0&size=20', { content: [{ ...permission, resource: 'Orders', key: 'Orders:read' }], page }],
    ['missing permission version', '/open/v1/permissions?page=0&size=20', { content: [{ ...permission, version: undefined }], page }],
    ['binding relationship UUID', `/open/v1/roles/${roleId}/permissions?page=0&size=20`, { content: [{ roleId: 'not-a-uuid', permissionId, createdAt: timestamp }], page }],
    ['binding path relationship', `/open/v1/roles/${roleId}/permissions?page=0&size=20`, { content: [{ roleId: '523e4567-e89b-42d3-a456-426614174000', permissionId, createdAt: timestamp }], page }],
    ['binding timestamp', `/open/v1/roles/${roleId}/permissions?page=0&size=20`, { content: [{ roleId, permissionId, createdAt: 'invalid' }], page }],
    ['assignment reference UUID', `/open/v1/users/${userId}/roles?page=0&size=20`, { content: [{ ...assignment, roleId: 'not-a-uuid' }], page }],
    ['assignment path relationship', `/open/v1/users/${userId}/roles?page=0&size=20`, { content: [{ ...assignment, userId: '523e4567-e89b-42d3-a456-426614174000' }], page }],
    ['assignment timestamp', `/open/v1/users/${userId}/roles?page=0&size=20`, { content: [{ ...assignment, updatedAt: 'invalid' }], page }],
  ])('fails closed for malformed %s responses', async (_name, expectedPath, responseBody) => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/oauth2/token')) {
        const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope')!
        return json({ access_token: 'token', token_type: 'Bearer', expires_in: 3600, scope })
      }
      expect(new URL(String(input)).pathname + new URL(String(input)).search).toBe(expectedPath)
      return json(responseBody, 200, expectedPath.includes(`roles/${roleId}/permissions`) ? { ETag: '"1"' } : {})
    })
    const client = new PortalOpenApiClient({ issuer: 'https://auth.test', portalEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    const call = expectedPath.includes(`/roles/${roleId}/permissions`)
      ? client.listRolePermissions(roleId)
      : expectedPath.startsWith(`/open/v1/users/${userId}`)
        ? client.listUserRoles(userId)
        : expectedPath.startsWith('/open/v1/permissions')
          ? client.listPermissions()
          : client.listRoles()
    await expect(call).rejects.toMatchObject({ code: 'invalid_authorization_response' })
  })
})

function json(body: unknown, status = 200, headers: HeadersInit = {}): Response { return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } }) }

describe('authorization page responses', () => {
  const max = 2_147_483_647
  const invalid = { name: 'PortalOpenApiError', status: 0, code: 'invalid_authorization_response' }
  const binding = { roleId, permissionId, createdAt: timestamp }
  let client: PortalOpenApiClient
  let response: unknown

  beforeEach(() => {
    client = new PortalOpenApiClient({ issuer: 'https://auth.test', portalEndpoint: 'https://portal.test',
      clientId: 'example', clientSecret: 'fixture' })
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (url, init) => {
      if (String(url).endsWith('/oauth2/token')) {
        const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope')
        return json({ access_token: 'fixture', token_type: 'Bearer', expires_in: 600, scope })
      }
      if (typeof response === 'string') return new Response(response)
      return json(response, 200, { ETag: '"0"' })
    }))
  })
  afterEach(() => vi.unstubAllGlobals())

  it.each([
    { name: 'roles', row: role, read: (options: AuthorizationPageOptions) => client.listRoles(options) },
    { name: 'permissions', row: permission, read: (options: AuthorizationPageOptions) => client.listPermissions(options) },
    { name: 'bindings', row: binding, read: (options: AuthorizationPageOptions) => client.listRolePermissions(roleId, options) },
    { name: 'assignments', row: assignment, read: (options: AuthorizationPageOptions) => client.listUserRoles(userId, options) },
  ])('validates the requested page and Spring counts for $name', async ({ row, read }) => {
    const content = [row]
    const capped = { number: 0, size: 1, totalElements: max + 1, totalPages: max }
    for (const metadata of [
      { ...capped, totalPages: max - 1 }, { ...capped, totalPages: max + 1 },
      { ...capped, totalElements: Number.MAX_SAFE_INTEGER + 1 },
      { size: 1, number: 1, totalElements: 2, totalPages: 2 }, { ...page, size: 2 },
    ]) {
      response = { content, page: metadata }
      await expect(read({ size: 1 })).rejects.toMatchObject(invalid)
    }
    for (const totalElements of [max, max + 1, Number.MAX_SAFE_INTEGER]) {
      response = { content, page: { ...capped, totalElements } }
      await expect(read({ size: 1 })).resolves.toMatchObject(response)
    }
    const last = { number: 1, size: 100, totalElements: 101, totalPages: 2 }
    response = { content: [], page: last }
    await expect(read({ page: 1, size: 100 })).rejects.toMatchObject(invalid)
    response = { content, page: last }
    const options = { page: 1, size: 100 }
    const pending = read(options)
    options.page = 2
    await expect(pending).resolves.toMatchObject(response)
    response = { content, page: { ...last, number: 2 } }
    await expect(read(options)).rejects.toMatchObject(invalid)
    response = { content: [], page: { ...last, number: 2 } }
    await expect(read(options)).resolves.toMatchObject(response)
  })

  it('uses int page bounds and rejects malformed or imprecise metadata before returning rows', async () => {
    for (const options of [{ page: -1 }, { page: max + 1 }, { size: 0 }, { size: 101 }]) {
      await expect(client.listRoles(options)).rejects.toMatchObject(invalid)
    }
    expect(fetch).not.toHaveBeenCalled()
    const raw = JSON.stringify({ content: [role], page })
    for (const text of ['{', raw.replace('"number":0', '"number":1e-400'),
      raw.replace('"totalElements":1', '"totalElements":0.99999999999999999')]) {
      response = text
      await expect(client.listRoles()).rejects.toMatchObject(invalid)
    }
    response = { content: [], page: { number: max, size: 100, totalElements: 0, totalPages: 0 } }
    await expect(client.listRoles({ page: max, size: 100 })).resolves.toEqual(response)
  })
})

describe('role assignment reads', () => {
  const org = '01a2bf45-b137-7300-a64a-062ddc872f8c'
  const path = 'https://portal.test/open/v1/roles/' + roleId + '/assignments'
  const row: RoleAssignment = {
    id: assignmentId, userId, roleId, organizationId: null, conditional: false,
    createdAt: timestamp, updatedAt: '2026-12-29T00:49:07.760880Z',
  }
  const local = { ...row, id: '01a2bf45-bab0-75ed-bb7d-525507868992', organizationId: org, conditional: true }
  const one = { content: [row], page }
  const grant = { scope: ROLE_ASSIGNMENTS_READ_SCOPE, access_token: 'reader', token_type: 'Bearer', expires_in: 600 }
  const invalid = { name: 'PortalOpenApiError', code: 'invalid_role_assignment_response', status: 200 }
  let client: PortalOpenApiClient
  let token: unknown
  let response: unknown
  const calls: { url: string; init: transport.DirectoryRequest }[] = []

  beforeEach(() => {
    calls.length = 0
    response = one
    token = grant
    client = new PortalOpenApiClient({ issuer: 'https://auth.test', portalEndpoint: 'https://portal.test',
      clientId: 'example', clientSecret: 'fixture' })
    vi.spyOn(transport, 'sendDirectoryRequest').mockImplementation(async (url, init) => {
      calls.push({ url, init })
      const body = url.endsWith('/oauth2/token') ? token : response
      const raw = new Response(typeof body === 'string' ? body : JSON.stringify(body))
      return { status: 200, contentType: 'application/json', arrayBuffer: () => raw.arrayBuffer() }
    })
  })
  afterEach(() => vi.restoreAllMocks())

  it('snapshots filters and keeps distinct assignments for one user with a single exact grant', async () => {
    response = { content: [local, row], page: { ...page, totalElements: 2 } }
    await expect(client.listRoleAssignments(roleId.toUpperCase())).resolves.toEqual(response)
    response = one
    await expect(client.listRoleAssignments(roleId, { assignmentScope: 'APPLICATION' })).resolves.toEqual(one)
    const options: RoleAssignmentListOptions = { assignmentScope: 'ORGANIZATION', organizationId: org.toUpperCase(), size: 1 }
    response = { content: [local], page: { ...page, size: 1 } }
    const result = client.listRoleAssignments(roleId, options)
    options.organizationId = userId
    await expect(result).resolves.toEqual(response)
    expect(calls.map(call => call.url)).toEqual(['https://auth.test/oauth2/token', path,
      path + '?assignmentScope=APPLICATION', path + '?assignmentScope=ORGANIZATION&organizationId=' + org + '&size=1'])
    expect(calls[0].init.body).toBe('grant_type=client_credentials&scope=role_assignments%3Aread')
    for (const { init } of calls.slice(1)) {
      expect(init).toMatchObject({ method: 'GET', headers: { Authorization: 'Bearer reader' } })
      expect(init.body).toBeUndefined()
    }
  })

  it('rejects unknown and repeated filters, invalid UUIDs and overflowing offsets before issuance', async () => {
    for (const options of [null, [], { signal: null }, { sort: 'id' }, { assignmentScope: ['APPLICATION'] }, { page: [1] },
      { assignmentScope: 'ALL' }, { assignmentScope: 'organization' }, { assignmentScope: null },
      { organizationId: org }, { assignmentScope: 'APPLICATION', organizationId: null },
      { assignmentScope: 'ORGANIZATION' }, { assignmentScope: 'ORGANIZATION', organizationId: '1-2-3-4-5' },
      { page: null }, { page: -1 }, { page: 107374183 }, { page: 21474837, size: 100 },
      { size: null }, { size: 0 }, { size: 101 }, { size: 1.2 }, { size: '20' }, { size: NaN }]) {
      await expect(client.listRoleAssignments(roleId, options as RoleAssignmentListOptions)).rejects.toBeInstanceOf(TypeError)
    }
    await expect(client.listRoleAssignments(roleId + '/')).rejects.toBeInstanceOf(TypeError)
    expect(calls).toHaveLength(0)
  })

  it('binds every row to its role and scope and rejects duplicates and incomplete projections', async () => {
    for (const field of Object.keys(row)) {
      response = { content: [{ ...row, [field]: undefined }], page }
      await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject(invalid)
    }
    for (const patch of [{ id: '' }, { roleId: userId }, { userId: 4 }, { organizationId: false },
      { conditional: 'false' }, { createdAt: '2026-02-30T00:00:00Z' }, { updatedAt: null },
      { updatedAt: '2026-01-01T00:00:00+08:00' }, { version: 0 }]) {
      response = { content: [{ ...row, ...patch }], page }
      await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject(invalid)
    }
    response = { content: [row, row], page: { ...page, totalElements: 2 } }
    await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject(invalid)
    response = { content: [local], page }
    await expect(client.listRoleAssignments(roleId, { assignmentScope: 'APPLICATION' })).rejects.toMatchObject(invalid)
    const query = { assignmentScope: 'ORGANIZATION', organizationId: userId } as const
    await expect(client.listRoleAssignments(roleId, query)).rejects.toMatchObject(invalid)
    response = one
    await expect(client.listRoleAssignments(roleId, query)).rejects.toMatchObject(invalid)
    await expect(client.listRoleAssignments(roleId)).resolves.toEqual(one)
  })

  it('checks page identity, exact JSON counts, Spring int saturation and past-end pages', async () => {
    for (const patch of [{ number: 1 }, { size: 19 }, { totalPages: 2 }, { totalElements: 0 }, { totalElements: 2 }]) {
      response = { content: [row], page: { ...page, ...patch } }
      await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject(invalid)
    }
    const max = 2_147_483_647
    response = { content: [], page: { ...page, number: max, size: 1 } }
    await expect(client.listRoleAssignments(roleId, { page: max, size: 1 })).resolves.toEqual(response)
    for (const totalElements of [max, max + 1, Number.MAX_SAFE_INTEGER]) {
      const counts = { ...page, size: 1, totalElements }
      response = { content: [row], page: { ...counts, totalPages: max - 1 } }
      await expect(client.listRoleAssignments(roleId, { size: 1 })).rejects.toMatchObject(invalid)
      response = { content: [row], page: { ...counts, totalPages: max } }
      await expect(client.listRoleAssignments(roleId, { size: 1 })).resolves.toEqual(response)
    }
    const raw = JSON.stringify(response)
    for (const count of ['9007199254740992', '9007199254740990.9', '9007199254740991.0']) {
      response = raw.replace('9007199254740991', count)
      await expect(client.listRoleAssignments(roleId, { size: 1 })).rejects.toMatchObject(invalid)
    }
    response = JSON.stringify(one).replace('"number":0', '"number":1e-400')
    await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject(invalid)
  })

  it('never caches a missing, adjacent or combined scope or rounded lifetime', async () => {
    for (const scope of [undefined, USER_ROLES_READ_SCOPE, 'role_assignments:read users:read']) {
      token = { ...grant, scope }
      await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject({ name: 'PortalOpenApiTokenError', code: 'invalid_scope' })
    }
    token = JSON.stringify(grant).replace('600', '600.0000000000000001')
    await expect(client.listRoleAssignments(roleId)).rejects.toMatchObject({ code: 'invalid_token_response' })
    expect(calls.map(call => call.url)).toEqual(Array(4).fill('https://auth.test/oauth2/token'))
    token = grant
    await expect(client.listRoleAssignments(roleId)).resolves.toEqual(one)
  })
})
