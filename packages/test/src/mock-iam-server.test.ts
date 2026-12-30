import { afterEach, describe, expect, it, vi } from 'vitest'
import { PortalOpenApiClient, PortalOpenApiError, ROLES_WRITE_SCOPE } from '@axis-iam/vertex/server'
import { createMockIamFetch } from './index.js'

const issuer = 'https://issuer.example.test/tenant'
const portalEndpoint = 'https://portal.example.test/app'
const timestamp = '2026-12-31T00:00:00Z'
const roles = ['viewer', 'admin', 'manager'].map((key, index) => ({
  id: '0193ab70-0000-7000-8000-00000000000' + index, key, name: key, description: null,
  version: 1, system: false, createdAt: timestamp, updatedAt: timestamp,
}))
const mock = createMockIamFetch({
  endpoint: issuer + '/', portalEndpoint: portalEndpoint + '/', portalRoles: roles, rolesToPerms: { admin: ['orders:read'] },
})
const config = { issuer, portalEndpoint, clientId: 'test', clientSecret: 'fixture' }
const path = portalEndpoint + '/open/v1/roles'

describe('Portal Open API role fixture', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('serves ordered Spring pages to the official client, including a short and a past-end page', async () => {
    const fetch = vi.fn(mock)
    vi.stubGlobal('fetch', fetch)
    const client = new PortalOpenApiClient(config)
    const all = await client.listRoles()
    expect(all.content.map(role => role.key)).toEqual(['admin', 'manager', 'viewer'])
    expect(all.page).toEqual({ number: 0, size: 20, totalElements: 3, totalPages: 1 })
    expect(await client.listRoles({ page: 1, size: 2 })).toEqual({
      content: [{ ...roles[0], etag: '' }], page: { number: 1, size: 2, totalElements: 3, totalPages: 2 },
    })
    expect(await client.listRoles({ page: 2, size: 2 })).toEqual({
      content: [], page: { number: 2, size: 2, totalElements: 3, totalPages: 2 },
    })
    expect(fetch.mock.calls.map(([url]) => url)).toEqual([
      issuer + '/oauth2/token', path + '?page=0&size=20', path + '?page=1&size=2', path + '?page=2&size=2',
    ])
    expect(roles[0].key).toBe('viewer')
  })

  it('requires a read bearer and permits explicit recovery after a 403', async () => {
    vi.stubGlobal('fetch', mock)
    const client = new PortalOpenApiClient(config)
    const write = await client.getMachineToken(ROLES_WRITE_SCOPE)
    const headers = { Authorization: 'Bearer ' + write.accessToken }
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) =>
      mock(input, init?.method === 'GET' ? { ...init, headers } : init))
    const error = await client.listRoles().catch(error => error)
    expect(error).toBeInstanceOf(PortalOpenApiError)
    expect(error).toMatchObject({ status: 403, code: 'OPEN_API_SCOPE_INSUFFICIENT' })
    vi.stubGlobal('fetch', mock)
    await expect(client.listRoles()).resolves.toMatchObject({ page: { totalElements: 3 } })
    expect((await mock(path)).status).toBe(401)
    expect((await mock(path, { headers })).status).toBe(403)
    const read = await client.getMachineToken('roles:read')
    const other = createMockIamFetch({ endpoint: issuer, portalEndpoint, rolesToPerms: {} })
    expect((await other(path, { headers: { Authorization: 'Bearer ' + read.accessToken } })).status).toBe(401)
    for (const query of ['?page=-1', '?size=0', '?size=101', '?page=2147483648', '?size=2&size=1']) {
      const request = new Request(path + query, { headers: { authorization: 'Bearer ' + read.accessToken } })
      expect((await mock(request)).status).toBe(400)
    }
  })

  it('rejects ambiguous, broad and unsupported grants, retaining the permission and JWKS fixtures', async () => {
    const endpoint = issuer + '/oauth2/token'
    const form = 'grant_type=client_credentials&scope='
    const headers = { Authorization: 'Basic ' + btoa('test:fixture'), 'Content-Type': 'application/x-www-form-urlencoded' }
    for (const value of ['', 'portal:openapi:read', 'portal:openapi:write', 'users:read', 'roles:read roles:write', 'roles:read&scope=roles:read']) {
      const response = await mock(endpoint, { method: 'POST', headers, body: form + value })
      expect(response.status).toBe(400)
      expect(await response.json()).toEqual({ error: 'invalid_scope' })
    }
    expect((await mock(endpoint, { method: 'POST', body: form + 'roles:read' })).status).toBe(401)
    const resolved = await mock(issuer + '/open/v1/permissions:resolve', { method: 'POST', body: JSON.stringify({ roles: ['admin'] }) })
    expect(await resolved.json()).toEqual({ permissions: ['orders:read'] })
    expect(await (await mock(issuer + '/oauth2/jwks')).json()).toEqual({ keys: [] })
    expect(await (await mock(issuer + '/open/v1/apps/test/permissions')).json()).toMatchObject({ roles: [] })
  })
})
