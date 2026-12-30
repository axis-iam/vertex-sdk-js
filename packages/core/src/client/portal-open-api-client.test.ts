import { once } from 'node:events'
import { createServer } from 'node:http'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as organizationHttp from './organization-http.js'
import * as transport from './user-directory-transport.js'
import {
  ROLES_READ_SCOPE,
  ROLES_WRITE_SCOPE,
  ORGANIZATIONS_READ_SCOPE,
  ORGANIZATIONS_WRITE_SCOPE,
  ORGANIZATION_INVITATIONS_READ_SCOPE,
  ORGANIZATION_INVITATIONS_WRITE_SCOPE,
  ORGANIZATION_MEMBERS_READ_SCOPE,
  ORGANIZATION_MEMBERS_WRITE_SCOPE,
  REGISTRATION_GRANTS_READ_SCOPE,
  REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE,
  REGISTRATION_GRANTS_WRITE_SCOPE,
  PortalOpenApiClient,
  PortalOpenApiError,
} from '../server.js'

describe('management DELETE responses over HTTP', () => {
  const id = '123e4567-e89b-42d3-a456-426614174000'
  const child = '223e4567-e89b-42d3-a456-426614174000'
  const version = '"7"'
  const org = 'organizations/' + id
  const operations: { path: string; run: (client: PortalOpenApiClient) => Promise<void> }[] = [
    { path: org, run: client => client.deleteOrganization(id, { ifMatch: version }) },
    { path: org + '/invitations/' + child, run: client => client.cancelOrganizationInvitation(id, child) },
    { path: org + '/members/' + child, run: client => client.removeOrganizationMember(id, child) },
    { path: 'roles/' + id, run: client => client.deleteRole(id, version) },
    { path: 'permissions/' + id, run: client => client.deletePermission(id, version) },
    { path: 'users/' + id + '/roles/' + child, run: client => client.deleteUserRole(id, child, version) },
  ]

  it.each(operations)('requires the first response to be 204 for $path', async ({ path, run }) => {
    const expected = 'DELETE /open/v1/' + path
    const requests: string[] = []
    let status = 204
    const server = createServer(async (req, res) => {
      if (req.url === '/oauth2/token') {
        let form = ''
        for await (const part of req) form += part
        const scope = new URLSearchParams(form).get('scope')
        res.setHeader('Content-Type', 'application/json')
        return res.end(JSON.stringify({ access_token: 'fixture', token_type: 'Bearer', expires_in: 3600, scope }))
      }
      req.resume()
      requests.push(req.method + ' ' + req.url)
      const first = status
      status = 204 // Any redirect or transparent replay would now report success.
      if (first === 307) res.setHeader('Location', '/redirect-target')
      if (first === 429) res.setHeader('Retry-After', '30')
      if (first === 503) {
        res.writeHead(503, { 'Content-Length': '100', Connection: 'close', 'Retry-After': '17' })
        return res.end('truncated')
      }
      res.writeHead(first)
      if (first === 201 || first === 307) return res.end('{"message":"private-detail"}')
      if (first === 206) return res.end('invalid JSON')
      if (first === 429) return res.end('{"error":"RATE_LIMITED","message":"Try later"}')
      res.end()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    try {
      const address = server.address()
      if (!address || typeof address === 'string') throw new Error('Expected a TCP listener')
      const issuer = 'http://127.0.0.1:' + address.port
      const client = new PortalOpenApiClient({ issuer, portalEndpoint: issuer, clientId: 'test', clientSecret: 'fixture' })
      for (const code of [200, 201, 202, 206, 302, 307, 409, 421, 429, 503]) {
        status = code
        const before = requests.length
        await expect(run(client)).rejects.toSatisfy((error: unknown) => {
          expect(error).toBeInstanceOf(PortalOpenApiError)
          expect(error).toMatchObject({ status: code })
          if (code < 400) {
            expect(error).toMatchObject({ details: undefined })
            expect(String(error)).not.toContain('private-detail')
          }
          if (code === 429) expect(error).toMatchObject({ code: 'RATE_LIMITED', message: 'Try later', retryAfter: '30' })
          if (code === 503) expect(error).toMatchObject({ code: 'HTTP_503', details: undefined, retryAfter: '17' })
          return true
        })
        expect(requests.slice(before)).toEqual([expected])
        await expect(run(client)).resolves.toBeUndefined()
        expect(requests.slice(before)).toEqual([expected, expected])
      }
    } finally {
      const closed = once(server, 'close')
      server.close()
      server.closeAllConnections()
      await closed
    }
  })
})

it('uses the first organization response and leaves recovery to the caller', async () => {
  const id = '123e4567-e89b-42d3-a456-426614174000'
  const child = '223e4567-e89b-42d3-a456-426614174000'
  const requests: string[] = []
  let status = 200
  const server = createServer(async (req, res) => {
    let data = ''
    for await (const part of req) data += part
    res.setHeader('Content-Type', 'application/json')
    if (req.url === '/oauth2/token') {
      const scope = new URLSearchParams(data).get('scope')
      return res.end(JSON.stringify({ access_token: 'fixture', token_type: 'Bearer', expires_in: 3600, scope }))
    }
    requests.push(req.method + ' ' + req.url)
    const first = status
    status = 200
    if (first === 307) res.setHeader('Location', '/unexpected')
    if (first === 429) res.setHeader('Retry-After', '17')
    res.writeHead(first, { ETag: '"7"' })
    if (first === 429) return res.end('{"error":"ORGANIZATION_INVITATION_RATE_LIMITED"}')
    res.end(JSON.stringify(req.method === 'POST' ? invitation(child) : organization(id)))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  try {
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Expected a TCP listener')
    const issuer = 'http://127.0.0.1:' + address.port
    const client = new PortalOpenApiClient({ issuer, portalEndpoint: issuer, clientId: 'test', clientSecret: 'fixture' })
    const read = () => client.getOrganization(id)
    const update = () => client.updateOrganization(id, { name: 'Acme' }, { ifMatch: '"7"' })
    const resend = () => client.resendOrganizationInvitation(id, child)
    for (const run of [read, update, resend]) {
      for (const code of [307, 421, 429]) {
        status = code
        const before = requests.length
        const expected = code === 429 ? { code: 'ORGANIZATION_INVITATION_RATE_LIMITED', retryAfter: '17' } : {}
        await expect(run()).rejects.toMatchObject({ name: 'PortalOpenApiError', status: code, ...expected })
        expect(requests).toHaveLength(before + 1)
        await expect(run()).resolves.toMatchObject({ id: run === resend ? child : id })
        expect(requests.slice(before)).toEqual([requests[before], requests[before]])
      }
    }
  } finally {
    const closed = once(server, 'close')
    server.close()
    server.closeAllConnections()
    await closed
  }
})

it('stops at the first redirect or 421 during issuance and role creation', async () => {
  const calls: string[] = []
  let refusal = 0
  let refuseToken = true
  const server = createServer(async (req, res) => {
    let data = ''
    for await (const part of req) data += part
    const token = req.url === '/oauth2/token'
    calls.push(req.method + ' ' + req.url)
    res.setHeader('Content-Type', 'application/json')
    if (refusal && token === refuseToken) {
      res.writeHead(refusal, { Location: '/unexpected' })
      refusal = 0
      return res.end('{}')
    }
    if (token) {
      const scope = new URLSearchParams(data).get('scope')
      return res.end(JSON.stringify({ access_token: 'fixture', token_type: 'Bearer', expires_in: 120, scope }))
    }
    res.writeHead(403)
    res.end(JSON.stringify({ error: 'OPEN_API_SCOPE_INSUFFICIENT' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  try {
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Expected a TCP listener')
    const issuer = 'http://127.0.0.1:' + address.port
    for (const status of [307, 308, 421]) {
      calls.length = 0
      const client = new PortalOpenApiClient({ issuer, portalEndpoint: issuer, clientId: 'test', clientSecret: 'fixture' })
      const create = () => client.createRole({ key: 'manager', name: 'Manager' }, { idempotencyKey: 'create-key' })
      refuseToken = true
      refusal = status
      await expect(create()).rejects.toMatchObject({ name: 'PortalOpenApiTokenError', status })
      expect(calls).toEqual(['POST /oauth2/token'])
      refuseToken = false
      refusal = status
      await expect(create()).rejects.toMatchObject({ name: 'PortalOpenApiError', status })
      expect(calls).toEqual(['POST /oauth2/token', 'POST /oauth2/token', 'POST /open/v1/roles'])
      await expect(create()).rejects.toMatchObject({ status: 403, code: 'OPEN_API_SCOPE_INSUFFICIENT' })
      expect(calls.slice(3)).toEqual(['POST /open/v1/roles'])
    }
  } finally {
    const closed = once(server, 'close')
    server.close()
    server.closeAllConnections()
    await closed
  }
})

describe('PortalOpenApiClient', () => {
  const role = {
    id: '123e4567-e89b-42d3-a456-426614174000', key: 'admin', name: 'Admin', description: null,
    system: false, version: 1, createdAt: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z',
  }
  const rolesPage = { content: [role], page: { ...page(), totalElements: 1, totalPages: 1 } }
  const originalFetch = globalThis.fetch
  const config = {
    issuer: 'https://auth.example.com/',
    portalEndpoint: 'https://portal.example.com/',
    clientId: 'm2m-client',
    clientSecret: 'm2m-secret',
    tokenSkewSeconds: 0,
  }

  beforeEach(() => {
    vi.useRealTimers()
    // Keep the same fixture queue for the scoped transports and generic Portal requests.
    const respond = async (url: string, init: transport.DirectoryRequest) => {
      const response = await fetch(url, init)
      return {
        status: response.status,
        etag: response.headers.get('ETag') ?? undefined,
        contentType: response.headers.get('Content-Type') ?? undefined,
        retryAfter: response.headers.get('Retry-After') ?? undefined,
        arrayBuffer: () => response.arrayBuffer(),
      }
    }
    vi.spyOn(transport, 'sendDirectoryRequest').mockImplementation(respond)
    vi.spyOn(organizationHttp, 'sendOrganizationRequest').mockImplementation(respond)
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('requires confidential M2M credentials and explicit supported scope', async () => {
    expect(() => new PortalOpenApiClient({ ...config, clientSecret: '' })).toThrow(/M2M clientId and clientSecret/)
    expect(() => new PortalOpenApiClient({ ...config, timeoutMs: 0 })).toThrow(/timeoutMs must be positive/)
    expect(() => new PortalOpenApiClient({ ...config, tokenSkewSeconds: -1 })).toThrow(/tokenSkewSeconds must be non-negative/)

    const client = new PortalOpenApiClient(config)
    await expect(client.getMachineToken('' as typeof ROLES_READ_SCOPE)).rejects.toMatchObject({
      name: 'PortalOpenApiTokenError',
      code: 'invalid_scope',
    })
    await expect(client.getMachineToken('openid' as typeof ROLES_READ_SCOPE)).rejects.toMatchObject({
      name: 'PortalOpenApiTokenError',
      code: 'invalid_scope',
    })
  })

  it('is available from the server subpath and absent from the root entry', async () => {
    const server = await import('../server.js')
    const root = await import('../index.js') as Record<string, unknown>
    const react = await import('../../../react/src/index.ts') as Record<string, unknown>

    expect(server.PortalOpenApiClient).toBe(PortalOpenApiClient)
    expect(server).not.toHaveProperty('PORTAL_OPEN_API_READ_SCOPE')
    expect(server).not.toHaveProperty('PORTAL_OPEN_API_WRITE_SCOPE')
    expect(PortalOpenApiClient.prototype).not.toHaveProperty('requestJson')
    expect(server.IamClient).toBeDefined()
    expect(root.PortalOpenApiClient).toBeUndefined()
    expect(root.IamClient).toBeUndefined()
    expect(react.PortalOpenApiClient).toBeUndefined()
    for (const publicEntry of [root, react]) {
      expect(publicEntry.REGISTRATION_GRANTS_READ_SCOPE).toBeUndefined()
      expect(publicEntry.REGISTRATION_GRANTS_WRITE_SCOPE).toBeUndefined()
      expect(publicEntry.REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE).toBeUndefined()
      expect(publicEntry.ORGANIZATIONS_READ_SCOPE).toBeUndefined()
      expect(publicEntry.ORGANIZATION_INVITATIONS_READ_SCOPE).toBeUndefined()
      expect(publicEntry.ORGANIZATION_MEMBERS_READ_SCOPE).toBeUndefined()
      expect(publicEntry.createRegistrationGrant).toBeUndefined()
      expect(publicEntry.listRegistrationGrants).toBeUndefined()
      expect(publicEntry.createOrganization).toBeUndefined()
      expect(publicEntry.listOrganizations).toBeUndefined()
      expect(publicEntry.ROLES_READ_SCOPE).toBeUndefined()
      expect(publicEntry.PERMISSIONS_WRITE_SCOPE).toBeUndefined()
      expect(publicEntry.ROLE_PERMISSIONS_WRITE_SCOPE).toBeUndefined()
      expect(publicEntry.USER_ROLES_WRITE_SCOPE).toBeUndefined()
      expect(publicEntry.createRole).toBeUndefined()
      expect(publicEntry.createPermission).toBeUndefined()
      expect(publicEntry.replaceRolePermissions).toBeUndefined()
      expect(publicEntry.createUserRole).toBeUndefined()
    }
  })

  it('requests a read machine token for GET and sends only bearer auth to Portal', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url === 'https://auth.example.com/oauth2/token') {
        expect(init?.method).toBe('POST')
        expect(init?.headers).toMatchObject({
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: 'Basic bTJtLWNsaWVudDptMm0tc2VjcmV0',
        })
        expect(await new Response(init?.body).text()).toBe('grant_type=client_credentials&scope=roles%3Aread')
        return jsonResponse({
          access_token: 'read-token',
          token_type: 'Bearer',
          expires_in: 3600,
          scope: ROLES_READ_SCOPE,
        })
      }

      expect(url).toBe('https://portal.example.com/open/v1/roles?page=0&size=20')
      expect(init?.method).toBe('GET')
      expect(init?.headers).toEqual({ Authorization: 'Bearer read-token' })
      return jsonResponse(rolesPage)
    })
    globalThis.fetch = fetchMock

    const client = new PortalOpenApiClient(config)
    const roles = await client.listRoles()

    expect(roles).toEqual({ ...rolesPage, content: [{ ...role, etag: '' }] })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('requests a write machine token for POST and never reuses a read token for write', async () => {
    const tokenScopes: string[] = []
    const portalAuthHeaders: string[] = []
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url === 'https://auth.example.com/oauth2/token') {
        const body = new URLSearchParams(await new Response(init?.body).text())
        const scope = body.get('scope')
        tokenScopes.push(scope ?? '')
        return jsonResponse({
          access_token: scope === ROLES_READ_SCOPE ? 'read-token' : 'write-token',
          token_type: 'Bearer',
          expires_in: 3600,
          scope,
        })
      }

      const headers = init?.headers as Record<string, string>
      portalAuthHeaders.push(headers.Authorization)
      expect(headers.Authorization?.startsWith('Basic ')).toBe(false)
      expect(headers['X-IAM-Client-Id']).toBeUndefined()
      expect(headers['X-Application-Id']).toBeUndefined()
      expect(headers['X-App-Key']).toBeUndefined()
      if (init?.method === 'POST') return jsonResponse(role, 201, { ETag: '"1"' })
      return jsonResponse(rolesPage)
    })
    globalThis.fetch = fetchMock

    const client = new PortalOpenApiClient(config)
    await client.listRoles()
    await client.listRoles()
    await client.createRole({ key: 'admin', name: 'Admin' })
    await client.createRole({ key: 'editor', name: 'Editor' })

    expect(tokenScopes).toEqual([ROLES_READ_SCOPE, ROLES_WRITE_SCOPE])
    expect(portalAuthHeaders).toEqual([
      'Bearer read-token',
      'Bearer read-token',
      'Bearer write-token',
      'Bearer write-token',
    ])
  })

  it('refreshes tokens when expires_in minus skew is stale', async () => {
    const tokenScopes: string[] = []
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url === 'https://auth.example.com/oauth2/token') {
        const body = new URLSearchParams(await new Response(init?.body).text())
        const scope = body.get('scope') ?? ''
        tokenScopes.push(scope)
        return jsonResponse({
          access_token: `read-token-${tokenScopes.length}`,
          token_type: 'Bearer',
          expires_in: 1,
          scope,
        })
      }
      return jsonResponse(rolesPage)
    })

    const client = new PortalOpenApiClient({ ...config, tokenSkewSeconds: 2 })
    await client.listRoles()
    await client.listRoles()

    expect(tokenScopes).toEqual([ROLES_READ_SCOPE, ROLES_READ_SCOPE])
  })

  it('normalizes token endpoint invalid_scope invalid_client and missing bearer responses', async () => {
    const client = new PortalOpenApiClient(config)

    globalThis.fetch = vi.fn().mockResolvedValue(jsonResponse({
      error: 'invalid_scope',
      error_description: 'scope is required',
    }, 400))
    await expect(client.getMachineToken(ROLES_READ_SCOPE)).rejects.toMatchObject({
      name: 'PortalOpenApiTokenError',
      status: 400,
      code: 'invalid_scope',
      message: 'scope is required',
    })

    client.clearTokenCache()
    globalThis.fetch = vi.fn().mockResolvedValue(jsonResponse({
      error: 'invalid_client',
      error_description: 'bad credentials',
    }, 401))
    await expect(client.getMachineToken(ROLES_READ_SCOPE)).rejects.toMatchObject({
      name: 'PortalOpenApiTokenError',
      status: 401,
      code: 'invalid_client',
      message: 'bad credentials',
    })

    client.clearTokenCache()
    globalThis.fetch = vi.fn().mockResolvedValue(jsonResponse({
      token_type: 'Bearer',
      expires_in: 3600,
      scope: ROLES_READ_SCOPE,
    }))
    await expect(client.getMachineToken(ROLES_READ_SCOPE)).rejects.toMatchObject({
      name: 'PortalOpenApiTokenError',
      code: 'missing_bearer_token',
    })
  })

  it('normalizes Portal Open API machine-token errors', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url === 'https://auth.example.com/oauth2/token') {
        return jsonResponse({
          access_token: 'read-token',
          token_type: 'Bearer',
          expires_in: 3600,
          scope: ROLES_READ_SCOPE,
        })
      }
      return jsonResponse({
        code: 'OPEN_API_SCOPE_INSUFFICIENT',
        message: 'Portal Open API token rejected',
      }, 403)
    })
    globalThis.fetch = fetchMock

    const client = new PortalOpenApiClient(config)
    await expect(client.listRoles()).rejects.toMatchObject({
      name: 'PortalOpenApiError',
      status: 403,
      code: 'OPEN_API_SCOPE_INSUFFICIENT',
      message: 'OPEN_API_SCOPE_INSUFFICIENT',
    })
  })

  it('rejects retired and invalid scopes or paths before any request', async () => {
    const client = new PortalOpenApiClient(config)
    globalThis.fetch = vi.fn()
    for (const scope of ['portal:openapi:read', 'portal:openapi:write', 'roles:read roles:write', '', 'unknown', null]) {
      await expect(client.getMachineToken(scope as never)).rejects.toMatchObject({ code: 'invalid_scope' })
      expect(() => client.clearTokenCache(scope as never)).toThrow(expect.objectContaining({ code: 'invalid_scope' }))
    }
    await expect(client.getRole('/api/v1/users')).rejects.toBeInstanceOf(PortalOpenApiError)
    expect(globalThis.fetch).not.toHaveBeenCalled()
  })

  it.each([ROLES_READ_SCOPE, 'users:read', 'role_assignments:read', ORGANIZATION_MEMBERS_READ_SCOPE,
    ORGANIZATION_MEMBERS_WRITE_SCOPE] as const)('rejects ambiguous %s grants and recovers with fresh issuance', async scope => {
    const good = { access_token: 'fixture', token_type: 'Bearer', expires_in: 3600, scope }
    const invalid = [
      ...[null, '', 42, [scope], scope + ' ', 'other', scope + ' ' + scope, scope + ' roles:write'].map(scope => ({ ...good, scope })),
      ...['error', 'error_description', 'error_uri'].map(field => ({ ...good, [field]: null })),
      ...[0, -1, '60', null, Number.MAX_SAFE_INTEGER].map(expires_in => ({ ...good, expires_in })),
    ]
    const queue = vi.fn<typeof fetch>()
    globalThis.fetch = queue
    const client = new PortalOpenApiClient(config)
    for (const body of invalid) {
      queue.mockResolvedValueOnce(jsonResponse(body, 200, { 'Retry-After': '3' }))
      await expect(client.getMachineToken(scope)).rejects.toMatchObject({
        name: 'PortalOpenApiTokenError', status: 200, details: undefined, retryAfter: '3',
      })
    }
    const hint = { 'Retry-After': '7' }
    const failures = [
      new Response('{"scope":null,' + JSON.stringify(good).slice(1), { headers: { 'Content-Type': 'application/json', ...hint } }),
      jsonResponse(good, 200, { 'Content-Type': 'text/plain', ...hint }),
      jsonResponse(good, 201, hint),
    ]
    for (const response of failures) {
      queue.mockResolvedValueOnce(response)
      await expect(client.getMachineToken(scope)).rejects.toMatchObject({
        code: 'invalid_token_response', status: response.status, retryAfter: '7', details: undefined,
      })
    }
    queue.mockResolvedValueOnce(jsonResponse({ ...good, scope: undefined, extension: true }))
    if (scope !== ROLES_READ_SCOPE) {
      await expect(client.getMachineToken(scope)).rejects.toMatchObject({ code: 'invalid_scope' })
      queue.mockResolvedValueOnce(jsonResponse({ ...good, extension: true }))
    }
    const token = await client.getMachineToken(scope)
    token.accessToken = 'changed'
    await expect(client.getMachineToken(scope)).resolves.toMatchObject({ accessToken: 'fixture', scope })
    expect(queue).toHaveBeenCalledTimes(invalid.length + failures.length + (scope === ROLES_READ_SCOPE ? 1 : 2))
  })

  it('preserves safe issuance hints and status through read failures without sending a resource request', async () => {
    const queue = vi.fn<typeof fetch>()
    globalThis.fetch = queue
    const client = new PortalOpenApiClient(config)
    const broken = new Response(new ReadableStream({ start(controller) { controller.error(new Error('private-detail')) } }), {
      status: 503, headers: { 'Retry-After': '12' },
    })
    queue.mockResolvedValueOnce(broken)
    await expect(client.listRoles()).rejects.toMatchObject({ status: 503, code: 'transport_error', retryAfter: '12', details: undefined })
    const invalidHints: HeadersInit[] = [{}, { 'Retry-After': '2147483648' }, { 'Retry-After': '3private-detail' }]
    for (const headers of invalidHints) {
      queue.mockResolvedValueOnce(jsonResponse({ error_description: 'private-detail' }, 200, headers))
      await expect(client.listRoles()).rejects.toMatchObject({
        status: 200, code: 'invalid_token_response', retryAfter: undefined, details: undefined, message: 'Invalid machine token response',
      })
    }
    expect(queue.mock.calls.map(([url]) => url)).toEqual(Array(4).fill('https://auth.example.com/oauth2/token'))
    queue.mockResolvedValueOnce(tokenResponse(ROLES_READ_SCOPE)).mockResolvedValueOnce(jsonResponse(rolesPage))
    await expect(client.listRoles()).resolves.toEqual({ content: [{ ...role, etag: '' }], page: rolesPage.page })
    expect(queue).toHaveBeenCalledTimes(6)
  })

  it('uses exact registration-grant scopes and rejects malformed one-time proof responses', async () => {
    const scopes: string[] = []
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/oauth2/token')) {
        const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope') ?? ''
        scopes.push(scope)
        return jsonResponse({ access_token: 'fixture', token_type: 'Bearer', expires_in: 3600, scope })
      }
      if (url.includes('/redemptions')) return jsonResponse({ content: [], page: { size: 20, number: 0, totalElements: 0, totalPages: 0 } })
      if (init?.method === 'POST') return jsonResponse({ grant: { type: 'EMAIL_LINK' }, registrationGrantToken: 'one', registrationAccessCode: 'two' })
      return jsonResponse({ content: [], page: { size: 20, number: 0, totalElements: 0, totalPages: 0 } })
    })
    const client = new PortalOpenApiClient(config)
    await client.listRegistrationGrants({ search: 'a b', page: 1, size: 10 })
    await expect(client.createRegistrationGrant({ type: 'EMAIL_LINK' }, 'test-create-key')).rejects.toMatchObject({ code: 'invalid_registration_grant_response' })
    await client.listRegistrationGrantRedemptions('123e4567-e89b-12d3-a456-426614174000')
    expect(scopes).toEqual([REGISTRATION_GRANTS_READ_SCOPE, REGISTRATION_GRANTS_WRITE_SCOPE, REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE])
  })

  it('encodes list filters, parses ORG_INVITATION reads, and uses the read scope', async () => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/oauth2/token')) {
        expect(new URLSearchParams(await new Response(init?.body).text()).get('scope')).toBe(REGISTRATION_GRANTS_READ_SCOPE)
        return tokenResponse(REGISTRATION_GRANTS_READ_SCOPE)
      }
      expect(url).toBe('https://portal.example.com/open/v1/registration-grants?type=ORG_INVITATION&status=ACTIVE&search=a%2Bb+%26+c&page=2&size=25')
      expect(init?.method).toBe('GET')
      return jsonResponse({ content: [grant('ORG_INVITATION')], page: page() })
    })

    const result = await new PortalOpenApiClient(config).listRegistrationGrants({
      type: 'ORG_INVITATION', status: 'ACTIVE', search: 'a+b & c', page: 2, size: 25,
    })

    expect(result.content[0]?.type).toBe('ORG_INVITATION')
  })

  it.each([
    ['EMAIL_LINK', 'registrationGrantToken', 'registrationAccessCode'],
    ['ACCESS_CODE', 'registrationAccessCode', 'registrationGrantToken'],
  ] as const)('accepts %s create response when the other proof is null', async (type, proofField, absentProofField) => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes('/oauth2/token')) {
        expect(new URLSearchParams(await new Response(init?.body).text()).get('scope')).toBe(REGISTRATION_GRANTS_WRITE_SCOPE)
        return tokenResponse(REGISTRATION_GRANTS_WRITE_SCOPE)
      }
      expect(init?.method).toBe('POST')
      expect(init?.headers).toMatchObject({ 'Content-Type': 'application/json' })
      expect(await new Response(init?.body).text()).toBe(JSON.stringify({ type }))
      return jsonResponse({ grant: grant(type), secretAlreadyIssued: false, registrationInvitationUrl: type === 'EMAIL_LINK' ? 'https://auth.example.com/invitation?token=fake-one-time-proof' : null, [proofField]: 'fake-one-time-proof', [absentProofField]: null }, 201)
    })

    const created = await new PortalOpenApiClient(config).createRegistrationGrant({ type }, 'test-create-key')

    expect(created.grant.type).toBe(type)
    expect(created[proofField]).toBe('fake-one-time-proof')
    expect(created[absentProofField]).toBeUndefined()
  })

  it.each([
    ['zero proof', 'EMAIL_LINK', { registrationGrantToken: null, registrationAccessCode: null }],
    ['double proof', 'EMAIL_LINK', { registrationGrantToken: 'fake-token', registrationAccessCode: 'fake-code' }],
    ['blank proof', 'EMAIL_LINK', { registrationGrantToken: '', registrationAccessCode: null }],
    ['type mismatch', 'EMAIL_LINK', { registrationGrantToken: null, registrationAccessCode: 'fake-code' }],
    ['unsupported read type', 'ORG_INVITATION', { registrationGrantToken: 'fake-token', registrationAccessCode: null }],
  ] as const)('fails closed for %s create response without leaking the proof', async (_name, grantType, proofs) => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => String(input).includes('/oauth2/token')
      ? tokenResponse(REGISTRATION_GRANTS_WRITE_SCOPE)
      : jsonResponse({ grant: grant(grantType), secretAlreadyIssued: false, registrationInvitationUrl: 'https://auth.example.com/invitation?token=fake-token', ...proofs }, 201))

    await expect(new PortalOpenApiClient(config).createRegistrationGrant({ type: 'EMAIL_LINK' }, 'test-create-key')).rejects.toSatisfy((error: unknown) => {
      expect(error).toMatchObject({ code: 'invalid_registration_grant_response' })
      expect(String(error)).not.toContain('fake-token')
      expect(String(error)).not.toContain('fake-code')
      return true
    })
  })

  it('uses exact paths, methods, bodies, and scopes for detail and lifecycle helpers', async () => {
    const requests: Array<{ url: string; init?: RequestInit }> = []
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/oauth2/token')) {
        const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope') ?? ''
        return tokenResponse(scope)
      }
      const data = await new Response(init?.body).text()
      requests.push({ url, init: { ...init, body: data || undefined } })
      if (url.includes('/redemptions')) return jsonResponse({ content: [], page: page() })
      return jsonResponse(grant('ORG_INVITATION'))
    })
    const client = new PortalOpenApiClient(config)
    const id = '019f4cca-88f8-7e77-a67d-4a6a2a68b803'

    expect((await client.getRegistrationGrant(id)).type).toBe('ORG_INVITATION')
    await client.pauseRegistrationGrant(id)
    await client.resumeRegistrationGrant(id)
    await client.revokeRegistrationGrant(id)
    await client.revokeRegistrationGrant(id, 'expired request')
    await client.listRegistrationGrantRedemptions(id, { page: 1, size: 10 })

    expect(requests.map(({ url, init }) => [new URL(url).pathname + new URL(url).search, init?.method, init?.body])).toEqual([
      [`/open/v1/registration-grants/${id}`, 'GET', undefined],
      [`/open/v1/registration-grants/${id}/pause`, 'POST', undefined],
      [`/open/v1/registration-grants/${id}/resume`, 'POST', undefined],
      [`/open/v1/registration-grants/${id}/revoke`, 'POST', undefined],
      [`/open/v1/registration-grants/${id}/revoke`, 'POST', JSON.stringify({ reason: 'expired request' })],
      [`/open/v1/registration-grants/${id}/redemptions?page=1&size=10`, 'GET', undefined],
    ])
  })

  it('accepts canonical UUIDv7 and rejects malformed IDs locally', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => String(input).includes('/oauth2/token')
      ? tokenResponse(REGISTRATION_GRANTS_READ_SCOPE)
      : jsonResponse(grant('EMAIL_LINK')))
    globalThis.fetch = fetchMock
    const client = new PortalOpenApiClient(config)

    await expect(client.getRegistrationGrant('019f4cca-88f8-7e77-a67d-4a6a2a68b803')).resolves.toMatchObject({ type: 'EMAIL_LINK' })
    await expect(client.getRegistrationGrant('019f4cca88f87e77a67d4a6a2a68b803')).rejects.toMatchObject({ code: 'invalid_registration_grant_id' })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it.each([403, 404, 409])('propagates backend HTTP %i registration-grant errors', async (status) => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => String(input).includes('/oauth2/token')
      ? tokenResponse(REGISTRATION_GRANTS_READ_SCOPE)
      : jsonResponse({ error: 'CONTRACT_ERROR', message: 'safe error' }, status))

    await expect(new PortalOpenApiClient(config).getRegistrationGrant('019f4cca-88f8-7e77-a67d-4a6a2a68b803')).rejects.toMatchObject({ status, code: 'CONTRACT_ERROR' })
  })

  it('keeps all three exact registration-grant scope cache entries isolated', async () => {
    const scopes: string[] = []
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (!String(input).includes('/oauth2/token')) throw new Error('unexpected resource request')
      const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope') ?? ''
      scopes.push(scope)
      return tokenResponse(scope)
    })
    const client = new PortalOpenApiClient(config)

    await client.getMachineToken(REGISTRATION_GRANTS_READ_SCOPE)
    await client.getMachineToken(REGISTRATION_GRANTS_WRITE_SCOPE)
    await client.getMachineToken(REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE)
    await client.getMachineToken(REGISTRATION_GRANTS_READ_SCOPE)
    await client.getMachineToken(REGISTRATION_GRANTS_WRITE_SCOPE)
    await client.getMachineToken(REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE)

    expect(scopes).toEqual([
      REGISTRATION_GRANTS_READ_SCOPE,
      REGISTRATION_GRANTS_WRITE_SCOPE,
      REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE,
    ])
  })

  it('uses exact organization scopes, query parameters, ETags, and idempotency headers', async () => {
    const scopes: string[] = []
    const requests: Array<{ url: string; init?: RequestInit }> = []
    const id = '123e4567-e89b-42d3-a456-426614174000'
    const invitationId = '223e4567-e89b-42d3-a456-426614174000'
    const membershipId = '323e4567-e89b-42d3-a456-426614174000'
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/oauth2/token')) {
        const scope = new URLSearchParams(await new Response(init?.body).text()).get('scope') ?? ''
        scopes.push(scope)
        return tokenResponse(scope)
      }
      requests.push({ url, init })
      if (init?.method === 'DELETE') return new Response(null, { status: 204 })
      const path = new URL(url).pathname
      const lastPage = { size: 10, number: 1, totalElements: 11, totalPages: 2 }
      if (path.endsWith('/invitations')) {
        if (init?.method === 'GET') return jsonResponse({ content: [invitation(invitationId)], page: lastPage })
        return jsonResponse({ ...invitation(invitationId, 'NOT_REQUESTED'), invitationToken: 'must-not-leak' }, 201)
      }
      if (path.includes('/invitations/')) return jsonResponse(invitation(invitationId))
      if (path.endsWith('/members') && init?.method === 'GET') {
        return jsonResponse({ content: [member(membershipId)], page: lastPage })
      }
      if (path.includes('/members/')) return jsonResponse(member(membershipId))
      if (path === '/open/v1/organizations' && init?.method === 'GET') return jsonResponse({ content: [organization(id)], page: lastPage })
      return jsonResponse(organization(id), init?.method === 'POST' ? 201 : 200, { ETag: '"7"' })
    })

    const client = new PortalOpenApiClient(config)
    await client.listOrganizations({ search: 'acme & co', page: 1, size: 10, sort: 'name', direction: 'asc' })
    expect((await client.createOrganization({ name: 'Acme', slug: 'acme' }, { idempotencyKey: 'org-create-1' })).etag).toBe('"7"')
    const current = await client.getOrganization(id)
    await client.updateOrganization(id, { name: 'Acme Inc.' }, { ifMatch: current.etag })
    await client.deleteOrganization(id, { ifMatch: '"8"' })
    await client.listOrganizationInvitations(id, { status: 'PENDING', page: 1, size: 10 })
    const createdInvitation = await client.createOrganizationInvitation(id, { email: 'member@example.test', role: 'ADMIN', sendEmail: false }, { idempotencyKey: 'invite-create-1' })
    expect(createdInvitation).toEqual(invitation(invitationId, 'NOT_REQUESTED'))
    expect(createdInvitation).not.toHaveProperty('invitationToken')
    await client.getOrganizationInvitation(id, invitationId)
    await client.resendOrganizationInvitation(id, invitationId)
    await client.cancelOrganizationInvitation(id, invitationId)
    await client.listOrganizationMembers(id, { search: 'member', page: 1, size: 10 })
    const membership = await client.getOrganizationMember(id, membershipId)
    await client.updateOrganizationMemberRole(id, membershipId, 'ADMIN', { ifMatch: `"${membership.version}"` })
    await client.removeOrganizationMember(id, membershipId)

    expect(scopes).toEqual([
      ORGANIZATIONS_READ_SCOPE,
      ORGANIZATIONS_WRITE_SCOPE,
      ORGANIZATION_INVITATIONS_READ_SCOPE,
      ORGANIZATION_INVITATIONS_WRITE_SCOPE,
      ORGANIZATION_MEMBERS_READ_SCOPE,
      ORGANIZATION_MEMBERS_WRITE_SCOPE,
    ])
    expect(requests.map(({ url, init }) => [new URL(url).pathname + new URL(url).search, init?.method])).toEqual([
      ['/open/v1/organizations?search=acme+%26+co&page=1&size=10&sort=name&direction=asc', 'GET'],
      ['/open/v1/organizations', 'POST'],
      [`/open/v1/organizations/${id}`, 'GET'],
      [`/open/v1/organizations/${id}`, 'PATCH'],
      [`/open/v1/organizations/${id}`, 'DELETE'],
      [`/open/v1/organizations/${id}/invitations?status=PENDING&page=1&size=10`, 'GET'],
      [`/open/v1/organizations/${id}/invitations`, 'POST'],
      [`/open/v1/organizations/${id}/invitations/${invitationId}`, 'GET'],
      [`/open/v1/organizations/${id}/invitations/${invitationId}/resend`, 'POST'],
      [`/open/v1/organizations/${id}/invitations/${invitationId}`, 'DELETE'],
      [`/open/v1/organizations/${id}/members?search=member&page=1&size=10`, 'GET'],
      [`/open/v1/organizations/${id}/members/${membershipId}`, 'GET'],
      [`/open/v1/organizations/${id}/members/${membershipId}`, 'PATCH'],
      [`/open/v1/organizations/${id}/members/${membershipId}`, 'DELETE'],
    ])
    expect(requests[1]?.init?.headers).toMatchObject({ 'Idempotency-Key': 'org-create-1' })
    expect(requests[3]?.init?.headers).toMatchObject({ 'If-Match': '"7"' })
    expect(requests[4]?.init?.headers).toMatchObject({ 'If-Match': '"8"' })
    expect(requests[6]?.init?.headers).toMatchObject({ 'Idempotency-Key': 'invite-create-1' })
    expect(requests[12]?.init?.headers).toMatchObject({ 'If-Match': '"2"' })
    expect(requests[13]?.init?.headers).not.toHaveProperty('If-Match')
  })

  describe('organization ordering and conditional writes', () => {
    const id = '123e4567-e89b-42d3-a456-426614174000'
    const membershipId = '323e4567-e89b-42d3-a456-426614174000'
    const request = vi.fn<typeof fetch>()

    beforeEach(() => {
      vi.stubGlobal('fetch', request.mockReset())
    })

    afterEach(() => {
      vi.unstubAllGlobals()
    })

    it('omits unspecified fields, sends one canonical sort and preserves server order', async () => {
      const result = { content: [organization(membershipId), organization(id)], page: { ...page(), totalElements: 2, totalPages: 1 } }
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATIONS_READ_SCOPE))
        .mockImplementation(async () => jsonResponse(result))
      const client = new PortalOpenApiClient(config)
      await expect(client.listOrganizations()).resolves.toEqual(result)
      await client.listOrganizations({})
      await client.listOrganizations({ sort: 'slug' })
      await client.listOrganizations({ direction: 'desc' })
      await client.listOrganizations({ sort: 'updatedAt', direction: 'asc' })
      await client.listOrganizations({ sort: 'createdAt', direction: 'desc' })
      expect(request.mock.calls.slice(1).map(([url]) => new URL(String(url)).search)).toEqual([
        '', '', '?sort=slug', '?direction=desc', '?sort=updatedAt&direction=asc', '?sort=createdAt&direction=desc',
      ])
    })

    it('rejects arrays and noncanonical sort values before requesting a token', async () => {
      const client = new PortalOpenApiClient(config)
      for (const sort of [[], ['name'], ['name', 'slug'], ['slug', 'slug'], '', ' ', 'id', 'Name', 'name ', 'name,desc', null]) {
        // @ts-expect-error Exercise invalid JavaScript sort inputs.
        await expect(client.listOrganizations({ sort })).rejects.toMatchObject({ status: 0, code: 'invalid_organization_query' })
      }
      for (const direction of [[], ['asc'], ['asc', 'desc'], ['asc', 'asc'], 'ASC', 'DESC', 'Asc', '', ' asc', 'desc ', null]) {
        // @ts-expect-error Exercise invalid JavaScript direction inputs.
        await expect(client.listOrganizations({ direction })).rejects.toMatchObject({ status: 0, code: 'invalid_organization_query' })
      }
      expect(request).not.toHaveBeenCalled()
    })

    it('rejects invalid strong versions on all conditional writes before requesting a token', async () => {
      const client = new PortalOpenApiClient(config)
      const error = { status: 0, code: 'invalid_if_match' }
      // @ts-expect-error JavaScript callers may omit the required options.
      await expect(client.updateOrganization(id, { name: 'New' })).rejects.toMatchObject(error)
      // @ts-expect-error JavaScript callers may omit the required options.
      await expect(client.updateOrganizationMemberRole(id, membershipId, 'ADMIN')).rejects.toMatchObject(error)
      // @ts-expect-error An organization update requires its current ETag.
      await expect(client.updateOrganization(id, { name: 'New' }, {})).rejects.toMatchObject(error)
      // @ts-expect-error A role update requires the membership version.
      await expect(client.updateOrganizationMemberRole(id, membershipId, 'ADMIN', {})).rejects.toMatchObject(error)
      for (const ifMatch of ['', '7', 'W/"7"', '"-1"', ' "7"', '"7"\n', '"01"', '"７"', '"9223372036854775808"']) {
        await expect(client.updateOrganization(id, { name: 'New' }, { ifMatch })).rejects.toMatchObject(error)
        await expect(client.updateOrganizationMemberRole(id, membershipId, 'ADMIN', { ifMatch })).rejects.toMatchObject(error)
        await expect(client.deleteOrganization(id, { ifMatch })).rejects.toMatchObject(error)
      }
      expect(request).not.toHaveBeenCalled()
    })

    it('sends exact version strings, surfaces conflicts once and permits headerless archive retries', async () => {
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATIONS_WRITE_SCOPE))
        .mockResolvedValueOnce(jsonResponse({ error: 'CONFLICT' }, 409))
        .mockResolvedValueOnce(jsonResponse({ error: 'BAD_REQUEST' }, 400))
        .mockResolvedValueOnce(new Response(null, { status: 204 }))
        .mockResolvedValueOnce(new Response(null, { status: 204 }))
      const client = new PortalOpenApiClient(config)
      const max = '"9223372036854775807"'
      await expect(client.deleteOrganization(id, { ifMatch: max })).rejects.toMatchObject({ status: 409 })
      expect(request).toHaveBeenCalledTimes(2)
      await expect(client.deleteOrganization(id)).rejects.toMatchObject({ status: 400 })
      await client.deleteOrganization(id, { ifMatch: '"0"' })
      await client.deleteOrganization(id)
      expect(request.mock.calls.slice(1).map(([, init]) => new Headers(init?.headers).get('If-Match')))
        .toEqual([max, null, '"0"', null])
    })

    it('leaves recovery from a stale role update to the caller reading the same membership', async () => {
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATION_MEMBERS_WRITE_SCOPE))
        .mockResolvedValueOnce(jsonResponse({
          status: 409, error: 'CONFLICT', message: 'Stale version', timestamp: '2026-12-28T00:00:00Z', details: {},
        }, 409))
        .mockResolvedValueOnce(tokenResponse(ORGANIZATION_MEMBERS_READ_SCOPE))
        .mockResolvedValueOnce(jsonResponse(member(membershipId)))
        .mockResolvedValueOnce(jsonResponse({ ...member(membershipId), role: 'MEMBER', version: 3 }))
      const client = new PortalOpenApiClient(config)
      const change = (ifMatch: string) => client.updateOrganizationMemberRole(id, membershipId, 'MEMBER', { ifMatch })
      await expect(change('"1"')).rejects.toMatchObject({ status: 409, code: 'CONFLICT' })
      expect(request).toHaveBeenCalledTimes(2)
      const current = await client.getOrganizationMember(id, membershipId)
      await expect(change(`"${current.version}"`)).resolves.toMatchObject({ role: 'MEMBER', version: 3 })
      expect(request).toHaveBeenCalledTimes(5)
      expect(request.mock.calls[4]?.[1]?.headers).toMatchObject({ 'If-Match': '"2"' })
    })

    it('rejects mismatched ETags and unsafe membership versions before reuse', async () => {
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATIONS_READ_SCOPE))
        .mockResolvedValueOnce(jsonResponse(organization(id), 200, { ETag: '"2"' }))
        .mockResolvedValueOnce(tokenResponse(ORGANIZATION_MEMBERS_READ_SCOPE))
        .mockResolvedValueOnce(jsonResponse({ ...member(membershipId), version: Number.MAX_SAFE_INTEGER + 1 }))
      const client = new PortalOpenApiClient(config)
      const error = { code: 'invalid_organization_response' }
      await expect(client.getOrganization(id)).rejects.toMatchObject(error)
      await expect(client.getOrganizationMember(id, membershipId)).rejects.toMatchObject(error)
    })
  })

  describe('organization management responses', () => {
    const id = '123e4567-e89b-42d3-a456-426614174000'
    const error = { name: 'PortalOpenApiError', status: 0, code: 'invalid_organization_response' }
    const request = vi.fn<typeof fetch>()

    beforeEach(() => {
      vi.stubGlobal('fetch', request.mockReset())
    })

    afterEach(() => {
      vi.unstubAllGlobals()
    })

    it.each(['organizations', 'invitations'])('binds %s pages to the request, counts and rows', async resource => {
      const client = new PortalOpenApiClient(config)
      const orgs = resource === 'organizations'
      const row = orgs ? organization(id) : invitation(id)
      const list = (options = {}) => orgs ? client.listOrganizations(options) : client.listOrganizationInvitations(id, options)
      request.mockResolvedValueOnce(tokenResponse(orgs ? ORGANIZATIONS_READ_SCOPE : ORGANIZATION_INVITATIONS_READ_SCOPE))
      const one = { content: [row], page: { ...page(), totalElements: 1, totalPages: 1 } }
      const invalid = [
        {}, { content: [] }, { page: page() }, { ...one, content: [] }, { ...one, content: [null] },
        { ...one, content: [{ ...row, id: undefined }] }, { ...one, content: [{ ...row, updatedAt: 'invalid' }] },
        { content: [row, {}], page: { ...one.page, totalElements: 2 } },
        ...[{ number: -1 }, { number: 1 }, { number: 0.5 }, { size: 10 }, { size: null }, { size: 20.5 },
          { totalElements: 0.5 }, { totalElements: -1 }, { totalElements: 1 }, { totalPages: 1 }, { totalPages: '0' },
          { totalPages: undefined }].map(fields => ({ content: [], page: { ...page(), ...fields } })),
      ]
      for (const response of invalid) {
        request.mockResolvedValueOnce(jsonResponse(response))
        await expect(list()).rejects.toMatchObject(error)
      }
      for (const size of [0, 101]) {
        request.mockResolvedValueOnce(jsonResponse({ content: [], page: { ...page(), size } }))
        await expect(list({ size })).rejects.toMatchObject(error)
      }
      const large = { content: [row], page: { number: 0, size: 1, totalElements: Number.MAX_SAFE_INTEGER, totalPages: 2_147_483_647 } }
      request.mockResolvedValueOnce(jsonResponse({ ...large, page: { ...large.page, totalElements: 2 ** 53 } }))
        .mockResolvedValueOnce(jsonResponse(large))
      await expect(list({ size: 1 })).rejects.toMatchObject(error)
      await expect(list({ size: 1 })).resolves.toEqual(large)
      const last = { content: [row], page: { number: 1, size: 2, totalElements: 3, totalPages: 2 } }
      const beyond = { content: [], page: { ...last.page, number: 3 } }
      request.mockResolvedValueOnce(jsonResponse({ content: [], page: page() }))
        .mockResolvedValueOnce(jsonResponse({ ...last, content: [{ ...row, extra: 1 }], page: { ...last.page, extra: true } }))
        .mockResolvedValueOnce(jsonResponse(beyond))
      await expect(list()).resolves.toEqual({ content: [], page: page() })
      const options = { page: 1, size: 2 }
      const pending = list(options)
      options.page = 3
      await expect(pending).resolves.toEqual(last)
      await expect(list(options)).resolves.toEqual(beyond)
      expect(request).toHaveBeenCalledTimes(1 + invalid.length + 7)
    })

    it.each(['create', 'get', 'patch', 'list'])('uses Java blank rules for organization names on %s', async operation => {
      const client = new PortalOpenApiClient(config)
      const write = operation === 'create' || operation === 'patch'
      const other = organization('223e4567-e89b-42d3-a456-426614174000')
      const run = () => {
        if (operation === 'create') return client.createOrganization({ name: 'Acme', slug: 'acme' })
        if (operation === 'patch') return client.updateOrganization(id, { name: 'Acme' }, { ifMatch: '"6"' })
        if (operation === 'list') return client.listOrganizations()
        return client.getOrganization(id)
      }
      const respond = (name: unknown) => {
        const row = { ...organization(id), name }
        if (operation === 'list') {
          const result = { content: [other, row], page: { ...page(), totalElements: 2, totalPages: 1 } }
          request.mockResolvedValueOnce(jsonResponse(result))
          return result
        }
        request.mockResolvedValueOnce(jsonResponse(row, operation === 'create' ? 201 : 200, { ETag: '"7"' }))
        return { ...row, etag: '"7"' }
      }
      request.mockResolvedValueOnce(tokenResponse(write ? ORGANIZATIONS_WRITE_SCOPE : ORGANIZATIONS_READ_SCOPE))
      const invalid = [undefined, null, false, 0, {}, [], '', ' ', '\u001c', '\t\u001f\u2006\u2008\u3000\n']
      for (const name of invalid) {
        respond(name)
        await expect(run()).rejects.toMatchObject(error)
      }
      const valid = ['\u00a0', '\u2007', '\u202f', '\ufeff', '\u00a0\u001c\u2007', ' Team A ']
      for (const name of valid) {
        const expected = respond(name)
        await expect(run()).resolves.toEqual(expected)
      }
      expect(request).toHaveBeenCalledTimes(1 + invalid.length + valid.length)
    })

    it('distinguishes rounded fractions from integer versions and totals on the wire', async () => {
      const client = new PortalOpenApiClient(config)
      const row = { ...organization(id), name: 'Acme "1e-500"', version: 0 }
      const result = { content: [row], page: { ...page(), totalElements: 1, totalPages: 1 } }
      const raw = JSON.stringify(result)
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATIONS_READ_SCOPE))
      for (const body of [raw.replace('"version":0', '"version":1e-500'),
        raw.replace('"totalElements":1', '"totalElements":1.00000000000000001')]) {
        request.mockResolvedValueOnce(new Response(body))
        await expect(client.listOrganizations()).rejects.toMatchObject(error)
      }
      const valid = raw.replace('"totalElements":1', '"extra":1e-500,"totalElements":10e-1')
      request.mockResolvedValueOnce(new Response(valid))
      await expect(client.listOrganizations()).resolves.toEqual(result)
    })

    it.each(['detail', 'patch', 'list', 'lookup'])('rejects rounded member numbers on %s and recovers', async operation => {
      const client = new PortalOpenApiClient(config)
      const membershipId = '323e4567-e89b-42d3-a456-426614174000'
      const userId = '423e4567-e89b-42d3-a456-426614174000'
      const patch = operation === 'patch'
      const lookup = operation === 'lookup'
      const paged = lookup || operation === 'list'
      const row = { ...member(membershipId), userId, version: patch ? 1 : 0, email: null, displayName: null }
      const metadata = { size: lookup ? 2 : 20, number: 0, totalElements: 1, totalPages: 1 }
      const response = paged ? { content: [row], page: metadata } : row
      const raw = JSON.stringify(response)
      const run = () => {
        if (patch) return client.updateOrganizationMemberRole(id, membershipId, 'ADMIN', { ifMatch: '"0"' })
        if (lookup) return client.getMembershipByUser(id, userId)
        if (paged) return client.listOrganizationMembers(id)
        return client.getOrganizationMember(id, membershipId)
      }
      const invalid = [
        raw.replace(/"version":[01]/, '"version":1e-500'),
        raw.replace(/"version":[01]/, '"version":1.00000000000000001'),
        raw.replace('"email":null', '"email":1e-500'),
        raw.replace('"displayName":null', '"displayName":1.00000000000000001'),
        raw.replace('"email":null', '"email":null,"extra":1e-500'),
      ]
      if (paged) invalid.push(
        raw.replace('"number":0', '"number":1e-500'),
        raw.replace('"totalElements":1', '"totalElements":1.00000000000000001'),
        raw.replace('"totalPages":1', '"totalPages":0.99999999999999999'),
      )
      request.mockResolvedValueOnce(tokenResponse(patch ? ORGANIZATION_MEMBERS_WRITE_SCOPE : ORGANIZATION_MEMBERS_READ_SCOPE))
      for (const body of invalid) {
        request.mockResolvedValueOnce(new Response(body, { headers: { 'Content-Type': 'application/json' } }))
        await expect(run()).rejects.toMatchObject(error)
      }
      request.mockResolvedValueOnce(jsonResponse(response))
      await expect(run()).resolves.toEqual(lookup ? row : response)
      expect(request).toHaveBeenCalledTimes(invalid.length + 2)
    })

    it.each(['organization', 'invitation'])('requires a complete 201 %s on create and permits explicit recovery', async resource => {
      const client = new PortalOpenApiClient(config)
      const org = resource === 'organization'
      const row = org ? { ...organization(id), version: 0 } : invitation(id)
      const create = () => org ? client.createOrganization({ name: 'Acme', slug: 'acme' })
        : client.createOrganizationInvitation(id, { email: 'member@example.test' })
      const headers = { 'Content-Type': 'application/json', ETag: '"0"' }
      request.mockResolvedValueOnce(tokenResponse(org ? ORGANIZATIONS_WRITE_SCOPE : ORGANIZATION_INVITATIONS_WRITE_SCOPE))
      const invalid = [new Response(null, { status: 204 }), jsonResponse(row, 200, headers), jsonResponse(row, 202, headers),
        ...['', '  ', 'null', '{', '[]'].map(body => new Response(body, { status: 201, headers })),
        ...Object.keys(row).flatMap(key => [undefined, null, false].map(value => jsonResponse({ ...row, [key]: value }, 201, headers))),
      ]
      for (const response of invalid) {
        request.mockResolvedValueOnce(response)
        await expect(create()).rejects.toMatchObject(error)
      }
      request.mockResolvedValueOnce(jsonResponse({ ...row, extra: true }, 201, headers))
      await expect(create()).resolves.toEqual(org ? { ...row, etag: '"0"' } : row)
      expect(request).toHaveBeenCalledTimes(invalid.length + 2)
    })
  })

  describe('organization invitation responses', () => {
    const orgId = '123e4567-e89b-42d3-a456-426614174000'
    const id = '223e4567-e89b-42d3-a456-426614174000'
    const request = vi.fn<typeof fetch>()

    beforeEach(() => {
      vi.stubGlobal('fetch', request.mockReset())
    })

    afterEach(() => {
      vi.unstubAllGlobals()
    })

    it('returns QUEUED on creation and the current delivery outcome on explicit replay', async () => {
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATION_INVITATIONS_WRITE_SCOPE))
        .mockResolvedValueOnce(jsonResponse(invitation(id, 'QUEUED'), 201))
        .mockResolvedValueOnce(jsonResponse(invitation(id, 'AMBIGUOUS'), 201))
      const client = new PortalOpenApiClient(config)
      const create = () => client.createOrganizationInvitation(orgId,
        { email: 'member@example.test', role: 'ADMIN' }, { idempotencyKey: 'create-invitation' })

      await expect(create()).resolves.toEqual(invitation(id, 'QUEUED'))
      expect(request).toHaveBeenCalledTimes(2)
      await expect(create()).resolves.toEqual(invitation(id, 'AMBIGUOUS'))
      expect(request).toHaveBeenCalledTimes(3)
    })

    it('returns AMBIGUOUS on resend without retrying', async () => {
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATION_INVITATIONS_WRITE_SCOPE))
        .mockResolvedValueOnce(jsonResponse(invitation(id, 'AMBIGUOUS')))
      const client = new PortalOpenApiClient(config)
      await expect(client.resendOrganizationInvitation(orgId, id)).resolves.toEqual(invitation(id, 'AMBIGUOUS'))
      expect(request).toHaveBeenCalledTimes(2)
    })

    it.each(['NOT_REQUESTED', 'QUEUED', 'SENT', 'FAILED', 'AMBIGUOUS'])(
      'preserves %s on a pending invitation', async (deliveryStatus) => {
        const response = invitation(id, deliveryStatus)
        request.mockResolvedValueOnce(tokenResponse(ORGANIZATION_INVITATIONS_READ_SCOPE))
          .mockResolvedValueOnce(jsonResponse(response))
        const client = new PortalOpenApiClient(config)
        await expect(client.getOrganizationInvitation(orgId, id)).resolves.toEqual(response)
      },
    )

    it('keeps page order, metadata and lifecycle independent of delivery', async () => {
      const content = [
        invitation(id, 'QUEUED'),
        { ...invitation('323e4567-e89b-42d3-a456-426614174000', 'AMBIGUOUS'), status: 'EXPIRED' },
        { ...invitation('423e4567-e89b-42d3-a456-426614174000'), status: 'ACCEPTED' },
      ]
      const response = { content, page: { size: 3, number: 1, totalElements: 7, totalPages: 3 } }
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATION_INVITATIONS_READ_SCOPE))
        .mockResolvedValueOnce(jsonResponse(response))
      const client = new PortalOpenApiClient(config)
      await expect(client.listOrganizationInvitations(orgId, { page: 1, size: 3 })).resolves.toEqual(response)
    })

    it.each([
      { deliveryStatus: 'PENDING' },
      { deliveryStatus: undefined },
      { deliveryStatus: 1 },
      { status: 'QUEUED' },
    ])('rejects invalid state %j and recovers on the next read', async (invalid) => {
      request.mockResolvedValueOnce(tokenResponse(ORGANIZATION_INVITATIONS_READ_SCOPE))
        .mockResolvedValueOnce(jsonResponse({ ...invitation(id), ...invalid }))
        .mockResolvedValueOnce(jsonResponse(invitation(id)))
      const client = new PortalOpenApiClient(config)
      await expect(client.getOrganizationInvitation(orgId, id)).rejects.toMatchObject({
        name: 'PortalOpenApiError', status: 0, code: 'invalid_organization_response',
      })
      await expect(client.getOrganizationInvitation(orgId, id)).resolves.toEqual(invitation(id))
      expect(request).toHaveBeenCalledTimes(3)
    })
  })

  it('preserves invitation retry and terminal/member conflict semantics', async () => {
    const id = '123e4567-e89b-42d3-a456-426614174000'
    const invitationId = '223e4567-e89b-42d3-a456-426614174000'
    const membershipId = '323e4567-e89b-42d3-a456-426614174000'
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).includes('/oauth2/token')) return tokenResponse(ORGANIZATION_INVITATIONS_WRITE_SCOPE)
      return jsonResponse({ error: 'CONFLICT', message: 'terminal invitation' }, 409, { 'Retry-After': '30' })
    })
    const client = new PortalOpenApiClient(config)
    await expect(client.resendOrganizationInvitation(id, invitationId)).rejects.toMatchObject({ status: 409, code: 'CONFLICT', retryAfter: '30' })

    client.clearTokenCache()
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).includes('/oauth2/token')) return tokenResponse(ORGANIZATION_MEMBERS_WRITE_SCOPE)
      return jsonResponse({ error: 'BAD_REQUEST', message: 'Cannot remove the last OWNER' }, 400)
    })
    await expect(client.removeOrganizationMember(id, membershipId)).rejects.toMatchObject({ status: 400, code: 'BAD_REQUEST' })
  })
})

function jsonResponse(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

function tokenResponse(scope: string): Response {
  return jsonResponse({ access_token: scope.replace(/:/g, '-') + '-token', token_type: 'Bearer', expires_in: 3600, scope })
}

function page(): { size: number; number: number; totalElements: number; totalPages: number } {
  return { size: 20, number: 0, totalElements: 0, totalPages: 0 }
}

function grant(type: 'EMAIL_LINK' | 'ACCESS_CODE' | 'ORG_INVITATION'): Record<string, unknown> {
  return {
    id: '019f4cca-88f8-7e77-a67d-4a6a2a68b803', version: 0, type, status: 'ACTIVE', displayName: null,
    allowedEmail: null, allowedDomain: null, expiresAt: null, maxUses: null, usedCount: 0,
    sourceType: 'API', createdAt: '2026-07-11T00:00:00Z', updatedAt: '2026-07-11T00:00:00Z',
    revokedAt: null, revokeReason: null,
  }
}

function organization(id: string): Record<string, unknown> {
  return { id, name: 'Acme', slug: 'acme', version: 7, createdAt: '2026-07-12T00:00:00Z', updatedAt: '2026-07-12T00:00:00Z' }
}

function invitation(id: string, deliveryStatus = 'SENT') {
  return {
    id, email: 'member@example.test', role: 'ADMIN', status: 'PENDING', deliveryStatus,
    expiresAt: '2026-07-19T00:00:00Z', createdAt: '2026-07-12T00:00:00Z', updatedAt: '2026-07-12T00:00:00Z',
  }
}

function member(membershipId: string): Record<string, unknown> {
  return {
    membershipId, userId: '423e4567-e89b-42d3-a456-426614174000', userStatus: 'ACTIVE',
    email: 'member@example.test', displayName: 'Member', role: 'ADMIN',
    joinedAt: '2026-07-12T00:00:00Z', updatedAt: '2026-07-12T00:00:00Z', version: 2,
  }
}
