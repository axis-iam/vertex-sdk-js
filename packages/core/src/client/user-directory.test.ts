import { once } from 'node:events'
import { createServer, type RequestListener } from 'node:http'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as transport from './user-directory-transport.js'
import { PortalOpenApiClient, PortalOpenApiError, PortalOpenApiTokenError, USERS_READ_SCOPE } from '../server.js'
import type { UserSearchOptions, UserSummary } from '../server.js'

const config = {
  issuer: 'https://issuer.example/', portalEndpoint: 'https://portal.example/',
  clientId: 'application', clientSecret: 'fixture',
}
const id = '0193ab70-0000-7000-8000-000000000001'
const missing = '0193ab70-0000-7000-8000-000000000002'
const user: UserSummary = { id, username: null, displayName: '林青', status: 'ACTIVE' }
const item = { userId: id, user }
const hole = { userId: missing, user: null }
const page = { number: 0, size: 20, totalElements: 1, totalPages: 1 }
const result = { content: [user], page }
const empty = { content: [], page: { ...page, totalElements: 0, totalPages: 0 } }
const token = { access_token: 'fixture-token', token_type: 'Bearer', scope: 'users:read', expires_in: 3600 }
const protocol = { name: 'PortalOpenApiError', code: 'invalid_user_directory_response', status: 200 }
const request = vi.fn<typeof fetch>()
let client: PortalOpenApiClient

function json(value: unknown, status = 200, headers?: Record<string, string>) {
  return new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json', ...headers } })
}

function envelope(status: number, error: string) {
  return { status, error, message: 'private-detail', timestamp: '2026-12-28T00:00:00.123456789Z', details: { user: id } }
}

beforeEach(() => {
  client = new PortalOpenApiClient(config)
  vi.stubGlobal('fetch', request.mockReset())
  // Feed the same fixture queue to the directory transport and adjacent fetch-based APIs.
  vi.spyOn(transport, 'sendDirectoryRequest').mockImplementation(async (url, init) => {
    const response = await request(url, init)
    return {
      status: response.status,
      contentType: response.headers.get('Content-Type') ?? undefined,
      retryAfter: response.headers.get('Retry-After') ?? undefined,
      arrayBuffer: () => response.arrayBuffer(),
    }
  })
})
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('directory credentials', () => {
  it('uses one exact read grant for GET and POST, isolated from roles and invitations', async () => {
    const scopes = ['users:read', 'roles:read', 'organization_invitations:read']
    request.mockResolvedValueOnce(json(token)).mockResolvedValueOnce(json(user))
      .mockResolvedValueOnce(json({ ...token, scope: scopes[1], access_token: 'roles' })).mockResolvedValueOnce(json(empty))
      .mockResolvedValueOnce(json({ ...token, scope: scopes[2], access_token: 'invites' })).mockResolvedValueOnce(json(empty))
      .mockResolvedValueOnce(json({ items: [item] })).mockResolvedValueOnce(json(result))
    await expect(client.getUser(id.toUpperCase())).resolves.toEqual(user)
    await expect(client.listRoles()).resolves.toEqual(empty)
    await expect(client.listOrganizationInvitations(id)).resolves.toEqual(empty)
    const copy = await client.getMachineToken(USERS_READ_SCOPE)
    copy.accessToken = 'changed'
    await expect(client.batchGetUsers([id])).resolves.toEqual({ items: [item] })
    await expect(client.searchUsers()).resolves.toEqual(result)
    expect(request).toHaveBeenCalledTimes(8)
    for (const [index, scope] of scopes.entries()) {
      const [url, init] = request.mock.calls[index * 2]
      expect(url).toBe('https://issuer.example/oauth2/token')
      expect(init?.method).toBe('POST')
      expect(init?.headers).toEqual({ Authorization: 'Basic ' + btoa('application:fixture'), 'Content-Type': 'application/x-www-form-urlencoded' })
      expect(await new Response(init?.body).text()).toBe('grant_type=client_credentials&scope=' + encodeURIComponent(scope))
    }
    const calls = [1, 3, 5, 6, 7].map(index => request.mock.calls[index])
    expect(calls.map(([, init]) => new Headers(init?.headers).get('Authorization')))
      .toEqual(['Bearer fixture-token', 'Bearer roles', 'Bearer invites', 'Bearer fixture-token', 'Bearer fixture-token'])
    expect(calls[3][1]).toMatchObject({ method: 'POST', headers: { 'Content-Type': 'application/json' } })
  })

  it('isolates concurrently active issuers, clients and Portal targets', async () => {
    const configs = [config, { ...config, issuer: 'https://other.example' }, { ...config, clientId: 'other' },
      { ...config, portalEndpoint: 'https://peer.example' }]
    const clients = configs.map(values => new PortalOpenApiClient(values))
    for (const [index] of configs.entries()) request.mockResolvedValueOnce(json({ ...token, access_token: 't' + index }))
    request.mockImplementation(async () => json(user))
    await Promise.all(clients.map(instance => instance.getUser(id)))
    await Promise.all(clients.map(instance => instance.getUser(id)))
    expect(request).toHaveBeenCalledTimes(12)
    for (const [index, values] of configs.entries()) {
      const [url, init] = request.mock.calls[index]
      expect(url).toBe(new URL('/oauth2/token', values.issuer).href)
      expect(new Headers(init?.headers).get('Authorization')).toBe('Basic ' + btoa(values.clientId + ':fixture'))
      for (const offset of [4, 8]) {
        const [path, call] = request.mock.calls[index + offset]
        expect(path).toBe(new URL('/open/v1/users/' + id, values.portalEndpoint).href)
        expect(new Headers(call?.headers).get('Authorization')).toBe('Bearer t' + index)
      }
    }
  })

  it('never uses or caches ambiguous, malformed or wrong-scope grants', async () => {
    const bad = [null, { ...token, error: 'invalid_scope' }, { ...token, token_type: 'Basic' },
      { ...token, expires_in: 0 }, { ...token, access_token: 'bad token' }, { ...token, access_token: 1 }]
    for (const value of bad) {
      request.mockResolvedValueOnce(json(value))
      await expect(client.getUser(id)).rejects.toMatchObject({ name: 'PortalOpenApiTokenError', code: 'invalid_token_response' })
    }
    for (const scope of [undefined, null, 'user_roles:read', 'users:read roles:read']) {
      request.mockResolvedValueOnce(json({ ...token, scope }))
      await expect(client.batchGetUsers([id])).rejects.toMatchObject({ code: 'invalid_scope', details: undefined })
    }
    expect(request.mock.calls.every(([url]) => String(url).endsWith('/oauth2/token'))).toBe(true)
    request.mockResolvedValueOnce(json(token)).mockResolvedValueOnce(json(user))
    await expect(client.getUser(id)).resolves.toEqual(user)
  })

  it.each(['scope', 'all'])('keeps pre-clear issuance out of the new cache after clearing %s', async mode => {
    let finish!: (response: Response) => void
    const pending = new Promise<Response>(resolve => { finish = resolve })
    request.mockReturnValueOnce(pending)
      .mockResolvedValueOnce(json({ ...token, access_token: 'fresh' })).mockResolvedValueOnce(json(user))
      .mockResolvedValueOnce(json(envelope(401, 'TOKEN_REVOKED'), 401)).mockResolvedValueOnce(json({ items: [item] }))
    const first = client.searchUsers()
    expect(request).toHaveBeenCalledTimes(1)
    client.clearTokenCache(mode === 'scope' ? USERS_READ_SCOPE : undefined)
    await expect(client.getUser(id)).resolves.toEqual(user)
    finish(json(token))
    await expect(first).rejects.toMatchObject({ status: 401, code: 'TOKEN_REVOKED' })
    await expect(client.batchGetUsers([id])).resolves.toEqual({ items: [item] })
    expect(request).toHaveBeenCalledTimes(5)
    expect(request.mock.calls.slice(2).map(([, init]) => new Headers(init?.headers).get('Authorization')))
      .toEqual(['Bearer fresh', 'Bearer fixture-token', 'Bearer fresh'])
  })

  it('does not repopulate a cleared scope even when the old response finishes before the next call', async () => {
    request.mockResolvedValueOnce(json(token)).mockResolvedValueOnce(json({ ...token, access_token: 'fresh' }))
    const first = client.getMachineToken(USERS_READ_SCOPE)
    client.clearTokenCache(USERS_READ_SCOPE)
    await first
    await expect(client.getMachineToken(USERS_READ_SCOPE)).resolves.toMatchObject({ accessToken: 'fresh' })
    expect(request).toHaveBeenCalledTimes(2)
  })
})

describe('directory search and summary', () => {
  it('sends literal search text at the code point boundary, and reads each status', async () => {
    const search = '林%_\\' + '😀'.repeat(124)
    request.mockResolvedValueOnce(json(token))
    for (const status of ['PENDING', 'ACTIVE', 'SUSPENDED', 'DEACTIVATED'] as const) {
      const expected = { content: [{ ...user, status, displayName: null }], page: { ...page, size: 100 } }
      request.mockResolvedValueOnce(json(expected))
      await expect(client.searchUsers({ search: '\u3000' + search + '\t', status, size: 100, page: 0 })).resolves.toEqual(expected)
      const query = new URL(String(request.mock.calls.at(-1)?.[0])).searchParams
      expect([...query]).toEqual([['search', search], ['status', status], ['page', '0'], ['size', '100']])
    }
    request.mockResolvedValueOnce(json(empty))
    await expect(client.searchUsers({ search: ' \u001c\u3000' })).resolves.toEqual(empty)
    expect(request.mock.calls.at(-1)?.[0]).toBe('https://portal.example/open/v1/users')
    expect(request).toHaveBeenCalledTimes(6)
  })

  it('preserves order, a short final page, beyond-end counts and the largest offset', async () => {
    request.mockResolvedValueOnce(json(token))
    for (const [number, size, content] of [
      [0, 2, [{ ...user, id: missing }, user]], [1, 2, [user]], [2, 2, []], [2147483647, 1, []],
    ] as const) {
      const expected = { content, page: { number, size, totalElements: 3, totalPages: Math.ceil(3 / size) } }
      request.mockResolvedValueOnce(json(expected))
      await expect(client.searchUsers({ page: number, size })).resolves.toEqual(expected)
    }
    expect(request).toHaveBeenCalledTimes(5)
  })

  it('caps Spring page counts while preserving exact totals and nullable names', async () => {
    const max = 2_147_483_647
    const content = [{ ...user, displayName: null }]
    request.mockResolvedValueOnce(json(token))
    for (const totalElements of [max, max + 1, Number.MAX_SAFE_INTEGER]) {
      const metadata = { number: 0, size: 1, totalElements, totalPages: max }
      for (const totalPages of [max - 1, max + 1]) {
        request.mockResolvedValueOnce(json({ content, page: { ...metadata, totalPages } }))
        await expect(client.searchUsers({ size: 1 })).rejects.toMatchObject(protocol)
      }
      const expected = { content, page: metadata }
      request.mockResolvedValueOnce(json(expected))
      await expect(client.searchUsers({ size: 1 })).resolves.toEqual(expected)
    }
    const last = { content, page: { number: max, size: 1, totalElements: max + 1, totalPages: max } }
    request.mockResolvedValueOnce(json(last))
    await expect(client.searchUsers({ page: max, size: 1 })).resolves.toEqual(last)
  })

  it('rejects page numbers and totals rounded to integers by JSON decoding', async () => {
    request.mockResolvedValueOnce(json(token))
    const raw = JSON.stringify(result)
    for (const text of [raw.replace('"number":0', '"number":1e-400'),
      raw.replace('"totalElements":1', '"totalElements":0.99999999999999999')]) {
      request.mockResolvedValueOnce(new Response(text, { headers: { 'Content-Type': 'application/json' } }))
      await expect(client.searchUsers()).rejects.toMatchObject(protocol)
    }
    request.mockResolvedValueOnce(json(result))
    await expect(client.searchUsers()).resolves.toEqual(result)
  })

  it('rejects unsupported filters, malformed Unicode, invalid pagination and IDs before token acquisition', async () => {
    for (const options of [null, [], 'name', { search: '😀'.repeat(129) }, { search: '\ud800' }, { search: 'a\0b' },
      { search: null }, { search: ['a', 'b'] }, { status: 'active' }, { status: null }, { email: 'x' }, { sort: 'id' },
      { page: -1 }, { page: 21474837, size: 100 }, { page: 0.5 }, { size: NaN }, { size: 0 }, { size: 101 }, { size: '1' }]) {
      await expect(client.searchUsers(options as UserSearchOptions)).rejects.toThrow(TypeError)
    }
    for (const value of ['', id + '/', id.replaceAll('-', ''), ' ' + id, null, 1]) {
      await expect(client.getUser(value as string)).rejects.toThrow(TypeError)
      await expect(client.batchGetUsers([id, value as string])).rejects.toThrow(TypeError)
    }
    for (const ids of [[], new Array<string>(1), Array<string>(101).fill(id)]) {
      await expect(client.batchGetUsers(ids)).rejects.toThrow(TypeError)
    }
    for (const endpoint of ['invalid', 'https://user@example.com', 'https://example.com/?q', 'https://example.com/#fragment']) {
      await expect(new PortalOpenApiClient({ ...config, issuer: endpoint }).getUser(id)).rejects.toThrow(TypeError)
      await expect(new PortalOpenApiClient({ ...config, portalEndpoint: endpoint }).getUser(id)).rejects.toThrow(TypeError)
    }
    expect(request).not.toHaveBeenCalled()
  })

  it('checks page identity, totals, uniqueness, status and strict envelopes', async () => {
    request.mockResolvedValueOnce(json(token))
    for (const bad of [{ ...result, code: 'error' }, { content: [], page }, { content: [user, user], page: { ...page, totalElements: 2 } },
      ...[{ size: 1 }, { number: 1 }, { number: -1 }, { totalElements: 1.5 }, { totalElements: 0 },
        { totalElements: Number.MAX_SAFE_INTEGER + 1 }, { totalPages: 0 }, { error: 'mixed' }]
        .map(change => ({ content: [user], page: { ...page, ...change } }))]) {
      request.mockResolvedValueOnce(json(bad))
      await expect(client.searchUsers()).rejects.toMatchObject(protocol)
    }
    request.mockResolvedValueOnce(json(result))
    await expect(client.searchUsers({ status: 'SUSPENDED' })).rejects.toMatchObject(protocol)
  })

  it('enforces the same four required fields in every projection', async () => {
    request.mockResolvedValueOnce(json(token))
    for (const entry of [null, { ...user, id: 'bad' }, { ...user, displayName: undefined }, { ...user, username: undefined },
      { ...user, username: false }, { ...user, displayName: 1 }, { ...user, status: 'REMOVED' }, { ...user, email: 'private' },
      { ...user, globalIdentityId: id }, { ...user, code: 'FORBIDDEN', message: 'private-detail' }]) {
      request.mockResolvedValueOnce(json(entry)).mockResolvedValueOnce(json({ content: [entry], page }))
      await expect(client.getUser(id)).rejects.toMatchObject(protocol)
      await expect(client.searchUsers()).rejects.toMatchObject(protocol)
      if (entry !== null) {
        request.mockResolvedValueOnce(json({ items: [{ userId: id, user: entry }] }))
        await expect(client.batchGetUsers([id])).rejects.toMatchObject(protocol)
      }
    }
    request.mockResolvedValueOnce(json(user))
    await expect(client.getUser(missing)).rejects.toMatchObject(protocol)
  })
})

describe('ordered user batch', () => {
  it('counts duplicates, snapshots input and keeps every missing position with one POST per batch', async () => {
    request.mockResolvedValueOnce(json(token))
    for (const items of [[hole], [hole, hole], [hole, item, hole, item, hole], Array(100).fill(item)]) {
      const ids = items.map(entry => entry.userId)
      request.mockResolvedValueOnce(json({ items }))
      const pending = client.batchGetUsers(ids)
      ids.length = 0
      await expect(pending).resolves.toEqual({ items })
      const [url, init] = request.mock.calls.at(-1)!
      expect(url).toBe('https://portal.example/open/v1/users:batchGet')
      expect(init?.method).toBe('POST')
      expect(await new Response(init?.body).json()).toEqual({ userIds: items.map(entry => entry.userId) })
    }
    expect(request).toHaveBeenCalledTimes(5)
  })

  it('rejects a whole batch on position, count, nested identity and envelope errors', async () => {
    request.mockResolvedValueOnce(json(token))
    for (const items of [[item], [item, hole, hole], [hole, item], [item, item], [item, null],
      [item, { userId: missing }], [item, { ...hole, user }], [item, { ...hole, error: 'mixed' }]]) {
      request.mockResolvedValueOnce(json({ items }))
      await expect(client.batchGetUsers([id, missing])).rejects.toMatchObject(protocol)
    }
    request.mockResolvedValueOnce(json({ items: [item, hole], ...envelope(403, 'FORBIDDEN') }))
    await expect(client.batchGetUsers([id, missing])).rejects.toMatchObject(protocol)
    for (const duplicate of [null, { ...user, status: 'PENDING' }]) {
      request.mockResolvedValueOnce(json({ items: [item, { userId: id, user: duplicate }] }))
      await expect(client.batchGetUsers([id, id])).rejects.toMatchObject(protocol)
    }
  })
})

async function withLiveClient(handle: RequestListener, exercise: (live: PortalOpenApiClient) => Promise<void>) {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  const server = createServer(handle)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Expected a TCP listener')
    const issuer = 'http://127.0.0.1:' + address.port
    const live = new PortalOpenApiClient({ ...config, issuer, portalEndpoint: issuer, timeoutMs: 500 })
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('Directory call did not settle')), 2000)
    })
    await Promise.race([exercise(live), deadline])
  } finally {
    clearTimeout(timer)
    const closed = once(server, 'close')
    server.close()
    server.closeAllConnections()
    await closed
  }
}

it('surfaces the first 421 for both GETs and waits for explicit recovery', async () => {
  const reads: string[] = []
  await withLiveClient((req, res) => {
    req.resume()
    res.setHeader('Content-Type', 'application/json')
    if (req.url === '/oauth2/token') return res.end(JSON.stringify(token))
    reads.push(req.method + ' ' + req.url)
    if (reads.length % 2 === 1) return res.writeHead(421).end('{}')
    res.end(JSON.stringify(req.url === '/open/v1/users' ? result : user))
  }, async live => {
    const error = { name: 'PortalOpenApiError', status: 421, code: 'HTTP_421' }
    await expect(live.getUser(id)).rejects.toMatchObject(error)
    expect(reads).toEqual(['GET /open/v1/users/' + id])
    await expect(live.getUser(id)).resolves.toEqual(user)
    await expect(live.searchUsers()).rejects.toMatchObject(error)
    expect(reads).toHaveLength(3)
    await expect(live.searchUsers()).resolves.toEqual(result)
    expect(reads.slice(2)).toEqual(['GET /open/v1/users', 'GET /open/v1/users'])
  })
})

it('rejects an unexpected upgrade during issuance or lookup and accepts early hints before a final response', async () => {
  const paths: string[] = []
  await withLiveClient((req, res) => {
    req.resume()
    paths.push(req.url!)
    if (paths.length === 1 || paths.length === 3) {
      res.writeHead(101, { Connection: 'Upgrade', Upgrade: 'websocket' }).end()
      return
    }
    res.writeEarlyHints({ link: '</asset>; rel=preload' })
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(req.url === '/oauth2/token' ? token : user))
  }, async live => {
    await expect(live.getUser(id)).rejects.toMatchObject({ name: 'PortalOpenApiTokenError', code: 'transport_error' })
    expect(paths).toEqual(['/oauth2/token'])
    const path = '/open/v1/users/' + id
    await expect(live.getUser(id)).rejects.toMatchObject({ name: 'PortalOpenApiError', code: 'transport_error' })
    expect(paths).toEqual(['/oauth2/token', '/oauth2/token', path])
    await expect(live.getUser(id)).resolves.toEqual(user)
    expect(paths).toHaveLength(4)
    expect(paths[3]).toBe(path)
  })
})

function corruptJson(value: unknown, status = 200) {
  const bytes = new TextEncoder().encode(JSON.stringify(value))
  const marker = bytes.indexOf(0x23)
  expect(marker).toBeGreaterThanOrEqual(0)
  bytes[marker] = 0xff
  return new Response(bytes, { status, headers: { 'Content-Type': 'application/json', 'Retry-After': '3' } })
}

it('distinguishes corrupt UTF-8 from a valid replacement character before trusting JSON', async () => {
  const bad = { ...user, displayName: '林#青' }
  const valid = { ...user, displayName: '林�青' }
  request.mockResolvedValueOnce(corruptJson({ ...token, extension: '#' }))
    .mockResolvedValueOnce(json(token)).mockResolvedValueOnce(corruptJson(bad))
    .mockResolvedValueOnce(corruptJson({ content: [bad], page }))
    .mockResolvedValueOnce(corruptJson({ items: [{ userId: id, user: bad }] }))
    .mockResolvedValueOnce(corruptJson({ ...envelope(503, 'TOKEN_REVOCATION_UNAVAILABLE'), message: '#' }, 503))
    .mockResolvedValueOnce(json(valid))
  await expect(client.getUser(id)).rejects.toMatchObject({ name: 'PortalOpenApiTokenError', code: 'invalid_token_response' })
  expect(request).toHaveBeenCalledTimes(1)
  await expect(client.getUser(id)).rejects.toMatchObject(protocol)
  expect(request.mock.calls[1][0]).toBe('https://issuer.example/oauth2/token')
  await expect(client.searchUsers()).rejects.toMatchObject(protocol)
  await expect(client.batchGetUsers([id])).rejects.toMatchObject(protocol)
  await expect(client.getUser(id)).rejects.toMatchObject({ status: 503, code: 'HTTP_503', retryAfter: '3' })
  await expect(client.getUser(id)).resolves.toEqual(valid)
  expect(request).toHaveBeenCalledTimes(7)
})

it('rejects unpaired JSON escapes in both user fields across all three projections', async () => {
  request.mockResolvedValueOnce(json(token))
  for (const field of ['displayName', 'username']) {
    for (const text of ['林\ud800青', '林\udc00青']) {
      const profile = { ...user, [field]: text }
      request.mockResolvedValueOnce(json(profile)).mockResolvedValueOnce(json({ content: [profile], page }))
        .mockResolvedValueOnce(json({ items: [hole, { userId: id, user: profile }] }))
      await expect(client.getUser(id)).rejects.toMatchObject(protocol)
      await expect(client.searchUsers()).rejects.toMatchObject(protocol)
      await expect(client.batchGetUsers([missing, id])).rejects.toMatchObject(protocol)
    }
  }
  const valid = { ...user, displayName: '林\ud83d\ude00青', username: '\\ud800�' }
  request.mockResolvedValueOnce(json(valid))
  await expect(client.getUser(id)).resolves.toEqual(valid)
})

it('checks decoded extension and error strings before caching tokens or trusting error codes', async () => {
  const hint = { 'Retry-After': '3' }
  for (const extension of ['\ud800', [{ ['\udc00']: 'value' }]]) {
    request.mockResolvedValueOnce(json({ ...token, extension }))
    await expect(client.getUser(id)).rejects.toMatchObject({ name: 'PortalOpenApiTokenError', code: 'invalid_token_response', status: 200 })
  }
  request.mockResolvedValueOnce(json({ error: 'invalid_scope', error_description: '\udc00' }, 400, hint))
  await expect(client.getUser(id)).rejects.toMatchObject({ code: 'token_request_failed', status: 400, retryAfter: '3' })
  expect(request.mock.calls.map(([url]) => url)).toEqual(Array(3).fill('https://issuer.example/oauth2/token'))
  request.mockResolvedValueOnce(json(token))
    .mockResolvedValueOnce(json({ ...envelope(503, 'TOKEN_REVOCATION_UNAVAILABLE'), message: '\ud800' }, 503, hint))
    .mockResolvedValueOnce(json(user))
  await expect(client.getUser(id)).rejects.toMatchObject({ code: 'HTTP_503', status: 503, retryAfter: '3' })
  await expect(client.getUser(id)).resolves.toEqual(user)
})

describe('failure boundaries', () => {
  it('redacts token, transport and protocol errors without turning failures into empty results', async () => {
    request.mockResolvedValueOnce(json({ error: 'invalid_client', error_description: 'private-detail' }, 401))
      .mockRejectedValueOnce(new Error('private-detail')).mockResolvedValueOnce(json(token))
      .mockRejectedValueOnce(new Error('private-detail'))
    for (const [kind, code] of [[PortalOpenApiTokenError, 'invalid_client'], [PortalOpenApiTokenError, 'transport_error'],
      [PortalOpenApiError, 'transport_error']] as const) {
      const error = await client.searchUsers({ search: 'private-detail' }).catch(error => error)
      expect(error).toBeInstanceOf(kind)
      expect(error).toMatchObject({ code, details: undefined })
      expect(JSON.stringify(error) + error.stack).not.toContain('private-detail')
    }
    for (const response of [new Response(null, { status: 204 }), json(empty, 201), json(empty, 206),
      json(empty, 200, { 'Content-Type': 'text/html' }), json(envelope(401, 'UNAUTHORIZED')),
      new Response('{"content":null,"content":[],"page":' + JSON.stringify(empty.page) + '}', { headers: { 'Content-Type': 'application/json' } }),
      new Response('private-detail', { headers: { 'Content-Type': 'application/json' } })]) {
      request.mockResolvedValueOnce(response)
      await expect(client.searchUsers()).rejects.toMatchObject({ ...protocol, status: response.status })
    }
    request.mockResolvedValueOnce(json(empty))
    await expect(client.searchUsers()).resolves.toEqual(empty)
  })

  it('retains trusted error codes and retry hints only and recovers on an explicit call', async () => {
    request.mockResolvedValueOnce(json(token))
    for (const [status, code] of [[400, 'BAD_REQUEST'], [401, 'TOKEN_REVOKED'], [403, 'FORBIDDEN'], [404, 'NOT_FOUND'],
      [429, 'RATE_LIMITED'], [503, 'TOKEN_REVOCATION_UNAVAILABLE']] as const) {
      request.mockResolvedValueOnce(json(envelope(status, code), status, { 'Retry-After': '15' }))
      const error = await client.batchGetUsers([id]).catch(error => error)
      expect(error).toBeInstanceOf(PortalOpenApiError)
      expect(error).toMatchObject({ code, status, retryAfter: '15', details: undefined })
      expect(JSON.stringify(error) + error.stack).not.toMatch(/private-detail|0193ab70|fixture-token/)
    }
    for (const bad of [envelope(400, 'BAD_REQUEST'), envelope(403, 'private-detail'), { ...envelope(403, 'FORBIDDEN'), items: [item] }]) {
      request.mockResolvedValueOnce(json(bad, 403, { 'Retry-After': '15private-detail' }))
      await expect(client.batchGetUsers([id])).rejects.toMatchObject({ status: 403, code: 'HTTP_403', retryAfter: undefined })
    }
    expect(request).toHaveBeenCalledTimes(10)
    client.clearTokenCache(USERS_READ_SCOPE)
    request.mockResolvedValueOnce(json(token)).mockResolvedValueOnce(json({ items: [item] }))
    await expect(client.batchGetUsers([id])).resolves.toEqual({ items: [item] })
    expect(request).toHaveBeenCalledTimes(12)
  })
})
