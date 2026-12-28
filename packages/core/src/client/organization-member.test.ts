import { once } from 'node:events'
import { createServer, type Server } from 'node:http'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { PortalOpenApiClient, PortalOpenApiError, PortalOpenApiTokenError } from '../server.js'
import type { OrganizationMember, OrganizationMemberListOptions, UserStatus } from '../server.js'

const org = '0193ab70-0000-7000-8000-000000000001'
const other = '0193ab70-0000-7000-8000-000000000002'
const member: OrganizationMember = {
  membershipId: '01a2bd30-0549-7f11-be19-aad9b99fbc3c', userId: '01a2bd30-04f5-76fc-8ff0-2a18d9103d93',
  email: null, displayName: null, role: 'MEMBER', joinedAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-12-28T15:06:10.642789Z', version: 0, userStatus: 'SUSPENDED',
}
const { userId, membershipId } = member
const updated = { ...member, role: 'ADMIN', updatedAt: '2026-12-28T15:06:11.092501Z', version: 1 }
const members = '/open/v1/organizations/' + org + '/members'
const detail = members + '/' + membershipId
const exact = members + '?userId=' + userId + '&page=0&size=2'
const page = { size: 2, number: 0, totalElements: 1, totalPages: 1 }
const one = { content: [member], page }
const empty = { content: [], page: { ...page, totalElements: 0, totalPages: 0 } }
const protocol = { name: 'PortalOpenApiError', code: 'invalid_organization_response' }

let client: PortalOpenApiClient
let server: Server
let body: unknown
let status: number
let tokenScope: string | undefined
const scopes: string[] = []
const requests: { path: string; method: string; version?: string; data: string; authorized: boolean }[] = []

beforeEach(async () => {
  scopes.length = requests.length = 0
  tokenScope = undefined
  body = one
  status = 200
  server = createServer(async (req, res) => {
    let data = ''
    for await (const part of req) data += part
    res.setHeader('Content-Type', 'application/json')
    if (req.url === '/oauth2/token') {
      const requested = new URLSearchParams(data).get('scope')!
      scopes.push(requested)
      const scope = tokenScope ?? requested
      const token = scope === 'organization_members:read' ? 'reader' : 'writer'
      return res.end(JSON.stringify({ access_token: token, token_type: 'Bearer', scope, expires_in: 3600 }))
    }
    const expected = req.method === 'PATCH' ? 'Bearer writer' : 'Bearer reader'
    requests.push({ path: req.url!, method: req.method!, version: req.headers['if-match'], data,
      authorized: req.headers.authorization === expected })
    if (status === 0) return req.socket.destroy()
    if (status === 307) res.setHeader('Location', '/unexpected')
    res.writeHead(status)
    res.end(typeof body === 'string' ? body : JSON.stringify(body))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Expected a TCP listener')
  const issuer = 'http://127.0.0.1:' + address.port
  client = new PortalOpenApiClient({ issuer, portalEndpoint: issuer, clientId: 'example', clientSecret: 'fixture' })
})

afterEach(async () => {
  const closed = once(server, 'close')
  server.close()
  server.closeAllConnections()
  await closed
  expect(requests.every(request => request.authorized)).toBe(true)
})

const lookup = () => client.getMembershipByUser(org, userId)
const read = () => client.getOrganizationMember(org, membershipId)
const change = () => client.updateOrganizationMemberRole(org, membershipId, 'ADMIN', { ifMatch: '"0"' })

it('distinguishes absent, suspended and rejoined memberships with one exact GET each', async () => {
  expect(await client.getMembershipByUser(org, userId.toUpperCase())).toEqual(member)
  body = empty
  expect(await lookup()).toBeNull()
  body = { content: [{ ...member, membershipId: other }], page }
  expect(await lookup()).toEqual({ ...member, membershipId: other })
  expect(requests.map(r => [r.method, r.path, r.data])).toEqual(Array(3).fill(['GET', exact, '']))
  expect(scopes).toEqual(['organization_members:read'])
})

it('reads and writes only by membership ID with the last read version and separate grants', async () => {
  body = member
  const current = await read()
  expect(current).toEqual(member)
  body = updated
  const result = await client.updateOrganizationMemberRole(org, current.membershipId, 'ADMIN', { ifMatch: '"' + current.version + '"' })
  expect(result).toEqual(updated)
  expect(await read()).toEqual(result)
  expect(requests.map(r => [r.method, r.path, r.version, r.data])).toEqual([
    ['GET', detail, undefined, ''], ['PATCH', detail, '"0"', '{"role":"ADMIN"}'], ['GET', detail, undefined, ''],
  ])
  expect(scopes).toEqual(['organization_members:read', 'organization_members:write'])
})

it('combines status with search or userId and preserves out-of-range totals', async () => {
  const statuses: UserStatus[] = ['ACTIVE', 'PENDING', 'SUSPENDED', 'DEACTIVATED']
  for (const userStatus of statuses) {
    const row = { ...member, userStatus }
    body = { content: [row], page: { ...page, size: 20 } }
    const result = await client.listOrganizationMembers(org, { search: 'a & b', userStatus })
    expect(result.content).toEqual([row])
    expect(requests.at(-1)?.path).toBe(members + '?search=a+%26+b&userStatus=' + userStatus)
    expect(await client.listOrganizationMembers(org, { userId, userStatus })).toEqual(body)
    expect(requests.at(-1)?.path).toBe(members + '?userId=' + userId + '&userStatus=' + userStatus)
  }
  body = { content: [], page: { ...page, number: 2 } }
  expect(await client.listOrganizationMembers(org, { page: 2, size: 2 })).toEqual(body)
  expect(requests).toHaveLength(9)
})

it('rejects invalid filters and missing lookup IDs before requesting credentials', async () => {
  for (const options of [{ search: '', userId }, { search: 'x', userId }, { userId: '' }, { userId: [userId] },
    { userStatus: null }, { userStatus: 'active' }, { userStatus: ['ACTIVE', 'PENDING'] }]) {
    await expect(client.listOrganizationMembers(org, options as OrganizationMemberListOptions)).rejects.toThrow()
  }
  // @ts-expect-error A missing argument must never turn into an unfiltered request.
  await expect(client.getMembershipByUser(org)).rejects.toThrow(TypeError)
  await expect(client.getMembershipByUser(org, '1-2-3-4-5')).rejects.toThrow(TypeError)
  expect(scopes).toHaveLength(0)
  expect(requests).toHaveLength(0)
})

it('rejects a wrong grant without caching it or contacting Portal', async () => {
  tokenScope = 'organization_members:write'
  await expect(lookup()).rejects.toBeInstanceOf(PortalOpenApiTokenError)
  expect(requests).toHaveLength(0)
  tokenScope = undefined
  expect(await lookup()).toEqual(member)
  expect(scopes).toEqual(['organization_members:read', 'organization_members:read'])
})

it('rejects unrelated rows, ignored filters, ambiguous totals and malformed empty pages', async () => {
  const cases = [null, {}, { page }, { content: [] }, { ...empty, content: null }, { ...one, content: [] },
    { ...empty, page: { ...empty.page, totalPages: 1 } }, { ...empty, content: [member] },
    { ...one, content: [{ ...member, userId: other }] }, { content: [member, member], page: { ...page, totalElements: 2 } },
    ...[{ number: 1 }, { size: 20 }, { totalElements: 2 }, { totalElements: '1' }, { totalElements: 1.5 },
      { totalPages: 0 }, { totalPages: -1 }].map(fields => ({ ...one, page: { ...page, ...fields } })),
    '{"content":[],"page":null,"page":' + JSON.stringify(empty.page) + '}', 'broken-json']
  for (body of cases) await expect(lookup()).rejects.toMatchObject(protocol)
  body = one
  await expect(client.listOrganizationMembers(org, { userStatus: 'ACTIVE', size: 2 })).rejects.toMatchObject(protocol)
  expect(requests).toHaveLength(cases.length + 1)
})

it.each(['list', 'detail', 'patch'])('requires all nine valid keys on %s and recovers', async operation => {
  const run = operation === 'list' ? lookup : operation === 'detail' ? read : change
  const base = operation === 'patch' ? updated : member
  const respond = (row: unknown) => { body = operation === 'list' ? { content: [row], page } : row }
  const invalid = [
    ...Object.keys(base).map(key => ({ ...base, [key]: undefined })),
    ...Object.keys(base).map(key => ({ ...base, [key]: [] })),
    ...[{ role: 'UNKNOWN' }, { userStatus: 'DELETED' }, { userStatus: null }, { userId: '' }, { membershipId: 'invalid' },
      { joinedAt: 'yesterday' }, { updatedAt: null }, { version: -1 }, { version: 1.5 }, { version: 2 ** 53 },
      { version: '0' }, { version: null }].map(fields => ({ ...base, ...fields })),
  ]
  for (const row of invalid) {
    respond(row)
    await expect(run()).rejects.toMatchObject(protocol)
  }
  for (const fields of [{}, { displayName: 'Member' }, { email: 'm@example.test' }, { displayName: 'M', email: 'm@example.test' }]) {
    respond({ ...base, ...fields })
    expect(await run()).toEqual({ ...base, ...fields })
  }
  expect(requests).toHaveLength(invalid.length + 4)
})

it('rejects an unrelated membership or an unapplied role change', async () => {
  body = { ...updated, membershipId: other }
  await expect(read()).rejects.toMatchObject(protocol)
  await expect(change()).rejects.toMatchObject(protocol)
  body = member
  await expect(change()).rejects.toMatchObject(protocol)
  expect(requests).toHaveLength(3)
})

it.each([
  [400, 'VALIDATION_ERROR'], [403, 'OPEN_API_SCOPE_INSUFFICIENT'], [404, 'NOT_FOUND'], [409, 'CONFLICT'],
  [307, 'HTTP_307'], [421, 'HTTP_421'], [0, 'transport_error'],
] as const)('propagates %i once and permits explicit recovery', async (http, code) => {
  status = http
  body = { status, error: code, message: 'private-detail', details: { user: userId }, timestamp: member.updatedAt }
  const run = status === 409 ? change : lookup
  await expect(run()).rejects.toSatisfy((error: unknown) => error instanceof PortalOpenApiError &&
    error.status === status && error.code === code && error.details === undefined && !error.message.includes('private-detail'))
  expect(requests).toHaveLength(1)
  status = 200
  body = member
  expect(await read()).toEqual(member)
  expect(requests).toHaveLength(2)
})
