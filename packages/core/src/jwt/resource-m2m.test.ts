import { createServer } from 'node:http'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { JwtVerifier } from './verifier.js'
import { ClientCredentialsTokenClient, machineFromVerifiedJwt } from './machine.js'
import { AccessTokenVerifier } from './access-token-verifier.js'

const keys = await generateKeyPair('ES256')
const jwk = { ...await exportJWK(keys.publicKey), kid: 'resource-test', alg: 'ES256', use: 'sig' }
let issuer = ''
let tokenResponse: object = {}
let captured: URLSearchParams | undefined
let permissionCalls = 0
let introspectionCalls = 0
let introspectionStatus = 200
let introspectionResponse: object = { active: false }
const server = createServer(async (request, response) => {
  if (request.url === '/oauth2/introspect') {
    introspectionCalls++
    expect(request.headers.authorization).toBe('Basic ' + btoa('resource:fixture-only'))
    expect(request.headers['cache-control']).toBe('no-store')
    response.writeHead(introspectionStatus, { 'Content-Type': 'application/json' }).end(JSON.stringify(introspectionResponse))
    return
  }
  if (request.url === '/oauth2/jwks') { response.setHeader('Content-Type', 'application/json'); response.end(JSON.stringify({ keys: [jwk] })); return }
  if (request.url === '/oauth2/token') {
    let body = ''
    for await (const chunk of request) body += String(chunk)
    captured = new URLSearchParams(body)
    response.setHeader('Content-Type', 'application/json')
    response.end(JSON.stringify(tokenResponse))
    return
  }
  permissionCalls++
  response.writeHead(500).end()
})

beforeAll(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Missing listener')
  issuer = `http://127.0.0.1:${address.port}`
})
afterAll(async () => { await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) })

async function signed(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000)
  return new SignJWT({
    iss: issuer, aud: 'api://orders', sub: 'client:service-a', app_id: '019a9fff-1234-7000-8000-000000000001',
    client_id: 'service-a', azp: 'service-a', token_use: 'machine', grant_type: 'client_credentials',
    jti: 'fresh-token-id', iat: now, exp: now + 300, scope: 'orders:read', scp: ['orders:read'], ...overrides,
  }).setProtectedHeader({ alg: 'ES256', kid: 'resource-test' }).sign(keys.privateKey)
}

describe('Resource M2M security vectors', () => {
  it('checks Opaque state on every call, separates dependency failure, and never downgrades to JWT', async () => {
    const verifier = new AccessTokenVerifier({ endpoint: issuer, resourceAudience: 'api://orders', allowMachineTokens: true,
      acceptedTokenFormats: ['JWT', 'OPAQUE'], introspection: { endpoint: issuer + '/oauth2/introspect', clientId: 'resource', clientSecret: 'fixture-only' } })
    const now = Math.floor(Date.now() / 1000)
    const active = { active: true, iss: issuer, aud: ['api://orders'], sub: 'client:service-a', app_id: '019a9fff-1234-7000-8000-000000000001',
      client_id: 'service-a', azp: 'service-a', token_use: 'machine', grant_type: 'client_credentials', jti: 'opaque-id',
      iat: now, exp: now + 300, scope: 'orders:read', scp: ['orders:read'] }
    const value = 'av_at_v1_' + 'a'.repeat(43)
    const before = introspectionCalls
    introspectionResponse = active
    await expect(verifier.verify(value)).resolves.toMatchObject({ sub: 'client:service-a' })
    introspectionResponse = { active: false }
    await expect(verifier.verify(value)).rejects.toThrow('Inactive')
    introspectionStatus = 503
    await expect(verifier.verify(value)).rejects.toMatchObject({ name: 'AuthenticationDependencyError' })
    introspectionStatus = 200
    introspectionResponse = active
    await expect(verifier.verify(value)).resolves.toMatchObject({ sub: 'client:service-a' })
    introspectionResponse = { ...active, iss: 'https://foreign.example' }
    await expect(verifier.verify(value)).rejects.toThrow('binding')
    introspectionResponse = { active: 'true' }
    await expect(verifier.verify(value)).rejects.toMatchObject({ name: 'AuthenticationDependencyError' })
    await expect(verifier.verify('av_at_v2_' + 'a'.repeat(43))).rejects.toThrow()
    expect(introspectionCalls - before).toBe(6)
  })
  it('requires opt-in and returns an immutable exact-scope machine principal', async () => {
    const token = await signed()
    await expect(new JwtVerifier({ endpoint: issuer, resourceAudience: 'api://orders' }).verify(token)).rejects.toThrow()
    const claims = await new JwtVerifier({ endpoint: issuer, resourceAudience: 'api://orders', allowMachineTokens: true }).verify(token)
    const principal = machineFromVerifiedJwt(claims)
    expect(principal.scopes).toEqual(['orders:read'])
    expect(Object.isFrozen(principal.scopes)).toBe(true)
    expect(permissionCalls).toBe(0)
  })
  it.each([
    { aud: 'api://other' }, { aud: ['api://orders', 'api://other'] }, { iss: 'https://wrong.example' },
    { roles: [] }, { sid: null }, { scope: '*:*', scp: ['*:*'] }, { scope: 'orders:read orders:read' },
    { scp: ['orders:write'] }, { app_id: 'not-a-uuid' }, { azp: 'other' }, { token_use: 'user' },
  ])('rejects malformed trusted machine claims %#', async overrides => {
    const verifier = new JwtVerifier({ endpoint: issuer, resourceAudience: 'api://orders', allowMachineTokens: true })
    await expect(verifier.verify(await signed(overrides))).rejects.toThrow()
  })
  it.each([false, true])('preserves user expiration with machine opt-in %s', async allowMachineTokens => {
    const now = Math.floor(Date.now() / 1000)
    const token = await new SignJWT({ iss: issuer, aud: 'api://orders', sub: 'user-1', iat: now - 300, exp: now - 1 })
      .setProtectedHeader({ alg: 'ES256', kid: 'resource-test' }).sign(keys.privateKey)
    await expect(new JwtVerifier({ endpoint: issuer, resourceAudience: 'api://orders', allowMachineTokens }).verify(token)).rejects.toThrow()
  })
  it.each([
    { issued: -329, expires: -29, accepted: true }, { issued: 29, expires: 329, accepted: true },
    { issued: -331, expires: -31, accepted: false }, { issued: 31, expires: 331, accepted: false },
    { issued: 0, expires: 301, accepted: false },
  ])('enforces the machine lifetime and clock allowance %#', async ({ issued, expires, accepted }) => {
    const now = Math.floor(Date.now() / 1000)
    const token = await signed({ iat: now + issued, exp: now + expires })
    const verifier = new JwtVerifier({ endpoint: issuer, resourceAudience: 'api://orders', allowMachineTokens: true })
    if (accepted) await expect(verifier.verify(token)).resolves.toMatchObject({ sub: 'client:service-a' })
    else await expect(verifier.verify(token)).rejects.toThrow()
  })
  it('requests exact scopes and rejects refresh or widened responses', async () => {
    const client = new ClientCredentialsTokenClient({ issuer, clientId: 'service-a', clientSecret: 'fixture-only', scopes: ['orders:read'] })
    tokenResponse = { access_token: await signed(), token_type: 'Bearer', expires_in: 300, scope: 'orders:read' }
    const token = await client.requestToken()
    expect(captured?.get('scope')).toBe('orders:read')
    expect(captured?.get('grant_type')).toBe('client_credentials')
    expect(token.scopes).toEqual(['orders:read'])
    expect(JSON.stringify(token)).not.toContain(token.accessToken)
    tokenResponse = { ...tokenResponse, refresh_token: null }
    await expect(client.requestToken()).rejects.toMatchObject({ status: 503 })
    tokenResponse = { access_token: 'fixture', token_type: 'Bearer', expires_in: 300, scope: 'orders:read orders:write' }
    await expect(client.requestToken()).rejects.toMatchObject({ status: 503 })
  })
})
