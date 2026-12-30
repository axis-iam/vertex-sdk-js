import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { OAuthClient } from './oauth-client'
import { makeTestUser } from '../test-utils'
import { IamConfigurationError, IamNetworkError } from './types'
import type { TokenManager } from './token-manager'
import type { OIDCConfiguration, TokenSet } from './types'

const ISSUER = 'https://auth.example.com'

const mockOidcConfig: OIDCConfiguration = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/authorize`,
  token_endpoint: `${ISSUER}/token`,
  userinfo_endpoint: `${ISSUER}/userinfo`,
  jwks_uri: `${ISSUER}/oauth2/jwks`,
}

const defaultConfig = {
  clientId: 'spa-client',
  issuerUri: ISSUER,
  redirectUri: '/callback',
}

function makeJwt(payload: Record<string, unknown>): string {
  const header = btoa(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
  const body = btoa(JSON.stringify(payload))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
  return `${header}.${body}.fake-sig`
}

function makeTokenSet(): TokenSet {
  return {
    access_token: makeJwt({ sub: 'user-1', exp: Math.floor(Date.now() / 1000) + 3600 }),
    refresh_token: 'refresh-token',
    token_type: 'Bearer',
    expires_in: 3600,
  }
}

function storeOAuthTokens(manager: TokenManager, tokens: TokenSet): void {
  manager.store(tokens, 'OAUTH_AUTHORIZATION_CODE', 'OAUTH_TOKEN_ENDPOINT')
}

describe('OAuthClient account organization onboarding surface', () => {
  let client: OAuthClient
  let fetchMock: ReturnType<typeof vi.fn>

  beforeEach(() => {
    sessionStorage.clear()
    fetchMock = vi.fn()
    globalThis.fetch = fetchMock
    client = new OAuthClient(defaultConfig)
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('loads account profile and security summary with bearer auth', async () => {
    const tokens = makeTokenSet()
    storeOAuthTokens(client.tokenManager, tokens)
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => mockOidcConfig })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          userId: 'user-1',
          applicationId: 'app-1',
          globalIdentityId: null,
          email: 'user@example.com',
          emailVerified: true,
          username: 'user',
          displayName: 'User',
          avatarUrl: null,
          status: 'ACTIVE',
          createdAt: '2026-07-06T00:00:00Z',
          updatedAt: '2026-07-06T00:00:00Z',
          currentOrganization: null,
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          emailVerified: true,
          passwordCredentialPresent: true,
          mfaEnrolled: false,
          totpEnrolled: false,
          webAuthnEnrolled: false,
          activeSessionCount: 1,
        }),
      })

    const profile = await client.getAccountProfile()
    const security = await client.getAccountSecuritySummary()

    expect(profile.email).toBe('user@example.com')
    expect(security.passwordCredentialPresent).toBe(true)
    expect(fetchMock.mock.calls[1]?.[0]).toBe(`${ISSUER}/api/v1/auth/me/profile`)
    expect(fetchMock.mock.calls[1]?.[1]?.headers).toMatchObject({ Authorization: `Bearer ${tokens.access_token}` })
    expect(fetchMock.mock.calls[2]?.[0]).toBe(`${ISSUER}/api/v1/auth/me/security`)
    expect(fetchMock.mock.calls[2]?.[1]?.headers).toMatchObject({ Authorization: `Bearer ${tokens.access_token}` })
  })

  it('updates profile with only safe scalar fields', async () => {
    const tokens = makeTokenSet()
    storeOAuthTokens(client.tokenManager, tokens)
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => mockOidcConfig })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          userId: 'user-1',
          applicationId: 'app-1',
          globalIdentityId: null,
          email: 'user@example.com',
          emailVerified: true,
          username: 'new-user',
          displayName: 'New User',
          avatarUrl: null,
          status: 'ACTIVE',
          createdAt: '2026-07-06T00:00:00Z',
          updatedAt: '2026-07-06T01:00:00Z',
          currentOrganization: null,
        }),
      })

    await client.updateAccountProfile({ displayName: 'New User', avatarUrl: null })

    const request = fetchMock.mock.calls.at(-1)
    expect(request?.[0]).toBe(`${ISSUER}/api/v1/auth/me/profile`)
    expect(request?.[1]?.method).toBe('PATCH')
    expect(request?.[1]?.headers).toMatchObject({
      Authorization: `Bearer ${tokens.access_token}`,
      'Content-Type': 'application/json',
    })
    expect(JSON.parse(request?.[1]?.body as string)).toEqual({
      displayName: 'New User',
      avatarUrl: null,
    })
  })

  it('distinguishes JSON null and an active selection from invalid current responses on the same client', async () => {
    const tokens = makeTokenSet()
    storeOAuthTokens(client.tokenManager, tokens)
    const selected = {
      organizationId: '01900000-0000-7000-8000-000000000001', name: 'Acme', slug: 'acme', role: 'ADMIN',
      joinedAt: '2026-07-06T00:00:00Z', current: true,
    }
    fetchMock.mockResolvedValueOnce(Response.json(mockOidcConfig))
    const read = () => client.getCurrentAccountOrganization()
    for (const response of [
      new Response('', { headers: { 'Content-Type': 'application/json' } }), Response.json({}),
      Response.json({ ...selected, current: false }), Response.json({ ...selected, organizationId: undefined }),
      new Response(null, { status: 204 }), new Response('null'),
      new Response('{"private-data"', { headers: { 'Content-Type': 'application/json' } }),
    ]) {
      fetchMock.mockResolvedValueOnce(response).mockResolvedValueOnce(Response.json(selected))
      await expect(read()).rejects.toBeInstanceOf(IamConfigurationError)
      await expect(read()).resolves.toEqual(selected)
    }
    fetchMock.mockResolvedValueOnce(Response.json({ status: 200, message: 'private-data', error: 'PRIVATE_DATA' }, {
      status: 503, headers: { 'Retry-After': '3' },
    })).mockRejectedValueOnce(new Error('private-data')).mockResolvedValueOnce(Response.json(null))
    await expect(read()).rejects.toMatchObject({ name: 'IamApiError', status: 503, code: 'SESSION_REQUEST_FAILED',
      message: 'Current organization request failed', retryAfterSeconds: 3, details: undefined })
    await expect(read()).rejects.toEqual(new IamNetworkError('Current organization request failed'))
    await expect(read()).resolves.toBeNull()
    expect(client.tokenManager.getAccessToken()).toBe(tokens.access_token)
    expect(fetchMock).toHaveBeenCalledTimes(18)
    for (const [url, init] of fetchMock.mock.calls.slice(1)) {
      expect(url).toBe(ISSUER + '/api/v1/auth/me/organizations/current')
      expect(init).toMatchObject({ method: 'GET', redirect: 'error', cache: 'no-store', headers: { Authorization: 'Bearer ' + tokens.access_token } })
    }
  })

  it('lists organizations and returns switch continuation without mutating JWT org claims', async () => {
    const tokens = makeTokenSet()
    storeOAuthTokens(client.tokenManager, tokens)
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => mockOidcConfig })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify([
          { organizationId: 'org-1', name: 'Acme', slug: 'acme', role: 'ADMIN', joinedAt: '2026-07-06T00:00:00Z', current: true },
          { organizationId: 'org-2', name: 'Beta', slug: 'beta', role: 'MEMBER', joinedAt: '2026-07-06T00:00:00Z', current: false },
        ]),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          organizationId: 'org-2',
          continuation: 'TOKEN_REFRESH_REQUIRED',
          tokenRefreshRequired: true,
          message: 'Refresh token to receive the new organization context.',
        }),
      })

    const organizations = await client.listAccountOrganizations()
    const beforeUser = client.tokenManager.getUser()
    const response = await client.switchAccountOrganization('org-2')
    const afterUser = client.tokenManager.getUser()

    expect(organizations[1]?.organizationId).toBe('org-2')
    expect(response).toMatchObject({ organizationId: 'org-2', tokenRefreshRequired: true })
    expect(afterUser?.orgId).toBe(beforeUser?.orgId)
    const request = fetchMock.mock.calls.at(-1)
    expect(request?.[0]).toBe(`${ISSUER}/api/v1/auth/me/organizations/current`)
    expect(request?.[1]?.method).toBe('POST')
    expect(JSON.parse(request?.[1]?.body as string)).toEqual({ organizationId: 'org-2' })
  })

  it('changes password and manages current-user sessions with bearer auth', async () => {
    const tokens = makeTokenSet()
    storeOAuthTokens(client.tokenManager, tokens)
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => mockOidcConfig })
      .mockResolvedValueOnce({ ok: true, status: 204, text: async () => '' })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify([
          {
            sessionId: 'sid-current',
            ipAddress: '127.0.0.1',
            userAgent: 'Vitest',
            deviceId: null,
            createdAt: '2026-07-07T00:00:00Z',
            lastSeenAt: '2026-07-07T01:00:00Z',
            current: true,
          },
        ]),
      })
      .mockResolvedValueOnce({ ok: true, status: 204, text: async () => '' })
      .mockResolvedValueOnce({ ok: true, status: 204, text: async () => '' })
      .mockResolvedValueOnce({ ok: true, status: 204, text: async () => '' })

    await client.changePassword({ currentPassword: 'old-pass', newPassword: 'new-pass' })
    const sessions = await client.listAccountSessions()
    await client.revokeAccountSession('sid-current')
    await client.revokeOtherAccountSessions()
    await client.logoutAccount()

    expect(sessions[0]?.current).toBe(true)
    expect(fetchMock.mock.calls[1]?.[0]).toBe(`${ISSUER}/api/v1/auth/password/change`)
    expect(fetchMock.mock.calls[1]?.[1]?.headers).toMatchObject({ Authorization: `Bearer ${tokens.access_token}` })
    expect(JSON.parse(fetchMock.mock.calls[1]?.[1]?.body as string)).toEqual({
      currentPassword: 'old-pass',
      newPassword: 'new-pass',
    })
    expect(fetchMock.mock.calls[2]?.[0]).toBe(`${ISSUER}/api/v1/auth/sessions`)
    expect(fetchMock.mock.calls[3]?.[0]).toBe(`${ISSUER}/api/v1/auth/sessions/sid-current`)
    expect(fetchMock.mock.calls[3]?.[1]?.method).toBe('DELETE')
    expect(fetchMock.mock.calls[4]?.[0]).toBe(`${ISSUER}/api/v1/auth/sessions`)
    expect(fetchMock.mock.calls[4]?.[1]?.method).toBe('DELETE')
    expect(fetchMock.mock.calls[5]?.[0]).toBe(`${ISSUER}/api/v1/auth/logout`)
    expect(fetchMock.mock.calls[5]?.[1]?.body).toBeUndefined()
  })

  it('rejects invalid permission inputs before discovery and validates both successful response bodies', async () => {
    storeOAuthTokens(client.tokenManager, makeTokenSet())
    const permission = 'orders:read'
    for (const bad of [{ permission, orgId: 'B' }, { permission, organizationId: 'A', orgId: 'B' },
      { permission: 'orders:*' }, { permission: 'read' }, { permission, organizationId: 0 }, null]) {
      await expect(client.checkAccountPermission(bad as never)).rejects.toThrow('Invalid permission')
    }
    await expect(client.getAccountPermissionSummary('')).rejects.toThrow('Invalid permission')
    expect(fetchMock).not.toHaveBeenCalled()

    fetchMock.mockResolvedValueOnce(Response.json(mockOidcConfig))
    const summary = { applicationId: 'app', organizationId: null, roles: [], permissions: [] }
    const check = { applicationId: 'app', organizationId: null, roles: [], permission, allowed: false }
    for (const bad of [{ roles: undefined }, { roles: [42] }, { applicationId: null }, { organizationId: undefined }]) {
      fetchMock.mockResolvedValueOnce(Response.json({ ...summary, ...bad }))
      await expect(client.getAccountPermissionSummary()).rejects.toThrow('malformed')
      fetchMock.mockResolvedValueOnce(Response.json({ ...check, ...bad }))
      await expect(client.checkAccountPermission({ permission })).rejects.toThrow('malformed')
    }
    for (const allowed of [undefined, 'false', null, 0]) {
      fetchMock.mockResolvedValueOnce(Response.json({ ...check, allowed }))
      await expect(client.checkAccountPermission({ permission })).rejects.toThrow('malformed')
    }
    fetchMock.mockResolvedValueOnce(Response.json(summary)).mockResolvedValueOnce(Response.json(check))
    await expect(client.getAccountPermissionSummary(null)).resolves.toEqual(summary)
    await expect(client.checkAccountPermission({ permission })).resolves.toEqual(check)
  })

  it('checks organization membership locally and remote current-user permissions', async () => {
    const tokens = makeTokenSet()
    storeOAuthTokens(client.tokenManager, tokens)
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => mockOidcConfig })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify([
          { organizationId: 'org-1', name: 'Acme', slug: 'acme', role: 'ADMIN', joinedAt: '2026-07-06T00:00:00Z', current: true },
        ]),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          applicationId: 'app-1',
          organizationId: 'org-1',
          roles: ['admin'],
          permissions: ['orders:read', 'orders:*'],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          applicationId: 'app-1',
          organizationId: 'org-1',
          permission: 'orders:write',
          allowed: true,
          roles: ['admin'],
        }),
      })

    await expect(client.hasAccountOrganizationMembership('org-1')).resolves.toBe(true)
    const summary = await client.getAccountPermissionSummary('org-1')
    const check = await client.checkAccountPermission({ permission: 'orders:write', organizationId: 'org-1' })

    expect(summary.permissions).toContain('orders:read')
    expect(check.allowed).toBe(true)
    expect(fetchMock.mock.calls[2]?.[0]).toBe(`${ISSUER}/api/v1/auth/me/permissions?organizationId=org-1`)
    expect(fetchMock.mock.calls[3]?.[0]).toBe(`${ISSUER}/api/v1/auth/me/permissions:check`)
    expect(JSON.parse(fetchMock.mock.calls[3]?.[1]?.body as string)).toEqual({
      permission: 'orders:write',
      organizationId: 'org-1',
    })
  })

  it('sends and verifies email verification tokens through public action helpers', async () => {
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => mockOidcConfig })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          message: 'If eligible, a verification email has been sent. Please wait before retrying.',
          retryAfterSeconds: 60,
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({
          message: 'Email verified',
          retryAfterSeconds: null,
        }),
      })

    const sent = await client.sendEmailVerification({ email: 'user@example.com' })
    const verified = await client.verifyEmail({ token: 'verify-token' })

    expect(sent.retryAfterSeconds).toBe(60)
    expect(verified.message).toBe('Email verified')
    expect(fetchMock.mock.calls[1]?.[0]).toBe(`${ISSUER}/api/v1/auth/email/verification/send`)
    expect(JSON.parse(fetchMock.mock.calls[1]?.[1]?.body as string)).toEqual({
      email: 'user@example.com',
      client_id: 'spa-client',
    })
    expect(fetchMock.mock.calls[2]?.[0]).toBe(`${ISSUER}/api/v1/auth/email/verification/verify`)
    expect(JSON.parse(fetchMock.mock.calls[2]?.[1]?.body as string)).toEqual({ token: 'verify-token' })
  })

  it('fails closed for authenticated account APIs without current token', async () => {
    await expect(client.getAccountProfile()).rejects.toMatchObject({
      status: 401,
      code: 'UNAUTHENTICATED',
    })
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('OAuth account request ownership', () => {
  it.each([200, 401])('drops a late current selection (%s) after rotation within the same session', async status => {
    const client = new OAuthClient(defaultConfig)
    const original = makeTokenSet()
    storeOAuthTokens(client.tokenManager, original)
    const user = makeTestUser()
    const selected = {
      organizationId: '01900000-0000-7000-8000-000000000002', name: 'Beta', slug: 'beta', role: 'MEMBER',
      joinedAt: '2026-07-06T00:00:00Z', current: true,
    }
    const context = user.authenticationContext
    Object.assign(context, { clientId: defaultConfig.clientId, organizationId: selected.organizationId,
      organizationSlug: selected.slug, organizationRole: selected.role })
    const summary = { applicationId: context.applicationId, organizationId: selected.organizationId, roles: [], permissions: [] }
    let finish!: (response: Response) => void
    const request = vi.fn().mockResolvedValueOnce(Response.json(mockOidcConfig))
      .mockImplementationOnce(() => new Promise<Response>(resolve => { finish = resolve }))
      .mockResolvedValueOnce(Response.json({ ...original, access_token: 'rotated', refresh_token: 'next' }))
      .mockResolvedValueOnce(Response.json(user)).mockResolvedValueOnce(Response.json(summary))
      .mockResolvedValueOnce(Response.json(selected))
    vi.stubGlobal('fetch', request)
    try {
      const late = expect(client.getCurrentAccountOrganization()).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
      await vi.waitFor(() => expect(finish).toBeTypeOf('function'))
      await client.refreshToken()
      finish(Response.json(null, { status }))
      await late
      expect(client.state.getUser()?.orgId).toBe(selected.organizationId)
      await expect(client.getCurrentAccountOrganization()).resolves.toEqual(selected)
      expect(request).toHaveBeenCalledTimes(6)
    } finally {
      client.dispose()
      vi.unstubAllGlobals()
    }
  })

  it.each(['profile', 'organizations', 'current', 'sessions', 'update', 'revoke', 'revoke-others', 'switch'] as const)('rejects a late %s result after same-client replacement', async operation => {
    const client = new OAuthClient(defaultConfig, { startPaused: true })
    storeOAuthTokens(client.tokenManager, makeTokenSet())
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(mockOidcConfig))))
    await client.discover()
    let finish!: (response: Response) => void
    vi.mocked(fetch).mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    const promise = operation === 'profile' ? client.getAccountProfile()
      : operation === 'organizations' ? client.listAccountOrganizations()
      : operation === 'current' ? client.getCurrentAccountOrganization()
      : operation === 'sessions' ? client.listAccountSessions()
      : operation === 'update' ? client.updateAccountProfile({ displayName: 'old' })
      : operation === 'revoke' ? client.revokeAccountSession('old')
      : operation === 'revoke-others' ? client.revokeOtherAccountSessions()
      : client.switchAccountOrganization('old')
    const rejected = expect(promise).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
    await vi.waitFor(() => expect(finish).toBeTypeOf('function'))
    // Even identical token bytes cannot make an old generation current again.
    storeOAuthTokens(client.tokenManager, makeTokenSet())
    finish(new Response(JSON.stringify({ result: 'old' })))
    await rejected
    client.dispose(); vi.unstubAllGlobals()
  })
  it.each(['success', 'error'] as const)('rejects stale discovery %s before issuing an account write', async outcome => {
    const client = new OAuthClient(defaultConfig, { startPaused: true })
    storeOAuthTokens(client.tokenManager, makeTokenSet())
    let finish!: (response: Response) => void, fail!: (error: Error) => void
    const fetchMock = vi.fn(() => new Promise<Response>((resolve, reject) => { finish = resolve; fail = reject }))
    vi.stubGlobal('fetch', fetchMock)
    const promise = client.updateAccountProfile({ displayName: 'old' })
    const rejected = expect(promise).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
    client.state.clear()
    if (outcome === 'success') finish(new Response(JSON.stringify(mockOidcConfig))); else fail(new Error('old discovery failure'))
    await rejected
    expect(fetchMock).toHaveBeenCalledTimes(1)
    client.dispose(); vi.unstubAllGlobals()
  })
  it('does not expose an obsolete transport error after logout', async () => {
    const client = new OAuthClient(defaultConfig, { startPaused: true })
    storeOAuthTokens(client.tokenManager, makeTokenSet())
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(mockOidcConfig))))
    await client.discover()
    let fail!: (error: Error) => void
    vi.mocked(fetch).mockImplementationOnce(() => new Promise((_resolve, reject) => { fail = reject }))
    const promise = client.getAccountProfile(), rejected = expect(promise).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
    await vi.waitFor(() => expect(fail).toBeTypeOf('function'))
    client.state.clear(); fail(new Error('old transport failure'))
    await rejected
    client.dispose(); vi.unstubAllGlobals()
  })
})
