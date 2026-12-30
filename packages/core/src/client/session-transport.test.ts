import { afterEach, expect, it, vi } from 'vitest'
import { CookieSessionTransport, providerAuthorization, SessionTransportError } from './session-transport.js'
import { ServerSession, SessionLogin } from './server-session.js'
const secret = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc'
const prelogin = () => ({state:'PRELOGIN',csrfToken:secret,expiresAt:new Date(Date.now()+60000).toISOString()})
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })
it('rejects invalid current selections before reading session metadata and recovers on the next GET', async () => {
  const transport = new CookieSessionTransport({ origin: 'https://app.test' })
  const request = vi.fn().mockResolvedValueOnce(Response.json(prelogin()))
  vi.stubGlobal('fetch', request)
  await transport.request({ action: 'bootstrap' })
  const current = () => transport.request({ action: 'currentOrganization' })
  const selected = {
    organizationId: '01900000-0000-7000-8000-000000000001', name: '示例', slug: 'example', role: 'OWNER',
    joinedAt: '2024-02-29T12:30:45.123456Z', current: true,
  }
  const json = { 'Content-Type': 'application/json' }
  const cancel = vi.fn()
  for (const response of [
    new Response(new ReadableStream({ cancel }), { headers: { 'Content-Type': 'text/plain' } }),
    new Response('', { headers: json }), Response.json({}), Response.json({ ...selected, current: false }),
    Response.json({ ...selected, csrfToken: 'X'.repeat(43) }), Response.json({ ...selected, name: '   ' }),
    Response.json({ ...selected, joinedAt: '2025-02-29T12:30:45Z' }), Response.json({ ...selected, slug: null }),
    Response.json({ ...selected, role: 'SUPERUSER' }), Response.json({ ...selected, organizationId: 'other' }),
    new Response(JSON.stringify(selected).replace('{', '{"current":false,'), { headers: json }),
    new Response('null false', { headers: json }), new Response('{"private-data"', { headers: json }),
    new Response('null'), Response.json(null, { status: 202 }), new Response(null, { status: 204 }),
  ]) {
    request.mockResolvedValueOnce(response).mockResolvedValueOnce(Response.json(selected))
    await expect(current()).rejects.toMatchObject({ name: 'SessionTransportError', code: 'SESSION_RESPONSE_INVALID', status: response.status })
    await expect(current()).resolves.toEqual(selected)
  }
  expect(cancel).toHaveBeenCalledOnce()
  request.mockRejectedValueOnce(new Error('private-data')).mockResolvedValueOnce(Response.json(null))
  await expect(current()).rejects.toEqual(new SessionTransportError('SESSION_REQUEST_FAILED'))
  await expect(current()).resolves.toBeNull()
  request.mockResolvedValueOnce(new Response(null, { status: 204 }))
  await transport.request({ action: 'revokeOtherSessions' })
  expect(request.mock.calls.at(-1)?.[1]).toMatchObject({ method: 'DELETE', headers: { 'X-CSRF-Token': secret } })
  for (const [url, init] of request.mock.calls.slice(1, -1)) {
    expect(url).toBe('https://app.test/console/api/api/v1/auth/me/organizations/current')
    expect(init).toMatchObject({ method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
  }
})

it.each([
  [403, 'CONSOLE_REQUEST_BINDING_REJECTED'], [409, 'CONSOLE_SESSION_CHANGED'],
  [502, 'CONSOLE_BUSINESS_UNAVAILABLE'], [502, 'CONSOLE_UPSTREAM_REDIRECT_REJECTED'],
  [502, 'CONSOLE_RESPONSE_TOO_LARGE'], [502, 'CONSOLE_BUSINESS_INTERRUPTED'],
  [502, 'IAM_CONSOLE_INVALID_RESPONSE'], [503, 'CONSOLE_BUSINESS_UNAVAILABLE'], [404, 'NOT_FOUND'],
] as const)('preserves the public current organization error %i %s and isolates private data', async (status, code) => {
  const transport = new CookieSessionTransport({ origin: 'https://app.test' })
  const current = () => transport.request({ action: 'currentOrganization' })
  const body = status === 503 ? { status, error: code, message: 'private-data' } : { error: code }
  const request = vi.fn()
    .mockResolvedValueOnce(Response.json(body, { status, headers: { 'Retry-After': '7' } }))
    .mockResolvedValueOnce(Response.json({ error: code + '_PRIVATE', message: 'private-data' }, { status }))
    .mockResolvedValueOnce(Response.json(null))
  vi.stubGlobal('fetch', request)
  await expect(current()).rejects.toMatchObject({ name: 'SessionTransportError', status, code, message: code, retryAfterSeconds: 7 })
  await expect(current()).rejects.toMatchObject({ status, code: 'SESSION_REQUEST_FAILED', message: 'SESSION_REQUEST_FAILED' })
  await expect(current()).resolves.toBeNull()
  expect(request).toHaveBeenCalledTimes(3)
})

it('bounds same-origin Cookie/CSRF and finite requests without bearer/redirect fallback', async () => {
  const fetch = vi.fn(async () => new Response(JSON.stringify(prelogin())))
  vi.stubGlobal('fetch', fetch)
  const transport = new CookieSessionTransport({origin:'https://app.test'})
  await expect(transport.request({action:'login'})).rejects.toMatchObject({code:'SESSION_CSRF_REQUIRED'})
  await transport.request({action:'bootstrap'})
  await transport.request({action:'authorize',body:providerAuthorization('provider',{registrationAccessCode:'gate'})})
  const [url, init] = fetch.mock.calls[1] as unknown as [string,RequestInit]
  expect(url).toBe('https://app.test/console/session/login/authorize')
  expect(init).toMatchObject({credentials:'same-origin',redirect:'error',cache:'no-store'})
  expect(new Headers(init.headers).get('X-CSRF-Token')).toBe(secret)
  expect(new Headers(init.headers).has('Authorization')).toBe(false)
  expect(JSON.parse(String(init.body))).toEqual({providerId:'provider',registrationAccessCode:'gate'})
  await expect(transport.request({action:'identityGet',ref:'../proxy'})).rejects.toMatchObject({code:'SESSION_REF_INVALID'})
  await expect(transport.request({action:'arbitrary',url:'https://evil.test'} as never)).rejects.toMatchObject({code:'UNSUPPORTED_OPERATION'})
  vi.stubGlobal('location', {origin:'https://other.test'})
  expect(() => new CookieSessionTransport({origin:'https://app.test'})).toThrow('SESSION_ORIGIN_INVALID')
})
it('rejects mixed, empty, oversized registration proofs before transport', () => {
  expect(providerAuthorization('p',{registrationGrantToken:'t'})).toEqual({providerId:'p',registrationGrantToken:'t'})
  for(const proof of [{registrationGrantToken:'t',registrationAccessCode:'c'},{registrationAccessCode:' '},{registrationGrantToken:'x'.repeat(2049)},{registrationAccessCode:'x'.repeat(129)},{token:'no'}])
    expect(()=>providerAuthorization('p',proof as never)).toThrow('REGISTRATION_GRANT_INVALID')
})
it('rejects private session material and late restore after local owner invalidation', async () => {
  let finish!:(value:unknown)=>void
  const session = new ServerSession({request:()=>new Promise(resolve=>{finish=resolve})})
  const pending=session.restore(),rejected=expect(pending).rejects.toMatchObject({code:'SESSION_INVALIDATED'})
  session.clear();finish(prelogin());await rejected
  expect(session.getSnapshot()).toBeNull()
  const unsafe=new ServerSession({request:async()=>({...prelogin(),access_token:'forbidden'})})
  await expect(unsafe.restore()).rejects.toMatchObject({code:'SESSION_RESPONSE_INVALID'})
  expect(unsafe.getUser()).toBeNull();unsafe.dispose();session.dispose()
})
it('preserves CSRF/server errors and invalidates a late write on logout', async () => {
  let status = 403
  let finish!: (response: Response) => void
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith('/bootstrap')) return new Response(JSON.stringify(prelogin()))
    if (url.endsWith('/logout')) return new Response(null, { status: 204 })
    if (status) return new Response(JSON.stringify({ error: status === 403 ? 'CSRF_INVALID' : 'SERVER_FAILURE' }), { status })
    return new Promise<Response>(resolve => { finish = resolve })
  }))
  const transport = new CookieSessionTransport({ origin: 'https://app.test' })
  await transport.request({ action: 'bootstrap' })
  await expect(transport.request({ action: 'login' })).rejects.toMatchObject({ code: 'CSRF_INVALID', status: 403 })
  status = 500
  await expect(transport.request({ action: 'login' })).rejects.toMatchObject({ code: 'SERVER_FAILURE', status: 500 })
  status = 0
  const late = transport.request({ action: 'login' })
  const rejected = expect(late).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  await transport.request({ action: 'logout' })
  finish(new Response(JSON.stringify(prelogin())))
  await rejected
  await expect(transport.request({ action: 'login' })).rejects.toMatchObject({ code: 'SESSION_CSRF_REQUIRED' })
})

it('posts only the delivered Cookie magic DTO and rejects mixed/replayed proof shapes', async () => {
  const calls: unknown[] = []
  const callbackUri = 'https://app.test/console/session/callback'
  const session = new ServerSession({ request: async input => { calls.push(input); return { ...prelogin(), state: input.action === 'magic' ? 'MFA_REQUIRED' : 'AUTHENTICATING', nextAction: input.action === 'magic' ? 'mfa' : 'authenticate' } } }, undefined, callbackUri)
  await session.restore()
  const flow = new SessionLogin(session)
  const fragment = new URLSearchParams({ kind: 'AUTH_PROOF', method: 'EMAIL_MAGIC_LINK', auth_transaction_id: '00000000-0000-4000-8000-000000000001', state: 'fixture-state', proof: 'fixture-proof' })
  const url = callbackUri + '#' + fragment
  await expect(flow.authenticateMagicLink(url + '&proof=extra', { kind: 'EMAIL', value: 'member@example.invalid' })).rejects.toMatchObject({ code: 'AUTH_MAGIC_CALLBACK_INVALID' })
  expect(calls).toHaveLength(1)
  for (const unexpected of ['https://other.test/console/session/callback', 'https://app.test/other/callback']) {
    await expect(flow.authenticateMagicLink(unexpected + '#' + fragment, { kind: 'EMAIL', value: 'member@example.invalid' })).rejects.toMatchObject({ code: 'AUTH_MAGIC_CALLBACK_INVALID' })
    expect(calls).toHaveLength(1)
  }
  await expect(flow.authenticateMagicLink(url, { kind: 'EMAIL', value: 'member@example.invalid' })).resolves.toMatchObject({ state: 'MFA_REQUIRED' })
  expect(calls[1]).toEqual({ action: 'magic', body: { transactionId: '00000000-0000-4000-8000-000000000001', state: 'fixture-state', proof: 'fixture-proof' } })
  expect(JSON.stringify(calls)).not.toMatch(/identifier|password|controlSecret|codeVerifier/)
  await expect(flow.authenticateMagicLink(url, { kind: 'EMAIL', value: 'member@example.invalid' })).rejects.toMatchObject({ code: 'AUTH_MAGIC_CALLBACK_INVALID' })
  expect(calls).toHaveLength(2)
  session.dispose()
})
it('preserves the exact BFF 429 retry deadline without inventing a cooldown', async () => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => url.endsWith('/bootstrap') ? new Response(JSON.stringify(prelogin())) : new Response(JSON.stringify({ error: 'RATE_LIMITED' }), { status: 429, headers: { 'Retry-After': '17' } })))
  const transport = new CookieSessionTransport({ origin: 'https://app.test' })
  await transport.request({ action: 'bootstrap' })
  await expect(transport.request({ action: 'challenge', body: { method: 'EMAIL_OTP', identifier: { kind: 'EMAIL', value: 'member@example.invalid' } } })).rejects.toMatchObject({ code: 'RATE_LIMITED', status: 429, retryAfterSeconds: 17 })
})
