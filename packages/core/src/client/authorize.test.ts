import { once } from 'node:events'
import { createServer } from 'node:http'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthorizationError, IamClient } from '../server.js'

const config = { endpoint: 'https://auth.example.com/', clientId: 'app-1', clientSecret: 'fixture-secret' }
const read = { check: 'permission:ticket:read', allowed: true, reason: 'RBAC match' }
const denied = { check: 'permission:ticket:resolve', allowed: false }
const success = { allowed: true, results: [read] }
const unavailable = {
  status: 503,
  error: 'AUTHORIZATION_UNAVAILABLE',
  message: 'private-detail',
  timestamp: '2026-12-27T12:00:00.123456789Z',
  details: { origin: 'private-detail' },
}

function json(body: unknown, status = 200, headers?: Record<string, string>) {
  return new Response(JSON.stringify(body), {
    status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  })
}

it('surfaces HTTP 421 without a second POST until the caller explicitly checks again', async () => {
  const posts: string[] = []
  const server = createServer(async (req, res) => {
    const status = posts.length === 0 ? 421 : 200
    posts.push(req.method + ' ' + req.url)
    req.resume()
    await once(req, 'end')
    res.writeHead(status, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(status === 421 ? {} : success))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  try {
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Expected a TCP listener')
    const client = new IamClient({ ...config, endpoint: 'http://127.0.0.1:' + address.port })
    const check = () => client.authorize('user', ['ticket:read'])
    await expect(check()).rejects.toMatchObject({ name: 'AuthorizationError', kind: 'http', status: 421 })
    expect(posts).toEqual(['POST /api/v1/authorize'])
    await expect(check()).resolves.toEqual(success)
    expect(posts).toEqual(['POST /api/v1/authorize', 'POST /api/v1/authorize'])
  } finally {
    const closed = once(server, 'close')
    server.close()
    server.closeAllConnections()
    await closed
  }
})

describe('IamClient.authorize', () => {
  const client = new IamClient(config)
  const request = vi.fn<typeof fetch>()
  beforeEach(() => {
    vi.stubGlobal('fetch', request.mockReset())
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('binds a partial denial and duplicates to the original order with only a user bearer', async () => {
    const keys = ['ticket:read', 'ticket:resolve', 'ticket:read']
    const checks = keys.map(permission => ({ permission }))
    const partial = { allowed: false, results: [read, denied, read] }
    request.mockResolvedValueOnce(json(partial))
    const pending = client.authorize('user-token', keys)
    keys.length = 0
    await expect(pending).resolves.toEqual(partial)
    expect(request).toHaveBeenCalledTimes(1)
    const [url, init] = request.mock.calls[0]
    expect(url).toBe('https://auth.example.com/api/v1/authorize')
    expect(init).toMatchObject({ method: 'POST', credentials: 'omit', redirect: 'manual', cache: 'no-store' })
    expect(init?.headers).toEqual({
      Authorization: 'Bearer user-token', Accept: 'application/json', 'Content-Type': 'application/json',
    })
    expect(await new Response(init?.body).json()).toEqual({ checks })
  })

  it('keeps concurrent subjects separate at 1 and 50 checks and the 128-character segment limit', async () => {
    const keys = Array.from({ length: 50 }, (_, index) => 'item-' + index + ':read')
    keys[49] = 'a'.repeat(128) + ':' + '_-09'.repeat(32)
    const results = keys.map(key => ({ check: 'permission:' + key, allowed: true }))
    request.mockResolvedValueOnce(json(success)).mockResolvedValueOnce(json({ allowed: true, results }))
    const calls = [client.authorize('first', ['ticket:read']), client.authorize('second', keys)]
    await expect(Promise.all(calls)).resolves.toEqual([success, { allowed: true, results }])
    expect(request).toHaveBeenCalledTimes(2)
    expect(request.mock.calls.map(([, init]) => new Headers(init?.headers).get('Authorization')))
      .toEqual(['Bearer first', 'Bearer second'])
    const [first, second] = await Promise.all(request.mock.calls.map(([, init]) => new Response(init?.body).json()))
    expect(first).toEqual({ checks: [{ permission: 'ticket:read' }] })
    expect(second).toEqual({ checks: keys.map(permission => ({ permission })) })
  })

  it('rejects invalid tokens, list shapes, segments, wildcards and unsafe endpoints before sending', async () => {
    for (const token of ['', ' ', 'Bearer user', 'bad\r\nvalue', 'one two']) {
      await expect(client.authorize(token, ['ticket:read'])).rejects.toThrow(TypeError)
    }
    const badKeys = [
      '', 'ticket:', ':read', 'ticket:*', '*:read', '*:*', 'Ticket:read', 'ticket:read:more', 'a:b ',
      'ticket:读', 'a'.repeat(129) + ':b', 'a:' + 'b'.repeat(129),
    ]
    for (const keys of [[], new Array<string>(1), Array<string>(51).fill('a:b'), ...badKeys.map(key => ['a:b', key])]) {
      await expect(client.authorize('user', keys)).rejects.toThrow(TypeError)
    }
    // @ts-expect-error JavaScript callers may pass null entries.
    await expect(client.authorize('user', [null])).rejects.toThrow(TypeError)
    // @ts-expect-error A single key is not a permission list.
    await expect(client.authorize('user', 'a:b')).rejects.toThrow(TypeError)
    for (const endpoint of ['invalid', 'https://user@example.com', 'https://example.com/?q', 'https://example.com/#f']) {
      await expect(new IamClient({ ...config, endpoint }).authorize('user', ['a:b'])).rejects.toThrow(TypeError)
    }
    expect(request).not.toHaveBeenCalled()
  })

  it.each([
    null, [], {}, { allowed: true, results: [] }, { allowed: false, results: [read] },
    { allowed: 'true', results: [read] }, { allowed: true, results: [read, read] },
    { allowed: true, results: [{ ...read, allowed: false }] },
    { allowed: true, results: [{ ...read, check: 'ticket:read' }] },
    { allowed: true, results: [{ ...read, allowed: 1 }] },
    { allowed: true, results: [{ ...read, reason: null }] },
    { allowed: true, results: [{ ...read, extra: 'private-detail' }] },
  ])('rejects missing, mistyped or contradictory data %#', async body => {
    request.mockResolvedValueOnce(json(body))
    await expect(client.authorize('user', ['ticket:read'])).rejects.toMatchObject({ kind: 'protocol', status: 200 })
    expect(request).toHaveBeenCalledTimes(1)
  })

  it('rejects reordered, empty, duplicate-member and unexpected successful replies', async () => {
    const batch = { allowed: false, results: [read, denied] }
    const duplicate = JSON.stringify(batch).replace('"allowed":false', '"allowed":true,"allowed":false')
    const replies = [json({ ...batch, results: [denied, read] }), new Response(''), new Response(duplicate),
      new Response(null, { status: 204 }), json(batch, 201)]
    for (const reply of replies) {
      request.mockResolvedValueOnce(reply)
      await expect(client.authorize('user', ['ticket:read', 'ticket:resolve'])).rejects.toMatchObject({
        kind: 'protocol', status: reply.status,
      })
    }
    expect(request).toHaveBeenCalledTimes(replies.length)
  })

  it.each([
    [400, 'VALIDATION_ERROR'], [401, 'UNAUTHORIZED'], [403, 'FORBIDDEN'], [404, 'NOT_FOUND'],
    [503, 'AUTHORIZATION_UNAVAILABLE'], [503, 'TOKEN_REVOCATION_UNAVAILABLE'], [503, 'SESSION_VALIDATION_UNAVAILABLE'],
  ] as const)('preserves HTTP %i and trusted code %s without replay', async (status, code) => {
    request.mockResolvedValueOnce(json({ ...unavailable, status, error: code }, status))
    const failure = await client.authorize('user', ['ticket:read']).catch((error: unknown) => error)
    expect(failure).toBeInstanceOf(AuthorizationError)
    expect(failure).toMatchObject({ kind: 'http', status, code, retryAfterSeconds: undefined })
    expect(String(failure) + JSON.stringify(failure)).not.toContain('private-detail')
    expect(request).toHaveBeenCalledTimes(1)
  })

  it('recognizes the compact session filter error only on 401', async () => {
    const body = { code: 'SESSION_REVOKED', message: 'private-detail' }
    request.mockResolvedValueOnce(json(body, 401)).mockResolvedValueOnce(json(body, 503))
    await expect(client.authorize('user', ['ticket:read'])).rejects.toMatchObject({ status: 401, code: body.code })
    await expect(client.authorize('user', ['ticket:read'])).rejects.toMatchObject({ status: 503, code: undefined })
  })

  it('discards malformed error envelopes independently of valid delay seconds', async () => {
    const patches = [
      { status: 401 }, { status: '503' }, { error: 'FORBIDDEN' }, { error: 'PRIVATE_DETAIL' },
      { message: '' }, { details: null }, { details: { value: [] } }, { timestamp: '2026-02-30T12:00:00Z' },
      { timestamp: 'invalid' }, { code: 'SESSION_REVOKED' },
    ]
    const headers = { 'Retry-After': '7' }
    const replies = patches.map(patch => json({ ...unavailable, ...patch }, 503, headers))
    const duplicate = JSON.stringify(unavailable).replace('{', '{"status":400,')
    replies.push(json(unavailable, 503, { ...headers, 'Content-Type': 'text/html' }))
    for (const text of ['', '{private-detail', duplicate]) {
      replies.push(new Response(text, { status: 503, headers: { ...headers, 'Content-Type': 'application/json' } }))
    }
    for (const reply of replies) {
      request.mockResolvedValueOnce(reply)
      const failure = await client.authorize('user', ['ticket:read']).catch((error: unknown) => error)
      expect(failure).toMatchObject({ kind: 'http', status: 503, code: undefined, retryAfterSeconds: 7 })
      expect(String(failure) + JSON.stringify(failure)).not.toContain('private-detail')
      expect(failure).not.toHaveProperty('cause')
    }
    expect(request).toHaveBeenCalledTimes(replies.length)
  })

  it('only retains bounded decimal Retry-After values and recovers on a fresh call', async () => {
    const hints = ['0', '7', '2147483647', '2147483648', '1.5', '-1', '+1', '1, 2', '1s']
    for (const [index, retry] of hints.entries()) {
      request.mockResolvedValueOnce(json(unavailable, 503, { 'Retry-After': retry }))
      await expect(client.authorize('user', ['ticket:read'])).rejects.toMatchObject({
        code: unavailable.error, retryAfterSeconds: index < 3 ? Number(retry) : undefined,
      })
    }
    request.mockResolvedValueOnce(json(success))
    await expect(client.authorize('user', ['ticket:read'])).resolves.toEqual(success)
    expect(request).toHaveBeenCalledTimes(hints.length + 1)
  })

  it('distinguishes a body timeout from a network failure and drops raw transport details', async () => {
    vi.useFakeTimers()
    request.mockImplementationOnce(async (_, init) => {
      const reply = json(success)
      vi.spyOn(reply, 'text').mockImplementation(() => new Promise<string>((_, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('private-detail', 'AbortError')))
      }))
      return reply
    }).mockRejectedValueOnce(new TypeError('private-detail'))
    const timeout = expect(client.authorize('user', ['ticket:read'])).rejects.toMatchObject({
      name: 'TimeoutError', message: 'Authorization request timed out',
    })
    await vi.advanceTimersByTimeAsync(5000)
    await timeout
    await expect(client.authorize('user', ['ticket:read'])).rejects.toMatchObject({
      name: 'TypeError', message: 'Authorization transport failed',
    })
    expect(request).toHaveBeenCalledTimes(2)
    expect(vi.getTimerCount()).toBe(0)
  })
})
