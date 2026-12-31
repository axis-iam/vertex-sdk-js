import { afterEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'

import {
  PermissionManifestClient,
  PermissionManifestError,
  preparePermissionManifest,
  runPermissionManifestStartup,
} from './permission-manifest.js'

const nullManifest = {
  manifestId: 'orders-api',
  revision: 'git:abc123',
  permissions: [{ resource: 'posts', action: 'read', name: 'Read posts', description: null }],
}

function ticket(fields: Record<string, unknown> = {}) {
  return Response.json({ access_token: 'safe', token_type: 'Bearer', expires_in: 60, scope: 'permissions:sync', ...fields })
}

const sharedFixture = JSON.parse(readFileSync(new URL('../../../../testdata/permission-manifest-vectors.json', import.meta.url), 'utf8')) as {
  vectors: Array<{ name: string, permissions: typeof nullManifest.permissions, fingerprint: string }>
  localReject: string[]
  responseReject: string[]
  retry: { statuses: number[], terminalStatuses: number[], validRetryAfterSeconds: number[], invalidRetryAfter: string[] }
}

describe('permission manifest synchronization', () => {
  it('consumes the complete shared vector matrix', async () => {
    for (const vector of sharedFixture.vectors) {
      const prepared = await preparePermissionManifest({ ...nullManifest, permissions: vector.permissions }, 'validate')
      expect(prepared.fingerprint, vector.name).toBe(vector.fingerprint)
    }
    for (const name of sharedFixture.localReject) {
      let permissions: typeof nullManifest.permissions
      switch (name) {
        case 'duplicate-resource-action-key': permissions = [nullManifest.permissions[0]!, nullManifest.permissions[0]!]; break
        case 'non-nfc-string': permissions = [{ ...nullManifest.permissions[0]!, name: 'Cafe\u0301' }]; break
        case 'malformed-or-wildcard-key': permissions = [{ ...nullManifest.permissions[0]!, resource: '*' }]; break
        case 'name-over-128-utf16-units': permissions = [{ ...nullManifest.permissions[0]!, name: 'x'.repeat(129) }]; break
        case 'description-over-512-utf16-units': permissions = [{ ...nullManifest.permissions[0]!, description: 'x'.repeat(513) }]; break
        default: throw new Error(`unknown shared localReject vector ${name}`)
      }
      await expect(preparePermissionManifest({ ...nullManifest, permissions }, 'validate'), name).rejects.toThrow()
    }
  })

  it('shares three attempts across issuer and Portal and redacts invalid token bodies', async () => {
    const observations: unknown[] = []
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response('{}', { status: 503 }))
      .mockResolvedValueOnce(new Response('{}', { status: 503 }))
      .mockResolvedValueOnce(ticket({ access_token: 'sensitive-bearer', scope: 'wrong' }))
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret', maxRetryDelayMs: 1, observer: event => observations.push(event) })
    const error = await client.validate(nullManifest).catch((value: unknown) => value) as PermissionManifestError
    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(error.code).toBe('INVALID_TOKEN_SCOPE')
    expect(JSON.stringify(error)).not.toContain('sensitive-bearer')
    expect(observations).toEqual([expect.objectContaining({ mode: 'validate', outcome: 'ERROR', status: 200 })])
    expect(JSON.stringify(observations)).not.toContain('sensitive-bearer')
    vi.unstubAllGlobals()
  })

  it('uses one three-attempt budget across issuer and Portal', async () => {
    const unavailable = JSON.stringify({ status: 503, error: 'UNAVAILABLE', message: 'down', timestamp: '2026-07-17T00:00:00Z' })
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(unavailable, { status: 503 }))
      .mockResolvedValueOnce(ticket())
      .mockResolvedValueOnce(new Response(unavailable, { status: 503 }))
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret', maxRetryDelayMs: 1 })
    await expect(client.validate(nullManifest)).rejects.toMatchObject({ status: 503, code: 'UNAVAILABLE' })
    expect(fetchMock).toHaveBeenCalledTimes(3)
    vi.unstubAllGlobals()
  })

  it('uses one stable code for malformed error and result responses', () => {
    expect(PermissionManifestError.fromResponse(400, [], null).code).toBe('INVALID_ERROR_RESPONSE')
  })

  it('rejects a success response missing required fields', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ticket())
      .mockResolvedValueOnce(new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    const error = await client.validate(nullManifest).catch((value: unknown) => value) as PermissionManifestError
    expect(error.code).toBe('INVALID_MANIFEST_RESPONSE')
    expect(fetchMock.mock.calls[1]?.[0]).toBe('https://portal.test/open/v1/permission-manifests:sync')
    vi.unstubAllGlobals()
  })

  it('returns the stable typed error when only counts is missing', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ticket())
      .mockImplementationOnce(async (_url: string, init: RequestInit) => {
        const request = await new Response(init.body).json() as Record<string, unknown>
        return Promise.resolve(new Response(JSON.stringify({ mode: request.mode, manifestId: request.manifestId, revision: request.revision, fingerprint: request.fingerprint, applied: false, results: [{ key: 'posts:read', operation: 'UNCHANGED', reason: 'DECLARATION_ACCEPTED' }], drift: [] }), { status: 200 }))
      })
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    await expect(client.validate(nullManifest)).rejects.toMatchObject({ code: 'INVALID_MANIFEST_RESPONSE' })
    vi.unstubAllGlobals()
  })

  it.each([
    'mode', 'manifestId', 'revision', 'fingerprint', 'applied', 'results', 'drift', 'counts',
    'counts.created', 'counts.updated', 'counts.unchanged', 'counts.resurrected', 'counts.conflict', 'counts.drift',
    'item.key', 'item.operation', 'item.reason', 'drift.key', 'drift.kind', 'drift.source',
  ])('maps missing required response field %s to INVALID_MANIFEST_RESPONSE', async (missing) => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ticket())
      .mockImplementationOnce(async (_url: string, init: RequestInit) => {
        const request = await new Response(init.body).json() as Record<string, unknown>
        const counts: Record<string, unknown> = { created: 0, updated: 0, unchanged: 1, resurrected: 0, conflict: 0, drift: 0 }
        const result: Record<string, unknown> = { mode: request.mode, manifestId: request.manifestId, revision: request.revision, fingerprint: request.fingerprint, applied: false, results: [{ key: 'posts:read', operation: 'UNCHANGED', reason: 'DECLARATION_ACCEPTED' }], drift: [], counts }
        if (missing.startsWith('counts.')) delete counts[missing.slice('counts.'.length)]
        else if (missing.startsWith('item.')) {
          const item: Record<string, unknown> = { key: 'posts:read', operation: 'UNCHANGED', reason: 'DECLARATION_ACCEPTED' }
          delete item[missing.slice('item.'.length)]
          result.results = [item]
        } else if (missing.startsWith('drift.')) {
          const drift: Record<string, unknown> = { key: 'users:read', kind: 'ABSENT_DECLARATION', source: 'CODE' }
          delete drift[missing.slice('drift.'.length)]
          result.drift = [drift]
          counts.drift = 1
        } else delete result[missing]
        return Promise.resolve(new Response(JSON.stringify(result), { status: 200 }))
      })
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    await expect(client.validate(nullManifest)).rejects.toMatchObject({ code: 'INVALID_MANIFEST_RESPONSE' })
    vi.unstubAllGlobals()
  })

  it('never retains malformed token JSON or issuer descriptions', async () => {
    const malformedFetch = vi.fn().mockResolvedValue(new Response('{"access_token":"sensitive-bearer"', { status: 200 }))
    vi.stubGlobal('fetch', malformedFetch)
    const malformedClient = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret', maxRetries: 0 })
    const malformed = await malformedClient.validate(nullManifest).catch((value: unknown) => value) as PermissionManifestError
    expect(malformed).toMatchObject({ code: 'INVALID_JSON_RESPONSE', details: undefined })
    expect(JSON.stringify(malformed)).not.toContain('sensitive-bearer')

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'invalid_client', error_description: 'secret diagnostic' }), { status: 400 })))
    const protocolClient = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret', maxRetries: 0 })
    const protocol = await protocolClient.validate(nullManifest).catch((value: unknown) => value) as PermissionManifestError
    expect(protocol).toMatchObject({ code: 'invalid_client', message: 'Permission manifest machine token request failed', details: undefined })
    expect(JSON.stringify(protocol)).not.toContain('secret diagnostic')
    vi.unstubAllGlobals()
  })

  it.each(sharedFixture.responseReject)('rejects shared response vector %s', async (name) => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ticket())
      .mockImplementationOnce(async (_url: string, init: RequestInit) => {
        if (name === 'malformed-json') return Promise.resolve(new Response('{', { status: 200 }))
        if (name === 'missing-required-field') return Promise.resolve(new Response('{}', { status: 200 }))
        const request = await new Response(init.body).json() as Record<string, unknown>
        const result = { mode: request.mode, manifestId: request.manifestId, revision: request.revision, fingerprint: request.fingerprint, applied: false, results: [{ key: 'posts:read', operation: 'UNCHANGED', reason: 'DECLARATION_ACCEPTED' }], drift: [], counts: { created: 0, updated: 0, unchanged: 1, resurrected: 0, conflict: 0, drift: 0 } }
        if (name === 'unknown-result-enum') result.results[0].operation = 'UNKNOWN'
        if (name === 'wrong-counts') result.counts.created = 1
        if (name === 'duplicate-json-member-where-supported') return Promise.resolve(new Response(JSON.stringify(result).replace('{"mode":"validate"', '{"mode":"validate","mode":"invalid"'), { status: 200 }))
        if (!['unknown-result-enum', 'wrong-counts'].includes(name)) throw new Error(`unknown shared responseReject vector ${name}`)
        return Promise.resolve(new Response(JSON.stringify(result), { status: 200 }))
      })
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    await expect(client.validate(nullManifest)).rejects.toMatchObject({ code: name === 'malformed-json' ? 'INVALID_JSON_RESPONSE' : 'INVALID_MANIFEST_RESPONSE' })
    vi.unstubAllGlobals()
  })
  it('matches the backend frozen JCS null vector', async () => {
    const prepared = await preparePermissionManifest(nullManifest, 'validate')
    expect(prepared.fingerprint).toBe('bd2036720114f62abecb2850b61c165763a9cf1ee3736eab2bd59b9646aae9b5')
    expect(prepared.permissions[0]?.description).toBeNull()
  })

  it('sorts structured declarations and rejects duplicate and non-NFC input', async () => {
    const prepared = await preparePermissionManifest({
      manifestId: 'orders-api', revision: '1', permissions: [
        { resource: 'users', action: 'read', name: 'Read users', description: null },
        { resource: 'orders_', action: 'write', name: 'Write underscored orders', description: null },
        { resource: 'orders-', action: 'write', name: 'Write dashed orders', description: null },
        { resource: 'orders', action: 'write', name: 'Café', description: 'café/日' },
      ],
    }, 'upsert')
    expect(prepared.permissions.map((item) => `${item.resource}:${item.action}`)).toEqual([
      'orders-:write', 'orders:write', 'orders_:write', 'users:read',
    ])
    await expect(preparePermissionManifest({ ...nullManifest, permissions: [nullManifest.permissions[0]!, nullManifest.permissions[0]!] }, 'validate')).rejects.toThrow('duplicate')
    await expect(preparePermissionManifest({ ...nullManifest, permissions: [{ ...nullManifest.permissions[0]!, name: 'Cafe\u0301' }] }, 'validate')).rejects.toThrow('NFC')
    await expect(preparePermissionManifest({ ...nullManifest, permissions: [{ ...nullManifest.permissions[0]!, resource: '*' }] }, 'validate')).rejects.toThrow('key')
    await expect(preparePermissionManifest({ ...nullManifest, permissions: [{ ...nullManifest.permissions[0]!, name: 'x'.repeat(129) }] }, 'validate')).rejects.toThrow('name')
    await expect(preparePermissionManifest({ ...nullManifest, permissions: [{ ...nullManifest.permissions[0]!, description: 'x'.repeat(513) }] }, 'validate')).rejects.toThrow('description')
  })

  it('defaults startup to disabled with zero network work', async () => {
    const client = { validate: vi.fn(), upsert: vi.fn() } as unknown as PermissionManifestClient
    await expect(runPermissionManifestStartup(client, nullManifest)).resolves.toEqual({ networkAttempted: false, continued: false, result: null })
    expect(client.validate).not.toHaveBeenCalled()
    expect(client.upsert).not.toHaveBeenCalled()
  })

  it('requires an explicit development failure policy', async () => {
    const client = { validate: vi.fn(), upsert: vi.fn() } as unknown as PermissionManifestClient
    await expect(runPermissionManifestStartup(client, nullManifest, { mode: 'DEVELOPMENT_STARTUP' })).rejects.toThrow('failurePolicy')
  })

  it('maps typed errors and accepts only bounded numeric Retry-After', () => {
    const valid = PermissionManifestError.fromResponse(429, { status: 429, error: 'RATE_LIMITED', message: 'limited', timestamp: '2026-07-16T00:00:00Z', correlationId: 'c' }, '12')
    expect(valid.retryAfterSeconds).toBe(12)
    const invalid = PermissionManifestError.fromResponse(503, { status: 503, error: 'UNAVAILABLE', message: 'down', timestamp: '2026-07-16T00:00:00Z', correlationId: 'c' }, 'Wed, 21 Oct 2015 07:28:00 GMT')
    expect(invalid.retryAfterSeconds).toBeUndefined()
    for (const seconds of sharedFixture.retry.validRetryAfterSeconds) expect(PermissionManifestError.fromResponse(429, { status: 429, error: 'RATE_LIMITED', message: 'limited', timestamp: '2026-07-16T00:00:00Z' }, String(seconds)).retryAfterSeconds).toBe(seconds)
    for (const value of sharedFixture.retry.invalidRetryAfter) expect(PermissionManifestError.fromResponse(429, { status: 429, error: 'RATE_LIMITED', message: 'limited', timestamp: '2026-07-16T00:00:00Z' }, value).retryAfterSeconds).toBeUndefined()
  })

  it.each(sharedFixture.retry.statuses)('retries shared retry status %s', async (status) => {
    let calls = 0
    vi.stubGlobal('fetch', vi.fn(async (_url: string, init: RequestInit) => {
      calls += 1
      if (calls === 1) return Promise.resolve(ticket())
      if (calls === 2) return Promise.resolve(new Response('{}', { status }))
      const request = await new Response(init.body).json() as Record<string, unknown>
      return Promise.resolve(new Response(JSON.stringify({ mode: request.mode, manifestId: request.manifestId, revision: request.revision, fingerprint: request.fingerprint, applied: false, results: [], drift: [], counts: { created: 0, updated: 0, unchanged: 0, resurrected: 0, conflict: 0, drift: 0 } }), { status: 200 }))
    }))
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret', maxRetryDelayMs: 1 })
    await expect(client.validate({ ...nullManifest, permissions: [] })).resolves.toMatchObject({ mode: 'validate' })
    expect(calls).toBe(3)
    vi.unstubAllGlobals()
  })

  it.each(sharedFixture.retry.terminalStatuses)('does not retry shared terminal status %s', async (status) => {
    const body = { status, error: 'TERMINAL', message: 'terminal', timestamp: '2026-07-17T00:00:00Z' }
    const fetchMock = vi.fn().mockResolvedValueOnce(ticket()).mockResolvedValueOnce(new Response(JSON.stringify(body), { status }))
    vi.stubGlobal('fetch', fetchMock)
    const client = new PermissionManifestClient({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test', clientId: 'id', clientSecret: 'secret' })
    await expect(client.validate(nullManifest)).rejects.toMatchObject({ status })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    vi.unstubAllGlobals()
  })
})

describe('permission manifest command boundaries', () => {
  const config = {
    issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test',
    clientId: 'id', clientSecret: 'secret', maxRetries: 0,
  }
  const key = 'posts:read'
  const item = { key, operation: 'UNCHANGED', reason: 'DECLARATION_ACCEPTED' }

  function reply(results = [item], drift: { key: string; kind: string; source: string }[] = []) {
    return async (_url: string, init: RequestInit) => {
      const { mode, manifestId, revision, fingerprint } = await new Response(init.body).json()
      const conflict = results.filter(row => row.operation === 'CONFLICT').length
      const counts = { created: 0, updated: 0, unchanged: results.length - conflict, resurrected: 0, conflict, drift: drift.length }
      return Response.json({ mode, manifestId, revision, fingerprint, applied: mode === 'upsert', results, drift, counts })
    }
  }

  afterEach(() => vi.unstubAllGlobals())

  it.each([[], [{ ...item, key: 'other:read' }], [item, { ...item, key: 'z:read' }]].map(results => ({ results })))(
    'rejects a self-consistent result with different keys $results', async ({ results }) => {
      const fetch = vi.fn().mockResolvedValueOnce(ticket()).mockImplementationOnce(reply(results))
      vi.stubGlobal('fetch', fetch)
      await expect(new PermissionManifestClient(config).validate(nullManifest)).rejects.toMatchObject({ code: 'INVALID_MANIFEST_RESPONSE' })
      expect(fetch).toHaveBeenCalledTimes(2)
    })

  const collision = { key, operation: 'CONFLICT', reason: 'CODE_PROVENANCE_MISSING' }
  const matching = { key, kind: collision.reason, source: 'CODE' }
  const absent = { key: 'users:read', kind: 'ABSENT_DECLARATION', source: 'CODE' }

  it.each([
    { name: 'applied conflict', row: collision, drift: [matching], write: true },
    { name: 'missing drift', row: collision, drift: [] },
    { name: 'wrong key', row: collision, drift: [{ ...matching, key: absent.key }] },
    { name: 'wrong reason', row: collision, drift: [{ ...matching, kind: 'CODE_OWNER_COLLISION' }] },
    { name: 'wrong source', row: collision, drift: [{ ...matching, source: 'MANUAL' }] },
    { name: 'accepted conflict', row: { ...collision, reason: item.reason }, drift: [matching] },
    { name: 'unchanged collision', row: { ...item, reason: collision.reason }, drift: [] },
    { name: 'declared absence', row: item, drift: [{ ...absent, key }] },
    { name: 'manual absence', row: item, drift: [{ ...absent, source: 'MANUAL' }] },
    { name: 'unmatched collision', row: item, drift: [{ ...matching, key: absent.key }] },
  ])('rejects $name despite matching counts and recovers on explicit retry', async scenario => {
    const observer = vi.fn()
    const fetch = vi.fn().mockResolvedValueOnce(ticket()).mockImplementationOnce(reply([scenario.row], scenario.drift)).mockImplementation(reply())
    vi.stubGlobal('fetch', fetch)
    const client = new PermissionManifestClient({ ...config, maxRetries: 2, observer })
    const run = () => 'write' in scenario ? client.upsert(nullManifest, 'manifest-key') : client.validate(nullManifest)
    await expect(run()).rejects.toMatchObject({ code: 'INVALID_MANIFEST_RESPONSE' })
    expect(observer).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ outcome: 'ERROR' }))
    expect(fetch).toHaveBeenCalledTimes(2)
    await expect(run()).resolves.toMatchObject({ results: [item] })
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it.each([
    ['CODE_PROVENANCE_MISSING', 'CODE'], ['CODE_OWNER_COLLISION', 'CODE'], ['MANUAL_COLLISION', 'MANUAL'],
  ])('retains %s and independent drift despite a throwing observer', async (kind, source) => {
    const results = [{ key, operation: 'CONFLICT', reason: kind }]
    const drift = [{ key, kind, source }, absent]
    const observer = vi.fn(() => { throw new Error('observer failed') })
    const fetch = vi.fn().mockResolvedValueOnce(ticket()).mockImplementationOnce(reply(results, drift))
    vi.stubGlobal('fetch', fetch)
    await expect(new PermissionManifestClient({ ...config, observer }).validate(nullManifest)).resolves.toMatchObject({ results, drift })
    expect(observer).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ mode: 'validate', outcome: 'SUCCESS', status: 200 }))
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('allows only independent CODE absences for an empty declaration set', async () => {
    const empty = { ...nullManifest, permissions: [] }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(ticket())
      .mockImplementationOnce(reply([], [matching])).mockImplementationOnce(reply([], [absent])))
    const client = new PermissionManifestClient(config)
    await expect(client.validate(empty)).rejects.toMatchObject({ code: 'INVALID_MANIFEST_RESPONSE' })
    await expect(client.upsert(empty, 'empty-key')).resolves.toMatchObject({ applied: true, results: [], drift: [absent] })
  })

  const development = { mode: 'DEVELOPMENT_STARTUP', failurePolicy: 'CONTINUE', idempotencyKey: 'continue-key' } as const

  it('counts only sends per startup when overlapping cancellations have the same cause', async () => {
    const observer = vi.fn()
    const onContinueError = vi.fn()
    const client = new PermissionManifestClient({ ...config, observer })
    const controller = new AbortController()
    const reason = new Error('cancelled')
    const fetch = vi.fn().mockImplementationOnce(() => new Promise<Response>(() => {}))
      .mockResolvedValueOnce(ticket()).mockImplementation(reply())
    vi.stubGlobal('fetch', fetch)
    const start = (signal?: AbortSignal) => runPermissionManifestStartup(client, nullManifest, { ...development, onContinueError, signal })
    const sent = start(controller.signal)
    await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(1))
    await expect(start(AbortSignal.abort(reason))).resolves.toMatchObject({ networkAttempted: false, continued: true })
    controller.abort(reason)
    await expect(sent).resolves.toMatchObject({ networkAttempted: true, continued: true })
    await expect(start()).resolves.toMatchObject({ networkAttempted: true, continued: false })
    await expect(start(AbortSignal.abort(reason))).resolves.toMatchObject({ networkAttempted: false, continued: true })
    expect(fetch).toHaveBeenCalledTimes(3)
    expect(observer).toHaveBeenCalledTimes(4)
    expect(onContinueError).toHaveBeenCalledTimes(3)
  })

  it('distinguishes local rejection from a synchronous fetch error before any HTTP receipt', async () => {
    const fetch = vi.fn(() => { throw new TypeError('transport') })
    vi.stubGlobal('fetch', fetch)
    const client = new PermissionManifestClient(config)
    const onContinueError = vi.fn()
    const options = { ...development, onContinueError }
    await expect(runPermissionManifestStartup(client, nullManifest, development)).rejects.toThrow('onContinueError')
    const local = { networkAttempted: false, continued: true, result: null }
    await expect(runPermissionManifestStartup(client, { ...nullManifest, manifestId: '' }, options)).resolves.toEqual(local)
    await expect(runPermissionManifestStartup(client, nullManifest, { ...options, idempotencyKey: 'x' })).resolves.toEqual(local)
    expect(fetch).not.toHaveBeenCalled()
    await expect(runPermissionManifestStartup(client, nullManifest, options)).resolves.toEqual({ ...local, networkAttempted: true })
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(onContinueError).toHaveBeenCalledTimes(3)
  })

  it.each([
    ['CODE_PROVENANCE_MISSING', 'CODE_PROVENANCE_MISSING'], ['IDEMPOTENCY_KEY_REUSED', 'IDEMPOTENCY_KEY_REUSED'],
    ['private diagnostic', 'INVALID_ERROR_RESPONSE'], ['PRIVATE_MARKER', 'INVALID_ERROR_RESPONSE'],
  ])('redacts the CONTINUE event for %s while preserving the original FAIL_FAST error', async (error, code) => {
    const onContinueError = vi.fn()
    const denied = () => Response.json({ status: 409, error, message: 'private', timestamp: '2026-12-30T23:00:00Z' }, { status: 409 })
    const fetch = vi.fn().mockResolvedValueOnce(ticket()).mockImplementationOnce(denied).mockImplementationOnce(denied).mockImplementation(reply())
    vi.stubGlobal('fetch', fetch)
    const client = new PermissionManifestClient(config)
    const options = { ...development, onContinueError }
    await expect(runPermissionManifestStartup(client, nullManifest, options)).resolves.toEqual({ networkAttempted: true, continued: true, result: null })
    await expect(runPermissionManifestStartup(client, nullManifest, { ...options, failurePolicy: 'FAIL_FAST' })).rejects.toMatchObject({ status: 409, code: error })
    await expect(runPermissionManifestStartup(client, nullManifest, options)).resolves.toMatchObject({ continued: false, result: { applied: true } })
    expect(onContinueError).toHaveBeenCalledExactlyOnceWith({ mode: development.mode, outcome: 'CONTINUED', status: 409, code })
    expect(fetch).toHaveBeenCalledTimes(4)
  })

  it.each(['error', 'error_uri', 'error_description'])('rejects even a null %s on issuance and recovers with a new ticket', async field => {
    const invalid = ticket({ [field]: null })
    invalid.headers.set('Retry-After', '12')
    const fetch = vi.fn().mockResolvedValueOnce(invalid).mockResolvedValueOnce(ticket({ extension: true })).mockImplementation(reply())
    vi.stubGlobal('fetch', fetch)
    const client = new PermissionManifestClient(config)
    await expect(client.validate(nullManifest)).rejects.toMatchObject({ code: 'INVALID_TOKEN_RESPONSE', status: 200, retryAfterSeconds: 12, details: undefined })
    expect(fetch).toHaveBeenCalledTimes(1)
    await expect(client.validate(nullManifest)).resolves.toMatchObject({ results: [item] })
    expect(fetch.mock.calls.map(call => call[0])).toEqual(['https://issuer.test/oauth2/token', 'https://issuer.test/oauth2/token', 'https://portal.test/open/v1/permission-manifests:sync'])
  })

  it('aborts a stalled submission body and isolates a rejected notification', async () => {
    const observer = vi.fn().mockRejectedValue(new Error('observer failed'))
    const fetch = vi.fn().mockResolvedValueOnce(ticket()).mockResolvedValueOnce(new Response(new ReadableStream()))
    vi.stubGlobal('fetch', fetch)
    const client = new PermissionManifestClient({ ...config, timeoutMs: 100, observer })
    await expect(client.upsert(nullManifest, 'deadline-key')).rejects.toMatchObject({ code: 'COMMAND_TIMEOUT', status: 0 })
    expect(fetch).toHaveBeenCalledTimes(2)
    expect(fetch.mock.calls[1][1].signal.aborted).toBe(true)
    expect(observer).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ mode: 'upsert', outcome: 'ERROR', status: 0 }))
  })

  it('preserves the caller cancellation when an observer throws and never reuses a cancelled issuance', async () => {
    const controller = new AbortController()
    const reason = new Error('stop')
    const observer = vi.fn(() => { throw new Error('observer failed') })
    const fetch = vi.fn().mockImplementationOnce(() => {
      controller.abort(reason)
      return ticket()
    }).mockResolvedValueOnce(ticket()).mockImplementation(reply())
    vi.stubGlobal('fetch', fetch)
    const client = new PermissionManifestClient({ ...config, observer })
    await expect(client.validate(nullManifest, { signal: controller.signal })).rejects.toBe(reason)
    expect(observer).toHaveBeenCalledTimes(1)
    await expect(client.validate(nullManifest)).resolves.toMatchObject({ results: [item] })
    expect(fetch.mock.calls[1][0]).toBe('https://issuer.test/oauth2/token')
  })
})

describe.skipIf(process.env.IAM_PERMISSION_MANIFEST_E2E !== '1')('permission manifest live E2E', () => {
  it('runs exact-scope sync, replay, authorization negatives, and stored-state validation', async () => {
    const config = {
      issuerEndpoint: requireEnv('IAM_MANIFEST_ISSUER'),
      portalApiEndpoint: requireEnv('IAM_MANIFEST_PORTAL'),
      clientId: requireEnv('IAM_MANIFEST_CLIENT_ID'),
      clientSecret: requireEnv('IAM_MANIFEST_CLIENT_SECRET'),
      maxRetries: 0,
    }
    const manifest = {
      manifestId: requireEnv('IAM_MANIFEST_ID'),
      revision: 'e2e-1',
      permissions: [
        { resource: 'orders', action: 'write', name: 'Café', description: 'café/日' },
        { resource: 'users', action: 'read', name: 'Read users', description: null },
      ],
    }
    const client = new PermissionManifestClient(config)
    const validate = await client.validate(manifest)
    const first = await client.upsert(manifest, 'sdk-js-replay-key')
    const replay = await client.upsert(manifest, 'sdk-js-replay-key')
    const stored = await client.validate(manifest)
    expect(validate.fingerprint).toBe(first.fingerprint)
    expect(replay).toEqual(first)
    expect(stored.results.every((item) => item.operation === 'UNCHANGED')).toBe(true)
    await expect(client.upsert({ ...manifest, revision: 'e2e-2' }, 'sdk-js-replay-key')).rejects.toMatchObject({ status: 409 })
    const wrong = new PermissionManifestClient({ ...config, clientId: requireEnv('IAM_MANIFEST_WRONG_CLIENT_ID'), clientSecret: requireEnv('IAM_MANIFEST_WRONG_CLIENT_SECRET') })
    await expect(wrong.validate(manifest)).rejects.toMatchObject({ status: 401 })
    const cross = new PermissionManifestClient({ ...config, clientId: requireEnv('IAM_MANIFEST_CROSS_CLIENT_ID'), clientSecret: requireEnv('IAM_MANIFEST_CROSS_CLIENT_SECRET') })
    await expect(cross.validate(manifest)).rejects.toMatchObject({ status: 404 })
    const crossApplication = new PermissionManifestClient({ ...config, clientId: requireEnv('IAM_MANIFEST_APP_B_CLIENT_ID'), clientSecret: requireEnv('IAM_MANIFEST_APP_B_CLIENT_SECRET') })
    const isolated = await crossApplication.validate(manifest)
    expect(isolated.results.every((item) => item.operation === 'CREATE')).toBe(true)
  })

})

describe.skipIf(!process.env.IAM_PERMISSION_MANIFEST_NEGATIVE_E2E)('permission manifest negative live E2E', () => {
  it('does not retry terminal 409 and bounds real 429 retry', async () => {
    const mode = requireEnv('IAM_PERMISSION_MANIFEST_NEGATIVE_E2E')
    const manifest = { manifestId: `m3-negative-js-${mode}`, revision: '1', permissions: [] }
    const common = {
      issuerEndpoint: requireEnv('IAM_NEG_ISSUER'),
      clientId: requireEnv(mode === 'rate' ? 'IAM_NEG_RATE_CLIENT_ID' : 'IAM_NEG_CLIENT_ID'),
      clientSecret: requireEnv(mode === 'rate' ? 'IAM_NEG_RATE_CLIENT_SECRET' : 'IAM_NEG_CLIENT_SECRET'),
      maxRetries: mode === 'rate' ? 1 : 2,
      maxRetryDelayMs: 1,
    }
    if (mode === 'terminal') {
      const direct = new PermissionManifestClient({ ...common, portalApiEndpoint: requireEnv('IAM_NEG_PORTAL') })
      await direct.upsert(manifest, 'sdk-js-terminal-key')
      const proxied = new PermissionManifestClient({ ...common, portalApiEndpoint: requireEnv('IAM_NEG_PROXY') })
      await expect(proxied.upsert({ ...manifest, revision: '2' }, 'sdk-js-terminal-key')).rejects.toMatchObject({ status: 409 })
      return
    }
    const proxied = new PermissionManifestClient({ ...common, portalApiEndpoint: requireEnv('IAM_NEG_PROXY') })
    await expect(proxied.validate(manifest)).rejects.toMatchObject({ status: 429, code: 'RATE_LIMITED' })
  })
})

function requireEnv(name: string): string {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}
