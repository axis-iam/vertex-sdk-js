import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamModule, type IamModuleConfig } from './iam.module.js'

const config: IamModuleConfig = {
  endpoint: 'https://issuer.test',
  clientId: 'server-client',
  clientSecret: 'secret',
  resourceAudience: 'api://app',
}

describe('IamModule permission manifest startup', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it.each(['CI_VALIDATE', 'DEPLOYMENT_UPSERT', 'DEVELOPMENT_STARTUP'] as const)('executes explicit %s through the server entry', async mode => {
    const fetch = vi.fn().mockResolvedValueOnce(Response.json({
      access_token: 'fixture', token_type: 'Bearer', expires_in: 60, scope: 'permissions:sync',
    })).mockResolvedValueOnce(Response.json({ status: 409, error: 'CONFLICT', message: 'private detail', timestamp: '2026-12-30T23:00:00Z' }, { status: 409 }))
    vi.stubGlobal('fetch', fetch)
    const module = IamModule.forRoot({ ...config, permissionManifest: {
      portalApiEndpoint: 'https://portal.test',
      manifest: { manifestId: 'nest-app', revision: '1', permissions: [] },
      startup: { mode, failurePolicy: 'FAIL_FAST', idempotencyKey: 'nest-deploy' },
    } })
    const provider = module.providers?.find(value => typeof value === 'object' && value !== null && 'provide' in value && value.provide === 'IAM_BOOTSTRAP') as { useFactory: () => Promise<void> }
    await expect(provider.useFactory()).rejects.toMatchObject({ code: 'CONFLICT', status: 409 })
    expect(fetch).toHaveBeenCalledTimes(2)
    const [url, init] = fetch.mock.calls[1]
    expect(url).toBe('https://portal.test/open/v1/permission-manifests:sync')
    expect(init.headers['Idempotency-Key']).toBe(mode === 'CI_VALIDATE' ? undefined : 'nest-deploy')
    expect(await new Response(init.body).json()).toMatchObject({ mode: mode === 'CI_VALIDATE' ? 'validate' : 'upsert' })
  })

  it('defaults to disabled with zero network work', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    const module = IamModule.forRoot(config)
    const provider = module.providers?.find(value => typeof value === 'object' && value !== null && 'provide' in value && value.provide === 'IAM_BOOTSTRAP') as { useFactory: () => Promise<void> }
    await provider.useFactory()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it.each([
    { error: null, status: 0, code: 'UNEXPECTED_ERROR' },
    { error: 'CODE_PROVENANCE_MISSING', status: 409, code: 'CODE_PROVENANCE_MISSING' },
    { error: 'private diagnostic', status: 409, code: 'INVALID_ERROR_RESPONSE' },
  ])('logs a single redacted CONTINUE warning for $error', async ({ error, status, code }) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const fetch = vi.fn()
    if (error === null) fetch.mockRejectedValue(new Error('issuer unavailable'))
    else fetch.mockResolvedValueOnce(Response.json({
      access_token: 'fixture', token_type: 'Bearer', expires_in: 60, scope: 'permissions:sync',
    })).mockResolvedValueOnce(Response.json({ status, error, message: 'private', timestamp: '2026-12-30T23:00:00Z' }, { status }))
    vi.stubGlobal('fetch', fetch)
    const module = IamModule.forRoot({ ...config, permissionManifest: {
      portalApiEndpoint: 'https://portal.test',
      manifest: { manifestId: 'nest-app', revision: '1', permissions: [] },
      startup: { mode: 'DEVELOPMENT_STARTUP', failurePolicy: 'CONTINUE', idempotencyKey: 'nest-continue-key' },
    } })
    const provider = module.providers?.find(value => typeof value === 'object' && value !== null && 'provide' in value && value.provide === 'IAM_BOOTSTRAP') as { useFactory: () => Promise<void> }
    await expect(provider.useFactory()).resolves.toBeUndefined()
    expect(warn).toHaveBeenCalledExactlyOnceWith('IAM permission manifest startup continued', {
      mode: 'DEVELOPMENT_STARTUP', outcome: 'CONTINUED', status, code,
    })
  })
})
