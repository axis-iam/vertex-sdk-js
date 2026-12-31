import { describe, expect, it, vi } from 'vitest'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { loadManifest, uploadCommand } from './upload.js'

describe('loadManifest', () => {
  const fixture = JSON.parse(readFileSync(new URL('../../../../testdata/permission-manifest-vectors.json', import.meta.url), 'utf8')) as {
    manifestFiles: { accept: Array<{ name: string, json: string }>, reject: Array<{ name: string, json: string }> }
  }
  it.each([
    { mode: 'validate', conflict: 0 }, { mode: 'upsert', conflict: 0 }, { mode: 'upsert', conflict: 1 },
  ] as const)('prints only confirmed counts for $mode with $conflict conflicts', async ({ mode, conflict }) => {
    const directory = mkdtempSync(join(tmpdir(), 'iam-upload-'))
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined)
    try {
      const manifest = join(directory, 'manifest.json')
      writeFileSync(manifest, fixture.manifestFiles.accept[0].json, { mode: 0o600 })
      const fetch = vi.fn().mockResolvedValueOnce(Response.json({
        access_token: 'fixture', token_type: 'Bearer', expires_in: 60, scope: 'permissions:sync',
      })).mockImplementationOnce(async (_url: string, init: RequestInit) => {
        const { manifestId, revision, fingerprint } = await new Response(init.body).json()
        const key = 'posts:read'
        const kind = 'CODE_PROVENANCE_MISSING'
        const row = conflict ? { key, operation: 'CONFLICT', reason: kind } : { key, operation: 'CREATE', reason: 'DECLARATION_ACCEPTED' }
        const drift = conflict ? [{ key, kind, source: 'CODE' }] : []
        return Response.json({ mode, manifestId, revision, fingerprint, applied: mode === 'upsert', results: [row], drift,
          counts: { created: 1 - conflict, updated: 0, unchanged: 0, resurrected: 0, conflict, drift: drift.length } })
      })
      vi.stubGlobal('fetch', fetch)
      const upload = uploadCommand({ issuerEndpoint: 'https://issuer.test', portalApiEndpoint: 'https://portal.test',
        clientId: 'id', clientSecret: 'secret', manifest, mode, idempotencyKey: 'upload-key' })
      if (conflict) {
        await expect(upload).rejects.toMatchObject({ code: 'INVALID_MANIFEST_RESPONSE' })
        expect(log).not.toHaveBeenCalled()
      } else {
        await upload
        expect(log).toHaveBeenCalledExactlyOnceWith('mode=' + mode + ' created=1 updated=0 unchanged=0 conflict=0 drift=0')
      }
      expect(fetch).toHaveBeenCalledTimes(2)
      expect(fetch.mock.calls[1][1].headers['Idempotency-Key']).toBe(mode === 'validate' ? undefined : 'upload-key')
    } finally {
      log.mockRestore()
      vi.unstubAllGlobals()
      rmSync(directory, { recursive: true })
    }
  })

  for (const vector of fixture.manifestFiles.accept) it(`accepts shared file vector ${vector.name}`, () => {
    const directory = mkdtempSync(join(tmpdir(), 'iam-manifest-'))
    try {
      const path = join(directory, 'manifest.json')
      writeFileSync(path, vector.json, { mode: 0o600 })
      expect(loadManifest(path).manifestId).toBe('orders-api')
    } finally {
      rmSync(directory, { recursive: true })
    }
  })
  for (const vector of fixture.manifestFiles.reject) it(`rejects shared file vector ${vector.name}`, () => {
    const directory = mkdtempSync(join(tmpdir(), 'iam-manifest-'))
    try {
      const path = join(directory, 'manifest.json')
      writeFileSync(path, vector.json, { mode: 0o600 })
      expect(() => loadManifest(path)).toThrow()
    } finally {
      rmSync(directory, { recursive: true })
    }
  })
})
