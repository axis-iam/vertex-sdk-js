import { act, cleanup, renderHook } from '@testing-library/react'
import { StrictMode } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { IamApiError } from '../core/types'
import { OAuthClient } from '../core/oauth-client'
import type { AccountPermissionCheckResponse, AccountPermissionSummary } from '../core/types'
import { makeTestUser } from '../test-utils'
import { useAccountPermissions } from './useAccountPermissions'

const context = vi.hoisted(() => ({
  client: null as OAuthClient | null, isAuthenticated: true, isLoaded: true, user: null as ReturnType<typeof makeTestUser> | null,
}))
vi.mock('../provider/IamProvider', () => ({ useIamContext: () => context }))

function client() {
  return new OAuthClient({ clientId: 'test-app', issuerUri: 'https://iam.test', redirectUri: '/callback' }, { startPaused: true })
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: Error) => void
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

const input = { permission: 'orders:read' }
const summary = (organizationId: string | null, roles: string[] = []) => ({ applicationId: 'app', organizationId, roles, permissions: [] })
const decision = (organizationId: string | null, allowed: boolean) => ({ ...summary(organizationId), ...input, allowed })

beforeEach(() => {
  context.client = client()
  context.isAuthenticated = true
  context.isLoaded = true
  context.user = null
})

afterEach(() => {
  cleanup()
  context.client?.dispose()
  vi.restoreAllMocks()
})

it('keeps B when the slower summary for A arrives last', async () => {
  const a = deferred<AccountPermissionSummary>()
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary')
    .mockReturnValueOnce(a.promise).mockResolvedValueOnce(summary('B'))
  const { result, rerender } = renderHook((organizationId: string) => useAccountPermissions({ organizationId }), { initialProps: 'A' })
  await act(async () => rerender('B'))
  expect(read.mock.calls).toEqual([['A'], ['B']])
  expect(result.current.summary).toEqual(summary('B'))
  await act(async () => a.resolve(summary('A')))
  expect(result.current.summary).toEqual(summary('B'))
})

it('drops both earlier visits during A → B → A, including their errors and busy flags', async () => {
  const first = deferred<AccountPermissionSummary>()
  const second = deferred<AccountPermissionSummary>()
  const current = deferred<AccountPermissionSummary>()
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary')
    .mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise).mockReturnValueOnce(current.promise)
  const { result, rerender } = renderHook((organizationId: string) => useAccountPermissions({ organizationId }), { initialProps: 'A' })
  rerender('B')
  rerender('A')
  expect(read.mock.calls).toEqual([['A'], ['B'], ['A']])
  await act(async () => first.resolve(summary('A', ['admin'])))
  await act(async () => second.reject(new Error('B failed')))
  expect(result.current).toMatchObject({ isLoading: true, summary: null, error: null })
  await act(async () => current.resolve(summary('A')))
  expect(result.current).toMatchObject({ isLoading: false, summary: summary('A'), error: null })
})

it.each(['success', 'error'])('supersedes same-target reads and checks, including late %s', async outcome => {
  const read = deferred<AccountPermissionSummary>()
  const check = deferred<AccountPermissionCheckResponse>()
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockReturnValueOnce(read.promise).mockResolvedValueOnce(summary('A'))
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(check.promise).mockResolvedValueOnce(decision('A', false))
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  let olderRead!: Promise<AccountPermissionSummary | null>
  let olderCheck!: Promise<AccountPermissionCheckResponse>
  act(() => {
    olderRead = result.current.refetch()
    olderCheck = result.current.checkPermission(input)
  })
  const rejected = expect(olderCheck).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  await act(async () => {
    expect(await result.current.refetch()).toEqual(summary('A'))
    expect(await result.current.checkPermission(input)).toEqual(decision('A', false))
  })
  await act(async () => {
    if (outcome === 'success') {
      read.resolve(summary('A', ['admin']))
      check.resolve(decision('A', true))
    } else {
      read.reject(new Error('expired read'))
      check.reject(new Error('expired check'))
    }
    await rejected
  })
  expect(await olderRead).toBeNull()
  expect(result.current).toMatchObject({ summary: summary('A'), lastCheck: decision('A', false), error: null })
})

it('keeps independent pending operations and honors omitted, null and explicit targets with auto-read off', async () => {
  const pendingRead = deferred<AccountPermissionSummary>()
  const pendingCheck = deferred<AccountPermissionCheckResponse>()
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary').mockReturnValueOnce(pendingRead.promise)
    .mockResolvedValueOnce(summary('principal')).mockResolvedValueOnce(summary('B'))
  const check = vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(pendingCheck.promise)
    .mockResolvedValueOnce(decision('principal', true)).mockResolvedValueOnce(decision('B', false))
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  expect(read).not.toHaveBeenCalled()
  act(() => {
    void result.current.refetch()
    void result.current.checkPermission(input)
  })
  expect(result.current).toMatchObject({ isLoading: true, isChecking: true })
  const failed = new Error('read failed')
  await act(async () => pendingRead.reject(failed))
  expect(result.current).toMatchObject({ summary: null, isLoading: false, isChecking: true, error: failed })
  await act(async () => pendingCheck.resolve(decision('A', true)))
  expect(result.current).toMatchObject({ lastCheck: decision('A', true), isChecking: false, error: failed })
  for (const target of [null, 'B']) {
    await act(async () => {
      expect(await result.current.refetch(target)).toEqual(summary(target ?? 'principal'))
      expect(await result.current.checkPermission({ ...input, organizationId: target })).toEqual(decision(target ?? 'principal', target === null))
    })
    expect(result.current.error).toBeNull()
  }
  expect(read.mock.calls).toEqual([['A'], [null], ['B']])
  expect(check.mock.calls).toEqual(['A', null, 'B'].map(organizationId => [{ ...input, organizationId }]))
})

it.each(['logout', 'generation', 'client', 'unmount'])('invalidates pending public results on %s', async boundary => {
  const read = deferred<AccountPermissionSummary>()
  const check = deferred<AccountPermissionCheckResponse>()
  const original = context.client!
  vi.spyOn(original, 'getAccountPermissionSummary').mockReturnValueOnce(read.promise)
  vi.spyOn(original, 'checkAccountPermission').mockReturnValueOnce(check.promise)
  const { result, rerender, unmount } = renderHook(() => useAccountPermissions({ enabled: false }))
  let reading!: Promise<AccountPermissionSummary | null>
  let checking!: Promise<AccountPermissionCheckResponse>
  act(() => {
    reading = result.current.refetch()
    checking = result.current.checkPermission(input)
  })
  const rejected = expect(checking).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  if (boundary === 'logout') context.isAuthenticated = false
  if (boundary === 'generation') original.state.clear()
  if (boundary === 'client') context.client = client()
  if (boundary === 'unmount') unmount()
  else if (boundary !== 'generation') rerender()
  await act(async () => {
    read.resolve(summary('previous'))
    check.resolve(decision('previous', true))
    await rejected
  })
  expect(await reading).toBeNull()
  if (boundary === 'client') original.dispose()
  if (boundary === 'unmount') return
  if (boundary === 'logout') {
    await act(async () => {
      expect(await result.current.refetch()).toBeNull()
      await expect(result.current.checkPermission(input)).rejects.toMatchObject({ code: 'UNAUTHENTICATED' })
    })
    expect(original.checkAccountPermission).toHaveBeenCalledTimes(1)
    context.isAuthenticated = true
  }
  rerender()
  expect(result.current).toMatchObject({ summary: null, lastCheck: null, error: null, isLoading: false, isChecking: false })
  vi.spyOn(context.client!, 'checkAccountPermission').mockResolvedValueOnce(decision('current', false))
  await act(async () => { await result.current.checkPermission(input) })
  expect(result.current.lastCheck).toEqual(decision('current', false))
})

it('reloads for a new generation under StrictMode and hides prior state on the first render', async () => {
  const old = deferred<AccountPermissionSummary>()
  const fresh = deferred<AccountPermissionSummary>()
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary')
    .mockReturnValueOnce(old.promise).mockResolvedValueOnce(summary('old')).mockReturnValueOnce(fresh.promise)
  const seen: Array<AccountPermissionSummary | null> = []
  const { result, rerender } = renderHook(() => {
    const state = useAccountPermissions()
    seen.push(state.summary)
    return state
  }, { wrapper: StrictMode })
  await act(async () => old.reject(new Error('first mount')))
  expect(result.current.summary).toEqual(summary('old'))
  seen.length = 0
  context.client!.state.clear()
  rerender()
  expect(seen.every(value => value === null)).toBe(true)
  expect(read.mock.calls).toEqual([[null], [null], [null]])
  expect(result.current.isLoading).toBe(true)
  await act(async () => fresh.resolve(summary('new')))
  expect(result.current).toMatchObject({ summary: summary('new'), error: null, isLoading: false })
})

it('keeps the new check busy through a stale failure and isolates current check errors from summary recovery', async () => {
  const stale = deferred<AccountPermissionCheckResponse>()
  const pending = deferred<AccountPermissionCheckResponse>()
  const failure = new Error('check failed')
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(stale.promise).mockReturnValueOnce(pending.promise)
    .mockResolvedValueOnce(decision('B', false))
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockResolvedValue(summary('B'))
  const { result, rerender } = renderHook((organizationId: string) => useAccountPermissions({ enabled: false, organizationId }), { initialProps: 'A' })
  const old = result.current
  let first!: Promise<AccountPermissionCheckResponse>
  let second!: Promise<AccountPermissionCheckResponse>
  act(() => { first = old.checkPermission(input) })
  const invalid = expect(first).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  rerender('B')
  act(() => { second = result.current.checkPermission(input) })
  const failed = expect(second).rejects.toBe(failure)
  await act(async () => {
    stale.reject(new Error('old error'))
    await invalid
    expect(await old.refetch()).toBeNull()
    await expect(old.checkPermission(input)).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  })
  expect(result.current).toMatchObject({ isChecking: true, lastCheck: null, error: null })
  await act(async () => {
    pending.reject(failure)
    await failed
    await result.current.refetch()
  })
  expect(result.current).toMatchObject({ summary: summary('B'), isChecking: false, error: failure, lastCheck: null })
  await act(async () => { await result.current.checkPermission(input) })
  expect(result.current).toMatchObject({ error: null, lastCheck: decision('B', false) })
  expect(context.client!.checkAccountPermission).toHaveBeenCalledTimes(3)
  expect(context.client!.getAccountPermissionSummary).toHaveBeenCalledTimes(1)
})

it('waits for initialization, follows the principal and rejects mismatched replies', async () => {
  context.isLoaded = false
  context.user = makeTestUser()
  context.user.authenticationContext.applicationId = 'app'
  context.user.authenticationContext.organizationId = 'A'
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary')
    .mockResolvedValueOnce(summary('A')).mockResolvedValueOnce(summary('B'))
    .mockResolvedValueOnce({ ...summary('B'), applicationId: 'another' })
  const check = vi.spyOn(context.client!, 'checkAccountPermission')
    .mockResolvedValueOnce(decision('A', true)).mockResolvedValueOnce({ ...decision('B', true), permission: 'orders:write' })
  const { result, rerender } = renderHook(() => useAccountPermissions())
  expect(result.current.isLoading).toBe(true)
  expect(read).not.toHaveBeenCalled()
  context.isLoaded = true
  await act(async () => rerender())
  expect(result.current.summary).toEqual(summary('A'))
  context.user.authenticationContext.organizationId = 'B'
  await act(async () => rerender())
  expect(result.current.summary).toEqual(summary('B'))
  await act(async () => {
    expect(await result.current.refetch()).toBeNull()
    await expect(result.current.checkPermission(input)).rejects.toThrow('context mismatch')
    await expect(result.current.checkPermission(input)).rejects.toThrow('check mismatch')
  })
  expect(read.mock.calls).toEqual([[null], [null], [null]])
  expect(check.mock.calls).toEqual([[{ ...input, organizationId: null }], [{ ...input, organizationId: null }]])
  expect(result.current).toMatchObject({ summary: null, lastCheck: null, isChecking: false, isLoading: false })
})

it('rejects legacy, mixed and invalid check fields without querying the default organization', async () => {
  const check = vi.spyOn(context.client!, 'checkAccountPermission')
    .mockResolvedValueOnce(decision('A', true)).mockResolvedValueOnce(decision('B', false))
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  await act(async () => { await result.current.checkPermission(input) })
  expect(result.current.lastCheck?.allowed).toBe(true)
  for (const bad of [{ ...input, orgId: 'B' }, { ...input, organizationId: 'A', orgId: 'B' },
    { ...input, organizationId: '' }, { permission: '*' }, { permission: 5 }, null]) {
    await act(async () => {
      await expect(result.current.checkPermission(bad as never)).rejects.toThrow('Invalid permission')
    })
    expect(result.current).toMatchObject({ isChecking: false, lastCheck: null, error: { name: 'IamConfigurationError' } })
  }
  expect(check).toHaveBeenCalledOnce()
  await act(async () => { await result.current.checkPermission({ ...input, organizationId: 'B' }) })
  expect(result.current).toMatchObject({ lastCheck: decision('B', false), error: null })
  expect(check).toHaveBeenCalledTimes(2)
})

it.each(['archived', 'removed'])('retires a previous allow and a pending check when membership is %s', async stage => {
  context.user = makeTestUser()
  const principal = context.user.authenticationContext
  principal.applicationId = 'app'
  principal.organizationId = 'A'
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary')
  const pending = deferred<AccountPermissionCheckResponse>()
  vi.spyOn(context.client!, 'checkAccountPermission').mockResolvedValueOnce(decision('A', true))
    .mockReturnValueOnce(pending.promise)
  const { result, rerender } = renderHook(() => useAccountPermissions({ enabled: false }))
  const invalidate = async () => {
    if (stage === 'removed') read.mockRejectedValueOnce(new IamApiError('NOT_FOUND', { status: 404 }))
    else read.mockResolvedValueOnce(summary(null))
    await act(async () => { expect(await result.current.refetch()).toBeNull() })
    expect(result.current).toMatchObject({ summary: null, lastCheck: null, isChecking: false, isLoading: false })
    expect(result.current.error).toBeInstanceOf(Error)
  }
  await act(async () => { await result.current.checkPermission(input) })
  expect(result.current.lastCheck?.allowed).toBe(true)
  await invalidate()
  let checked!: Promise<AccountPermissionCheckResponse>
  act(() => { checked = result.current.checkPermission(input) })
  await invalidate()
  await act(async () => {
    pending.resolve(decision('A', true))
    await expect(checked).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  })
  if (stage === 'archived') principal.organizationId = null
  rerender()
  const target = principal.organizationId
  read.mockResolvedValueOnce(summary(target))
  vi.mocked(context.client!.checkAccountPermission).mockResolvedValueOnce(decision(target, false))
  await act(async () => { await result.current.refetch() })
  expect(result.current).toMatchObject({ summary: summary(target), lastCheck: null, error: null })
  await act(async () => { await result.current.checkPermission(input) })
  expect(result.current.lastCheck).toEqual(decision(target, false))
})

it('keeps an explicit B check pending through loss of A', async () => {
  const pending = deferred<AccountPermissionCheckResponse>()
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockRejectedValueOnce(new IamApiError('NOT_FOUND', { status: 404 }))
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(pending.promise)
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  await act(async () => {
    void result.current.checkPermission({ ...input, organizationId: 'B' })
    await result.current.refetch()
  })
  expect(result.current.isChecking).toBe(true)
  await act(async () => pending.resolve(decision('B', true)))
  expect(result.current.lastCheck).toEqual(decision('B', true))
  expect(result.current.error?.message).toBe('NOT_FOUND')
})

it.each([
  { order: 'before', allowed: true, roles: ['admin'], permissions: [input.permission] },
  { order: 'after', allowed: true, roles: ['admin'], permissions: [input.permission] },
  { order: 'before', allowed: true, roles: ['viewer'], permissions: ['orders:list'] },
  { order: 'after', allowed: true, roles: ['viewer'], permissions: ['users:*'] },
  { order: 'before', allowed: false, roles: ['viewer'], permissions: ['orders:*'] },
  { order: 'after', allowed: false, roles: ['viewer'], permissions: ['*:*'] },
])('retires $allowed delivered $order the first conflicting explicit summary of $permissions', async ({ order, allowed, roles, permissions }) => {
  const pending = deferred<AccountPermissionCheckResponse>()
  const current = { ...summary('B', ['viewer']), permissions }
  const previous = { ...decision('B', allowed), roles }
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockResolvedValueOnce(current)
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(pending.promise)
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  await act(async () => {
    const check = result.current.checkPermission({ ...input, organizationId: 'B' })
    if (order === 'before') {
      pending.resolve(previous)
      expect(await check).toEqual(previous)
    }
    expect(await result.current.refetch('B')).toEqual(current)
    if (order === 'after') {
      pending.resolve(previous)
      await expect(check).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
    }
  })
  expect(result.current).toMatchObject({ summary: current, lastCheck: null, error: null, isChecking: false })
})

it.each([
  { grant: 'orders:read', allowed: true },
  { grant: 'orders:*', allowed: true },
  { grant: '*:*', allowed: true },
  { grant: 'users:*', allowed: false },
  { grant: '*:read', allowed: false },
])('keeps a matching server decision across the first summary granting $grant', async ({ grant, allowed }) => {
  const pending = deferred<AccountPermissionCheckResponse>()
  const current = { ...summary('B'), permissions: [grant] }
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockResolvedValueOnce(current)
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(pending.promise)
  const { result } = renderHook(() => useAccountPermissions({ enabled: false }))
  let check!: Promise<AccountPermissionCheckResponse>
  await act(async () => {
    check = result.current.checkPermission({ ...input, organizationId: 'B' })
    await result.current.refetch('B')
  })
  expect(result.current).toMatchObject({ summary: current, lastCheck: null, isChecking: true })
  const response = decision('B', allowed)
  await act(async () => {
    pending.resolve(response)
    expect(await check).toBe(response)
  })
  expect(result.current).toMatchObject({ lastCheck: response, isChecking: false, error: null })
})

it('keeps a newer check when an earlier read arrives with different roles', async () => {
  const read = deferred<AccountPermissionSummary>()
  const newer = { ...decision('A', true), roles: ['admin'] }
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockReturnValueOnce(read.promise)
  vi.spyOn(context.client!, 'checkAccountPermission').mockResolvedValueOnce(newer)
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  await act(async () => {
    const older = result.current.refetch()
    await result.current.checkPermission(input)
    read.resolve(summary('A', ['viewer']))
    await older
  })
  expect(result.current).toMatchObject({ lastCheck: newer, error: null, isChecking: false })
})

it('keeps parallel checks for equal grants and expires them for permission-only changes', async () => {
  const read = vi.spyOn(context.client!, 'getAccountPermissionSummary')
  const grants = { ...summary('A', ['admin', 'base']), permissions: ['orders:read', 'orders:list'] }
  read.mockResolvedValueOnce(grants)
    .mockResolvedValueOnce({ ...grants, roles: ['base', 'admin'], permissions: ['orders:list', 'orders:read'] })
    .mockResolvedValueOnce({ ...grants, permissions: ['orders:list'] })
    .mockResolvedValueOnce(grants)
  const same = deferred<AccountPermissionCheckResponse>()
  const stale = deferred<AccountPermissionCheckResponse>()
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(same.promise)
    .mockResolvedValueOnce(decision('A', false)).mockReturnValueOnce(stale.promise)
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  await act(async () => {
    await result.current.refetch()
    void result.current.checkPermission(input)
    await result.current.refetch()
  })
  expect(result.current.isChecking).toBe(true)
  await act(async () => same.resolve({ ...decision('A', true), roles: ['admin', 'base', 'base'] }))
  expect(result.current.lastCheck?.allowed).toBe(true)
  await act(async () => { await result.current.refetch() })
  expect(result.current.lastCheck).toBeNull()
  await act(async () => { await result.current.checkPermission(input) })
  expect(result.current.lastCheck?.allowed).toBe(false)
  await act(async () => {
    const pending = result.current.checkPermission(input)
    await result.current.refetch()
    stale.resolve(decision('A', false))
    await expect(pending).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  })
  expect(result.current).toMatchObject({ summary: grants, lastCheck: null, isChecking: false, error: null })
})

it('settles a delayed check 404 without replacing a more recent identical summary with an error', async () => {
  const pending = deferred<AccountPermissionCheckResponse>()
  vi.spyOn(context.client!, 'getAccountPermissionSummary').mockResolvedValue(summary('A'))
  vi.spyOn(context.client!, 'checkAccountPermission').mockReturnValueOnce(pending.promise)
  const { result } = renderHook(() => useAccountPermissions({ enabled: false, organizationId: 'A' }))
  await act(async () => {
    await result.current.refetch()
    const previous = result.current.checkPermission(input)
    await result.current.refetch()
    pending.reject(new IamApiError('NOT_FOUND', { status: 404 }))
    await expect(previous).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  })
  expect(result.current).toMatchObject({ summary: summary('A'), lastCheck: null, error: null, isChecking: false })
})
