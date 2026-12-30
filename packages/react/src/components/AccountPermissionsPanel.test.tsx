import { Suspense } from 'react'
import { CookieSessionTransport } from '@axis-iam/vertex'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { IamProvider } from '../provider/IamProvider'
import { useAccountPermissions } from '../hooks/useAccountPermissions'
import { useServerSession } from '../hooks/useServerSession'
import { makeTestUser } from '../test-utils'
import { AccountPermissionsPanel } from './AccountPermissionsPanel'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const permission = 'orders:read'
const summary = (organizationId: string | null) => ({ applicationId: 'app-test', organizationId, roles: ['viewer'], permissions: [] })
const response = (allowed: boolean) => Response.json({ ...summary(null), permission, allowed })

async function mountPanel(initialOrganization: string | null = null) {
  const onChecked = vi.fn()
  const check = vi.fn<(input: unknown) => Promise<Response>>()
  let organizationId: string | null = initialOrganization
  let owner = 'a'
  let restore!: () => Promise<void>
  let read!: () => Promise<unknown>
  let removed = false
  let grants = { roles: ['viewer'], permissions: [] as string[] }
  const reads = vi.fn<() => Promise<Response>>()
  function SessionControl() {
    const { actions } = useServerSession()
    read = useAccountPermissions({ enabled: false }).refetch
    restore = () => actions.restoreSession()
    return null
  }
  const transport = new CookieSessionTransport({ origin: window.location.origin })
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname
    if (path === '/console/session/bootstrap') {
      const profile = makeTestUser({ id: owner })
      profile.authenticationContext.organizationId = initialOrganization
      return Response.json({
        state: 'AUTHENTICATED', owner: owner.repeat(43), version: 1, csrfToken: 'b'.repeat(43),
        expiresAt: new Date(Date.now() + 600000).toISOString(), profile, permissions: summary(initialOrganization),
      })
    }
    if (path === '/console/api/api/v1/auth/me/permissions') {
      if (removed) return Response.json({ error: 'NOT_FOUND' }, { status: 404 })
      return reads() ?? Response.json({ ...summary(organizationId), ...grants })
    }
    if (path === '/console/api/api/v1/auth/me/permissions:check' && init.method === 'POST') {
      return check(JSON.parse(String(init.body)))
    }
    throw new Error('Unexpected request: ' + path)
  })
  let pending: Promise<void> | null = null
  function Blocker() {
    if (pending) throw pending
    return null
  }
  const panel = (visible = true) => (
    <IamProvider sessionMode="server_session" sessionTransport={transport} clientId="test-app" issuerUri="https://iam.test" redirectUri="/login">
      <SessionControl />
      <Suspense fallback={<span>Waiting</span>}>
        {visible && <AccountPermissionsPanel organizationId={organizationId === initialOrganization ? null : organizationId} showPermissionChecker onChecked={onChecked} />}
        <Blocker />
      </Suspense>
    </IamProvider>
  )
  const view = render(panel())
  await screen.findByText('Viewer')
  fireEvent.change(screen.getByLabelText('Check permission'), { target: { value: permission } })
  const submit = () => act(async () => { fireEvent.click(screen.getByText('Check')) })
  const switchToB = () => {
    organizationId = 'B'
    view.rerender(panel())
  }
  const replaceUser = () => act(async () => {
    owner = 'c'
    await restore()
  })
  const suspend = () => {
    let resume!: () => void
    pending = new Promise(resolve => { resume = resolve })
    view.rerender(panel())
    return () => act(async () => {
      pending = null
      resume()
    })
  }
  const removeMembership = () => act(async () => {
    removed = true
    await read()
  })
  const refresh = (roles: string[], permissions: string[] = []) => act(async () => {
    grants = { roles, permissions }
    await read()
  })
  const remount = () => {
    view.rerender(panel(false))
    view.rerender(panel())
  }
  return { reads, read, refresh, remount, check, submit, onChecked, switchToB, replaceUser, removeMembership, suspend, unmount: view.unmount }
}

it('clears an allow on check failure, reports a real denial and recovers', async () => {
  const { check, submit, onChecked } = await mountPanel()
  check.mockResolvedValueOnce(response(true))
    .mockResolvedValueOnce(Response.json({ error: 'CHECK_FAILED' }, { status: 503 }))
    .mockResolvedValueOnce(response(false))
    .mockResolvedValueOnce(response(true))
  await submit()
  expect(screen.getByText('orders:read: Allowed')).toBeTruthy()
  await submit()
  expect(screen.getByRole('alert').textContent).toContain('We could not complete')
  expect(screen.queryByText('orders:read: Allowed')).toBeNull()
  expect(onChecked.mock.calls).toEqual([[permission, true]])
  await submit()
  expect(screen.getByText('orders:read: Denied')).toBeTruthy()
  expect(screen.queryByRole('alert')).toBeNull()
  await submit()
  expect(screen.getByText('orders:read: Allowed')).toBeTruthy()
  expect(onChecked.mock.calls).toEqual([[permission, true], [permission, false], [permission, true]])
  expect(check.mock.calls).toEqual(Array(4).fill([{ permission, organizationId: null }]))
})

it.each(['organization', 'user', 'unmount'])('suppresses a late callback after %s change', async boundary => {
  const { check, submit, onChecked, switchToB, replaceUser, unmount } = await mountPanel()
  let finish!: (response: Response) => void
  check.mockReturnValueOnce(new Promise(resolve => { finish = resolve }))
  await submit()
  expect(check).toHaveBeenCalledOnce()
  if (boundary === 'unmount') unmount()
  else if (boundary === 'user') await replaceUser()
  else switchToB()
  await act(async () => finish(response(true)))
  expect(onChecked).not.toHaveBeenCalled()
  expect(screen.queryByText('orders:read: Allowed')).toBeNull()
  expect(screen.queryByRole('alert')).toBeNull()
})

it('uses the session organization by default and clears the previous decision on account change', async () => {
  const { check, submit, onChecked, replaceUser } = await mountPanel('A')
  check.mockResolvedValueOnce(Response.json({ ...summary('A'), permission, allowed: true }))
  await submit()
  expect(screen.getByText('orders:read: Allowed')).toBeTruthy()
  await replaceUser()
  expect(screen.queryByText('orders:read: Allowed')).toBeNull()
  expect(screen.getByText('Viewer')).toBeTruthy()
  expect(onChecked.mock.calls).toEqual([[permission, true]])
})

it('drops a late check after another hook observes removal in the same Provider', async () => {
  const { check, submit, onChecked, removeMembership } = await mountPanel()
  let finish!: (response: Response) => void
  check.mockReturnValueOnce(new Promise(resolve => { finish = resolve }))
  await submit()
  await removeMembership()
  expect(screen.getByRole('alert')).toBeTruthy()
  expect(screen.queryByText('Viewer')).toBeNull()
  expect(screen.getByLabelText('Check permission').hasAttribute('disabled')).toBe(false)
  await act(async () => finish(response(true)))
  expect(onChecked).not.toHaveBeenCalled()
  expect(screen.queryByText('orders:read: Allowed')).toBeNull()
})

it('keeps malformed cookie decisions out of callbacks and restores a real denial', async () => {
  const { check, submit, onChecked } = await mountPanel()
  for (const allowed of ['false', undefined, 0]) {
    check.mockResolvedValueOnce(Response.json({ ...summary(null), permission, allowed }))
    await submit()
    expect(screen.getByRole('alert')).toBeTruthy()
    expect(screen.queryByText(/orders:read: (Allowed|Denied)/)).toBeNull()
    expect(onChecked).not.toHaveBeenCalled()
  }
  check.mockResolvedValueOnce(response(false))
  await submit()
  expect(screen.getByText('orders:read: Denied')).toBeTruthy()
  expect(onChecked.mock.calls).toEqual([[permission, false]])
})

it('resumes a suspended checker with the draft intact and no hidden decision', async () => {
  const { check, submit, onChecked, suspend } = await mountPanel()
  let finish!: (response: Response) => void
  check.mockReturnValueOnce(new Promise(resolve => { finish = resolve })).mockResolvedValueOnce(response(false))
  await submit()
  const resume = suspend()
  expect(screen.getByText('Waiting')).toBeTruthy()
  await act(async () => finish(response(true)))
  await resume()
  expect(screen.getByLabelText('Check permission').hasAttribute('disabled')).toBe(false)
  expect(screen.getByDisplayValue(permission)).toBeTruthy()
  expect(screen.queryByText('orders:read: Allowed')).toBeNull()
  expect(onChecked).not.toHaveBeenCalled()
  await submit()
  expect(onChecked.mock.calls).toEqual([[permission, false]])
})

it.each([true, false])('retires an earlier %s and its pending callback on a changed summary', async allowed => {
  const { submit, check, onChecked, refresh } = await mountPanel()
  let resolve!: (value: Response) => void
  check.mockResolvedValueOnce(response(allowed)).mockReturnValueOnce(new Promise(done => { resolve = done }))
    .mockResolvedValueOnce(response(!allowed))
  const grants = allowed ? [permission] : []
  await refresh(['viewer'], grants)
  await submit()
  await refresh(['viewer'], grants)
  expect(screen.getByText(/orders:read: (Denied|Allowed)/)).toBeTruthy()
  await refresh(['admin'])
  expect(screen.queryByText(/orders:read: (Denied|Allowed)/)).toBeNull()
  expect(screen.getByText('Administrator')).toBeTruthy()
  await submit()
  await refresh(['viewer'])
  await act(async () => resolve(response(allowed)))
  expect(screen.queryByText(/orders:read: (Denied|Allowed)/)).toBeNull()
  expect(onChecked.mock.calls).toEqual([[permission, allowed]])
  await submit()
  expect(onChecked.mock.calls).toEqual([[permission, allowed], [permission, !allowed]])
})

it.each([
  { allowed: true, previous: ['admin'], current: ['viewer'], grants: [] },
  { allowed: false, previous: ['viewer'], current: ['admin'], grants: [permission] },
  { allowed: true, previous: ['viewer'], current: ['viewer'], grants: ['orders:list'] },
  { allowed: false, previous: ['viewer'], current: ['viewer'], grants: ['orders:list', permission] },
])('retires a conflicting $allowed between identical reads of $grants', async ({ allowed, previous, current, grants }) => {
  const { submit, check, onChecked, refresh } = await mountPanel()
  const priorResponse = () => Response.json({ ...summary(null), roles: previous, permission, allowed })
  let finish!: (value: Response) => void
  check.mockResolvedValueOnce(priorResponse()).mockReturnValueOnce(new Promise(done => { finish = done }))
    .mockResolvedValueOnce(Response.json({ ...summary(null), roles: current, permission, allowed: !allowed }))
  await refresh(current, grants)
  await submit()
  expect(onChecked.mock.calls).toEqual([[permission, allowed]])
  await refresh(current, grants)
  expect(screen.queryByText(/orders:read: (Denied|Allowed)/)).toBeNull()
  await submit()
  await refresh(current, grants)
  await act(async () => finish(priorResponse()))
  expect(screen.queryByText(/orders:read: (Denied|Allowed)/)).toBeNull()
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByDisplayValue(permission).hasAttribute('disabled')).toBe(false)
  expect(onChecked.mock.calls).toEqual([[permission, allowed]])
  await submit()
  expect(onChecked.mock.calls).toEqual([[permission, allowed], [permission, !allowed]])
})

it.each(['before', 'after'])('orders an old 404 arriving %s a newer read across instances', async order => {
  const { reads, read, remount, submit, check, onChecked } = await mountPanel()
  const lost = Response.json({ error: 'NOT_FOUND' }, { status: 404 })
  let release!: (value: Response) => void
  reads.mockReturnValueOnce(new Promise(done => { release = done }))
  let old!: Promise<unknown>
  await act(async () => { old = read() })
  let recover!: (value: Response) => void
  reads.mockReturnValueOnce(new Promise(done => { recover = done }))
  const finishOld = () => act(async () => { release(lost); await old })
  const retry = () => act(async () => { recover(Response.json(summary(null))) })
  check.mockResolvedValueOnce(response(false))
  remount()
  if (order === 'before') await finishOld()
  await retry()
  await screen.findByText('Viewer')
  fireEvent.change(screen.getByLabelText('Check permission'), { target: { value: permission } })
  await submit()
  if (order === 'after') await finishOld()
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByText('orders:read: Denied')).toBeTruthy()
  expect(onChecked.mock.calls).toEqual([[permission, false]])
})
