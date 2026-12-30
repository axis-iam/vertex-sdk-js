import { readFileSync } from 'node:fs'
import { afterEach, expect, it, vi } from 'vitest'
import { ServerSession } from './server-session'
import { SessionTransportError } from './session-transport'

const view = () => ({
  state: 'AUTHENTICATED', expiresAt: new Date(Date.now() + 600_000).toISOString(),
  owner: 'A'.repeat(43), version: 1, csrfToken: 'B'.repeat(43),
  profile: JSON.parse(readFileSync('../../testdata/current-user.json', 'utf8')),
  permissions: { roles: [], permissions: [] },
})
const sessions: ServerSession[] = []
afterEach(() => { sessions.forEach(s => s.dispose()); sessions.length = 0 })
it.each(['bootstrap', 'action'] as const)('%s 401 clears authentication and identifies unauthorized invalidation', async path => {
  const transport = { request: vi.fn().mockResolvedValue(view()) }
  const session = new ServerSession(transport); sessions.push(session)
  await session.restore()
  expect(session.invalidationReason).toBe('replaced')
  transport.request.mockRejectedValueOnce(new SessionTransportError('SESSION_REVOKED', 401))
  await expect(path === 'bootstrap' ? session.restore() : session.action({ action: 'mfaCapabilities' })).rejects.toMatchObject({ status: 401 })
  expect(session.isAuthenticated()).toBe(false)
  expect(session.getSnapshot()).toBeNull()
  expect(session.invalidationReason).toBe('unauthorized')
})
it('does not relabel explicit clear, logout or dispose as recoverable unauthorized', async () => {
  const session = new ServerSession({ request: async () => view() }); sessions.push(session)
  await session.restore(); session.clear()
  expect(session.invalidationReason).toBe('cleared')
  await session.restore(); await session.logout()
  expect(session.invalidationReason).toBe('cleared')
  session.dispose()
  expect(session.invalidationReason).toBe('disposed')
})
it('a late old-session 401 cannot clear a freshly restored session', async () => {
  let reject!: (error: Error) => void
  const transport = { request: vi.fn().mockResolvedValue(view()) }
  const session = new ServerSession(transport); sessions.push(session)
  await session.restore()
  transport.request.mockImplementationOnce(() => new Promise((_, no) => { reject = no }))
  const old = session.action({ action: 'mfaCapabilities' })
  const failed = expect(old).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  session.clear(); await session.restore()
  reject(new SessionTransportError('SESSION_REVOKED', 401)); await failed
  expect(session.isAuthenticated()).toBe(true)
  expect(session.invalidationReason).toBe('replaced')
})

it.each([200, 401])('discards a late current organization %i after a same-owner version advance', async status => {
  const first = view()
  const next = { ...first, version: 3, permissions: { roles: ['reader'], permissions: ['docs:read'] } }
  let finish!: () => void
  const request = vi.fn().mockResolvedValueOnce(first)
    .mockImplementationOnce(() => new Promise((resolve, reject) => {
      finish = () => {
        if (status === 401) reject(new SessionTransportError('CONSOLE_SESSION_REQUIRED', 401))
        else resolve(null)
      }
    }))
    .mockResolvedValueOnce(next).mockResolvedValueOnce(null)
  const session = new ServerSession({ request })
  sessions.push(session)
  await session.restore()
  const read = () => session.action({ action: 'currentOrganization' })
  const pending = expect(read()).rejects.toMatchObject({ code: 'SESSION_INVALIDATED' })
  const restored = await session.restore()
  const notified = vi.fn()
  session.subscribe(notified)
  finish()
  await pending
  expect(session.getSnapshot()).toBe(restored)
  expect(session.isAuthenticated()).toBe(true)
  expect(notified).not.toHaveBeenCalled()
  await expect(read()).resolves.toBeNull()
})

it('keeps same-version reads and an in-flight switch across a same-owner refresh', async () => {
  const first = view()
  const request = vi.fn().mockResolvedValue(first)
  const session = new ServerSession({ request })
  sessions.push(session)
  await session.restore()
  const generation = session.generation
  let finishRead!: () => void
  let finishSwitch!: () => void
  const continuation = { tokenRefreshRequired: true }
  request.mockImplementationOnce(() => new Promise(resolve => { finishRead = () => resolve(null) }))
    .mockImplementationOnce(() => new Promise(resolve => { finishSwitch = () => resolve(continuation) }))
  const read = session.action({ action: 'currentOrganization' })
  const change = session.action({ action: 'switchOrganization', body: { organizationId: 'other' } })
  await session.restore()
  finishRead()
  await expect(read).resolves.toBeNull()
  request.mockResolvedValueOnce({ ...first, version: 3 })
  await session.restore()
  finishSwitch()
  await expect(change).resolves.toBe(continuation)
  expect(session.generation).toBe(generation)
})
