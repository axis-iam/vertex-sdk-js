import { afterEach, expect, it, vi } from 'vitest'
import { requestCurrentAccountOrganization, requestJson } from './http-client'
import { IamNetworkError } from './types'
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals() })
it('keeps the request timeout active while a successful response body is pending', async () => {
  vi.useFakeTimers()
  vi.stubGlobal('fetch', vi.fn(async (_url, init: RequestInit) => ({
    ok: true,
    status: 200,
    text: () => new Promise<string>((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
    }),
  })))
  const pending = requestJson('https://auth.test.com/token', { timeoutMs: 100 })
  const rejected = expect(pending).rejects.toBeInstanceOf(IamNetworkError)
  await vi.advanceTimersByTimeAsync(100)
  await rejected
})

it('cancels the current selection body even when fetch only handles aborts up to the headers', async () => {
  vi.useFakeTimers()
  const cancel = vi.fn()
  const body = new ReadableStream({ cancel })
  const request = vi.fn(async (_url: string, _init: RequestInit) =>
    new Response(body, { headers: { 'Content-Type': 'application/json' } }))
  vi.stubGlobal('fetch', request)
  const pending = requestCurrentAccountOrganization('https://auth.test.com/current', 'token')
  const rejected = expect(pending).rejects.toBeInstanceOf(IamNetworkError)
  await vi.advanceTimersByTimeAsync(10_000)
  await rejected
  expect(request.mock.calls[0][1].signal?.aborted).toBe(true)
  expect(cancel).toHaveBeenCalledOnce()
})
