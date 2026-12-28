import { expect, it } from 'vitest'
import * as browser from './index.js'
import * as server from './server.js'

it('exposes application directory reads only on the server management client', async () => {
  for (const method of ['getUser', 'searchUsers', 'batchGetUsers'] as const) {
    expect(server.PortalOpenApiClient.prototype[method], method).toBeTypeOf('function')
  }
  expect(server.USERS_READ_SCOPE).toBe('users:read')
  const react = await import('../../react/src/index.js')
  for (const entry of [browser, react]) {
    for (const name of ['PortalOpenApiClient', 'USERS_READ_SCOPE', 'getUser', 'searchUsers', 'batchGetUsers']) {
      expect(entry).not.toHaveProperty(name)
    }
  }
})
