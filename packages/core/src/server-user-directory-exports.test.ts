import { expect, it } from 'vitest'
import * as browser from './index.js'
import * as server from './server.js'

it('exposes directory and assignment reads only on the server management client', async () => {
  const methods = ['getUser', 'searchUsers', 'batchGetUsers', 'listRoleAssignments'] as const
  for (const method of methods) {
    expect(server.PortalOpenApiClient.prototype[method], method).toBeTypeOf('function')
  }
  expect(server.USERS_READ_SCOPE).toBe('users:read')
  expect(server.ROLE_ASSIGNMENTS_READ_SCOPE).toBe('role_assignments:read')
  const react = await import('../../react/src/index.js')
  for (const entry of [browser, react]) {
    for (const name of ['PortalOpenApiClient', 'USERS_READ_SCOPE', 'ROLE_ASSIGNMENTS_READ_SCOPE', ...methods]) {
      expect(entry).not.toHaveProperty(name)
    }
  }
})
