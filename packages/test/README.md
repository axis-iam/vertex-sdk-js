# @axis-iam/vertex-testing

Test helpers for Axis Vertex integrations, including mock permission resolution and mock IAM fetch behavior.

This README describes the current **unpublished candidate**, not an npm beta release. Package version `0.1.0` does not identify the new APIs; older preview tarballs remain separate. See the [candidate and integration map](../../docs/current-integration.md) before choosing matching reviewed artifacts.

## Portal role pages

Use the server client with the same issuer and Portal base URLs as the fixture. The mock issues separate `roles:read` and `roles:write` test tokens. Only the read token can list roles. Supply `portalRoles` as role DTOs without ETags. The fixture orders rows by key and ID before paging.

```ts
import { PortalOpenApiClient } from '@axis-iam/vertex/server'
import { createMockIamFetch } from '@axis-iam/vertex-testing'

const issuer = 'https://issuer.example.test'
const portalEndpoint = 'https://portal.example.test'
const original = globalThis.fetch
try {
  globalThis.fetch = createMockIamFetch({ endpoint: issuer, portalEndpoint, rolesToPerms: {}, portalRoles: [] })
  const portal = new PortalOpenApiClient({ issuer, portalEndpoint, clientId: 'test', clientSecret: 'fixture' })
  const { content, page } = await portal.listRoles({ page: 0, size: 20 })
} finally {
  globalThis.fetch = original
}
```
