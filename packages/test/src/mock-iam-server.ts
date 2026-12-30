import type { Role } from '@axis-iam/vertex/server'

/**
 * Mock IAM server fetch handler for testing without MSW.
 * Intercepts permission-management endpoints and, when configured, Portal Open
 * API M2M token/role requests.
 *
 * @example
 * ```ts
 * const handler = createMockIamFetch({
 *   endpoint: 'https://auth.test.com',
 *   rolesToPerms: { admin: ['posts:read', 'posts:write'] },
 * })
 * globalThis.fetch = handler
 * ```
 */
export interface MockIamServerConfig {
  endpoint: string
  rolesToPerms: Record<string, string[]>
  rolePermissions?: Array<{ key: string; name: string; permissions: string[] }>
  portalEndpoint?: string
  portalRoles?: Array<Omit<Role, 'etag'>>
}

function hasClientCredentials(value: string | null): boolean {
  if (!value?.startsWith('Basic ')) return false
  try {
    const decoded = atob(value.slice(6))
    const separator = decoded.indexOf(':')
    return separator > 0 && separator < decoded.length - 1
  } catch {
    return false
  }
}

function portalError(status: number, error: string) {
  return Response.json({ status, error, message: 'Portal Open API request rejected', timestamp: new Date().toISOString(), details: {} }, { status })
}

function pageValue(query: URLSearchParams, key: string, fallback: number): number {
  const values = query.getAll(key)
  if (!values.length) return fallback
  return values.length === 1 && /^\d+$/.test(values[0]) ? Number(values[0]) : NaN
}

function listRoles(config: MockIamServerConfig, query: URLSearchParams) {
  const number = pageValue(query, 'page', 0)
  const size = pageValue(query, 'size', 20)
  if (!Number.isInteger(number) || number > 2_147_483_647 || !Number.isInteger(size) || size < 1 || size > 100) {
    return portalError(400, 'VALIDATION_ERROR')
  }
  const roles = [...(config.portalRoles ?? [])].sort((a, b) => {
    if (a.key !== b.key) return a.key < b.key ? -1 : 1
    return a.id.localeCompare(b.id)
  })
  return Response.json({
    content: roles.slice(number * size, (number + 1) * size),
    page: { number, size, totalElements: roles.length, totalPages: Math.ceil(roles.length / size) },
  })
}

export function createMockIamFetch(config: MockIamServerConfig) {
  const roleTokens = new Map([
    ['roles:read', crypto.randomUUID()],
    ['roles:write', crypto.randomUUID()],
  ])
  const issuer = config.endpoint.replace(/\/+$/, '')
  const portal = config.portalEndpoint?.replace(/\/+$/, '')
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input)
    const method = init?.method?.toUpperCase() ?? (input instanceof Request ? input.method : 'GET')
    if (method === 'POST' && url === issuer + '/oauth2/token') {
      const request = new Request(input, init)
      const authorization = request.headers.get('Authorization')
      if (!hasClientCredentials(authorization)) {
        return Response.json({ error: 'invalid_client' }, { status: 401 })
      }
      if (request.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/x-www-form-urlencoded') {
        return Response.json({ error: 'invalid_request' }, { status: 400 })
      }
      const form = new URLSearchParams(await request.text())
      const scopes = form.getAll('scope')
      const token = roleTokens.get(scopes[0])
      if (form.getAll('grant_type').length !== 1 || form.get('grant_type') !== 'client_credentials' ||
          scopes.length !== 1 || !token) {
        return Response.json({ error: 'invalid_scope' }, { status: 400 })
      }
      return Response.json({ access_token: token, token_type: 'Bearer', expires_in: 3600, scope: scopes[0] })
    }

    if (portal && method === 'GET' && url.split('?', 1)[0] === portal + '/open/v1/roles') {
      const authorization = new Request(input, init).headers.get('Authorization')
      if (authorization === 'Bearer ' + roleTokens.get('roles:write')) return portalError(403, 'OPEN_API_SCOPE_INSUFFICIENT')
      if (authorization !== 'Bearer ' + roleTokens.get('roles:read')) return portalError(401, 'OPEN_API_MACHINE_TOKEN_REQUIRED')
      return listRoles(config, new URL(url).searchParams)
    }

    // POST /open/v1/permissions:resolve
    if (method === 'POST' && url.includes('/open/v1/permissions:resolve')) {
      const body = JSON.parse(init?.body as string) as { roles: string[] }
      const permissions = body.roles.flatMap((r) => config.rolesToPerms[r] ?? [])
      return new Response(JSON.stringify({ permissions }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    // GET /open/v1/apps/{clientId}/permissions
    if (method === 'GET' && /\/open\/v1\/apps\/[^/]+\/permissions$/.test(new URL(url).pathname)) {
      return new Response(
        JSON.stringify({
          applicationId: 'mock-app-id',
          clientId: 'mock-client-id',
          roles: config.rolePermissions ?? [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }

    // JWKS endpoint
    if (url.includes('/oauth2/jwks')) {
      return new Response(JSON.stringify({ keys: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    return new Response('Not Found', { status: 404 })
  }
}
