import type { PermissionResponse } from './types'
import { normalizePermissionResponse } from './account-permissions'
import { requestJson } from './http-client'

export async function fetchOAuthPermissionSummary(input: {
  issuer: string
  accessToken: string
}): Promise<PermissionResponse> {
  const data = await requestJson<unknown>(`${input.issuer}/api/v1/auth/me/permissions`, {
    bearerToken: input.accessToken,
  })
  return normalizePermissionResponse(data)
}
