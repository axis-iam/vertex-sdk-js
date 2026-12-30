import { assertPermissionTarget, normalizePermissionResponse, permissionCheckInput, permissionCheckResponse, PermissionContextError } from './account-permissions'
import { SessionInvalidatedError, type CurrentAccountOrganization } from '@axis-iam/vertex'
import { requestCurrentAccountOrganization, requestJson } from './http-client'
import type { BrowserRequestOptions } from './http-client'
import { IamApiError } from './types'
import type {
  AccountOrganization,
  AccountPermissionCheckInput,
  AccountPermissionCheckResponse,
  AccountPermissionSummary,
  AccountProfile,
  AccountSecuritySummary,
  AccountSession,
  AccountUpdateProfileInput,
  ChangePasswordInput,
  OIDCConfiguration,
  OrganizationSwitchResponse,
} from './types'

export interface OAuthAccountOnboardingClientOptions {
  discover: () => Promise<OIDCConfiguration>
  getAccessToken: () => string | null
  captureOwner: () => () => void
}

export class OAuthAccountOnboardingClient {
  private readonly discover: () => Promise<OIDCConfiguration>
  private readonly getAccessToken: () => string | null
  private readonly captureOwner: () => () => void

  constructor(options: OAuthAccountOnboardingClientOptions) {
    this.discover = options.discover
    this.getAccessToken = options.getAccessToken
    this.captureOwner = options.captureOwner
  }

  async getAccountProfile(): Promise<AccountProfile> {
    return await this.request<AccountProfile>('/api/v1/auth/me/profile')
  }

  async updateAccountProfile(input: AccountUpdateProfileInput): Promise<AccountProfile> {
    return await this.request<AccountProfile>('/api/v1/auth/me/profile', {
      method: 'PATCH',
      json: input,
    })
  }

  async getAccountSecuritySummary(): Promise<AccountSecuritySummary> {
    return await this.request<AccountSecuritySummary>('/api/v1/auth/me/security')
  }

  async changePassword(input: ChangePasswordInput): Promise<void> {
    await this.request<void>('/api/v1/auth/password/change', {
      method: 'POST',
      json: input,
    })
  }

  async listAccountSessions(): Promise<AccountSession[]> {
    return await this.request<AccountSession[]>('/api/v1/auth/sessions')
  }

  async revokeAccountSession(sessionId: string): Promise<void> {
    await this.request<void>(`/api/v1/auth/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
    })
  }

  async revokeOtherAccountSessions(): Promise<void> {
    await this.request<void>('/api/v1/auth/sessions', {
      method: 'DELETE',
    })
  }

  async listAccountOrganizations(): Promise<AccountOrganization[]> {
    return await this.request<AccountOrganization[]>('/api/v1/auth/me/organizations')
  }

  async getCurrentAccountOrganization(): Promise<CurrentAccountOrganization | null> {
    return this.authenticatedRequest('accessToken', (issuer, token) =>
      requestCurrentAccountOrganization(issuer + '/api/v1/auth/me/organizations/current', token))
  }

  async switchAccountOrganization(organizationId: string): Promise<OrganizationSwitchResponse> {
    return await this.request<OrganizationSwitchResponse>('/api/v1/auth/me/organizations/current', {
      method: 'POST',
      json: { organizationId },
    })
  }

  async hasAccountOrganizationMembership(organizationId: string): Promise<boolean> {
    const organizations = await this.listAccountOrganizations()
    return organizations.some((organization) => organization.organizationId === organizationId)
  }

  async getAccountPermissionSummary(organizationId?: string | null): Promise<AccountPermissionSummary> {
    assertPermissionTarget(organizationId)
    const params = organizationId ? `?organizationId=${encodeURIComponent(organizationId)}` : ''
    const summary = normalizePermissionResponse(await this.request<unknown>(`/api/v1/auth/me/permissions${params}`))
    if (organizationId != null && summary.organizationId !== organizationId) {
      throw new PermissionContextError()
    }
    return summary
  }

  async checkAccountPermission(input: AccountPermissionCheckInput): Promise<AccountPermissionCheckResponse> {
    const body = permissionCheckInput(input)
    const data = await this.request<unknown>('/api/v1/auth/me/permissions:check', { method: 'POST', json: body })
    return permissionCheckResponse(data, body)
  }

  private request<T>(path: string, options: BrowserRequestOptions = {}): Promise<T> {
    return this.authenticatedRequest('session', (issuer, token) =>
      requestJson<T>(issuer + path, { ...options, bearerToken: token }))
  }

  private async authenticatedRequest<T>(
    binding: 'session' | 'accessToken',
    send: (issuer: string, token: string) => Promise<T>,
  ): Promise<T> {
    const token = this.requireCurrentAccessToken()
    const assertOwner = this.captureOwner()
    const assertCurrent = () => {
      assertOwner()
      // Refresh can change the selected organization without replacing the session.
      if (binding === 'accessToken' && this.getAccessToken() !== token) throw new SessionInvalidatedError()
    }
    try {
      const config = await this.discover()
      assertCurrent()
      const result = await send(config.issuer, token)
      assertCurrent()
      return result
    } catch (error) {
      assertCurrent()
      throw error
    }
  }

  private requireCurrentAccessToken(): string {
    const token = this.getAccessToken()
    if (!token) {
      throw new IamApiError('Authentication is required', {
        status: 401,
        code: 'UNAUTHENTICATED',
      })
    }
    return token
  }
}
