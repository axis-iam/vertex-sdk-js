import { isInstant } from './authorization-error.js'
import { exactRecord } from './iam-client.js'
import { parseManagementJson, sendOrganizationRequest } from './organization-http.js'
import { PortalOpenApiError, PortalOpenApiTokenError } from './portal-open-api-error.js'
import { parseRoleAssignmentPage, roleAssignmentQuery, type RoleAssignmentListOptions, type RoleAssignmentPage } from './role-assignments.js'
import type { DirectoryRequest } from './user-directory-transport.js'
import { checkDirectoryEndpoint, directoryRequest, directoryToken, USERS_READ_SCOPE } from './user-directory-http.js'
import { directoryId, directoryIds, directorySearch, isUserStatus, parseUserBatch, parseUserPage, parseUserSummary } from './user-directory.js'
import type { UserBatchGetResponse, UserDirectoryRequestOptions, UserPage, UserSearchOptions, UserStatus, UserSummary } from './user-directory.js'

export { PortalOpenApiError, PortalOpenApiTokenError, USERS_READ_SCOPE }

export const PORTAL_OPEN_API_READ_SCOPE = 'portal:openapi:read'
export const PORTAL_OPEN_API_WRITE_SCOPE = 'portal:openapi:write'
export const REGISTRATION_GRANTS_READ_SCOPE = 'registration_grants:read'
export const REGISTRATION_GRANTS_WRITE_SCOPE = 'registration_grants:write'
export const REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE = 'registration_grants:redemptions:read'
export const ORGANIZATIONS_READ_SCOPE = 'organizations:read'
export const ORGANIZATIONS_WRITE_SCOPE = 'organizations:write'
export const ORGANIZATION_INVITATIONS_READ_SCOPE = 'organization_invitations:read'
export const ORGANIZATION_INVITATIONS_WRITE_SCOPE = 'organization_invitations:write'
export const ORGANIZATION_MEMBERS_READ_SCOPE = 'organization_members:read'
export const ORGANIZATION_MEMBERS_WRITE_SCOPE = 'organization_members:write'
export const ROLES_READ_SCOPE = 'roles:read'
export const ROLES_WRITE_SCOPE = 'roles:write'
export const PERMISSIONS_READ_SCOPE = 'permissions:read'
export const PERMISSIONS_WRITE_SCOPE = 'permissions:write'
export const ROLE_PERMISSIONS_READ_SCOPE = 'role_permissions:read'
export const ROLE_PERMISSIONS_WRITE_SCOPE = 'role_permissions:write'
export const ROLE_ASSIGNMENTS_READ_SCOPE = 'role_assignments:read'
export const USER_ROLES_READ_SCOPE = 'user_roles:read'
export const USER_ROLES_WRITE_SCOPE = 'user_roles:write'

export type PortalOpenApiScope =
  | typeof USERS_READ_SCOPE
  | typeof PORTAL_OPEN_API_READ_SCOPE
  | typeof PORTAL_OPEN_API_WRITE_SCOPE
  | typeof REGISTRATION_GRANTS_READ_SCOPE
  | typeof REGISTRATION_GRANTS_WRITE_SCOPE
  | typeof REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE
  | typeof ORGANIZATIONS_READ_SCOPE
  | typeof ORGANIZATIONS_WRITE_SCOPE
  | typeof ORGANIZATION_INVITATIONS_READ_SCOPE
  | typeof ORGANIZATION_INVITATIONS_WRITE_SCOPE
  | typeof ORGANIZATION_MEMBERS_READ_SCOPE
  | typeof ORGANIZATION_MEMBERS_WRITE_SCOPE
  | typeof ROLES_READ_SCOPE
  | typeof ROLES_WRITE_SCOPE
  | typeof PERMISSIONS_READ_SCOPE
  | typeof PERMISSIONS_WRITE_SCOPE
  | typeof ROLE_PERMISSIONS_READ_SCOPE
  | typeof ROLE_PERMISSIONS_WRITE_SCOPE
  | typeof ROLE_ASSIGNMENTS_READ_SCOPE
  | typeof USER_ROLES_READ_SCOPE
  | typeof USER_ROLES_WRITE_SCOPE

export type PortalOpenApiMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export interface PortalOpenApiClientConfig {
  /** IAM issuer/auth server base URL. Tokens are requested from `${issuer}/oauth2/token`. */
  issuer: string
  /** iam-portal base URL used for `/open/v1/**` management requests. */
  portalEndpoint: string
  /** M2M confidential ApplicationClient.clientId. */
  clientId: string
  /** M2M confidential ApplicationClient secret. Never expose this to browser code. */
  clientSecret: string
  /** Seconds subtracted from `expires_in` before caching a token. Defaults to 30 seconds. */
  tokenSkewSeconds?: number
  /** Fetch timeout for token and Portal API requests. Defaults to 5000ms. */
  timeoutMs?: number
}

export interface PortalOpenApiMachineToken {
  accessToken: string
  scope: PortalOpenApiScope
  expiresAtMs: number
}

export type RegistrationGrantType = 'EMAIL_LINK' | 'ACCESS_CODE' | 'ORG_INVITATION'
export type CreateRegistrationGrantType = 'EMAIL_LINK' | 'ACCESS_CODE'
export type RegistrationGrantStatus = 'ACTIVE' | 'PAUSED' | 'REDEEMED' | 'EXPIRED' | 'REVOKED'

export interface RegistrationGrant {
  id: string
  version: number
  type: RegistrationGrantType
  status: RegistrationGrantStatus
  displayName: string | null
  allowedEmail: string | null
  allowedDomain: string | null
  expiresAt: string | null
  maxUses: number | null
  usedCount: number
  sourceType: string
  createdAt: string
  updatedAt: string
  revokedAt: string | null
  revokeReason: string | null
}

export interface CreateRegistrationGrantInput {
  type: CreateRegistrationGrantType
  displayName?: string
  allowedEmail?: string
  allowedDomain?: string
  expiresAt?: string
  maxUses?: number
}

export interface CreatedRegistrationGrant {
  grant: RegistrationGrant
  registrationGrantToken?: string
  registrationAccessCode?: string
  registrationInvitationUrl?: string
  secretAlreadyIssued: boolean
}

export interface RegistrationGrantDeliveryInput {
  recipient: string
  locale?: string
  variant: 'LINK' | 'CODE'
}

export interface RegistrationGrantDelivery {
  id: string
  grantId: string
  recipient: string
  variant: 'LINK' | 'CODE'
  status: 'QUEUED' | 'SENDING' | 'DELIVERED' | 'FAILED' | 'UNKNOWN'
  failureCode: string | null
  attemptCount: number
  maxAttempts: number | null
  nextAttemptAt: string | null
  retryable: boolean
  expiresAt: string
  createdAt: string
}

export interface RegistrationGrantListOptions {
  type?: RegistrationGrantType
  status?: RegistrationGrantStatus
  search?: string
  page?: number
  size?: number
}

export interface RegistrationGrantPage {
  content: RegistrationGrant[]
  page: { size: number; number: number; totalElements: number; totalPages: number }
}

export interface RegistrationGrantRedemption {
  id: string
  result: string
  email: string | null
  authMethod: string | null
  idpId: string | null
  clientId: string | null
  redeemedAt: string
  failureReason: string | null
}

export interface RegistrationGrantRedemptionPage {
  content: RegistrationGrantRedemption[]
  page: { size: number; number: number; totalElements: number; totalPages: number }
}

export type OrganizationMemberRole = 'OWNER' | 'ADMIN' | 'MEMBER'
export type OrganizationInvitationStatus = 'PENDING' | 'ACCEPTED' | 'CANCELLED' | 'EXPIRED'
const INVITATION_DELIVERY_STATUSES = ['NOT_REQUESTED', 'QUEUED', 'SENT', 'FAILED', 'AMBIGUOUS'] as const
export type OrganizationInvitationDeliveryStatus = typeof INVITATION_DELIVERY_STATUSES[number]
export type OrganizationSortDirection = 'ASC' | 'DESC'
const ORGANIZATION_SORT_DIRECTIONS = ['ASC', 'DESC', 'asc', 'desc'] as const
type OrganizationSortDirectionInput = typeof ORGANIZATION_SORT_DIRECTIONS[number]

export interface Organization {
  id: string
  name: string
  slug: string
  version: number
  createdAt: string
  updatedAt: string
  /** Present for create/get/update responses when Portal returns an ETag. */
  etag?: string
}

type TaggedOrganization = Organization & { etag: string }

export interface CreateOrganizationInput {
  name: string
  slug: string
}

export interface UpdateOrganizationInput {
  name?: string
  slug?: string
}

export interface OrganizationListOptions {
  search?: string
  page?: number
  size?: number
  /** One of createdAt (default), updatedAt, name or slug. Empty arrays omit the parameter. */
  sort?: string | readonly string[]
  /** At most one direction. Portal defaults to descending. */
  direction?: OrganizationSortDirectionInput | readonly OrganizationSortDirectionInput[]
}

export interface OrganizationPage {
  content: Organization[]
  page: { size: number; number: number; totalElements: number; totalPages: number }
}

export interface IdempotencyOptions {
  idempotencyKey?: string
}

export interface IfMatchOptions {
  /** Strong quoted version of the target organization or membership. Omit only for an archive retry. */
  ifMatch?: string
}

export interface OrganizationInvitation {
  id: string
  email: string
  role: OrganizationMemberRole
  status: OrganizationInvitationStatus
  deliveryStatus: OrganizationInvitationDeliveryStatus
  expiresAt: string
  createdAt: string
  updatedAt: string
}

export interface CreateOrganizationInvitationInput {
  email: string
  role?: OrganizationMemberRole
  sendEmail?: boolean
}

export interface OrganizationInvitationListOptions {
  status?: OrganizationInvitationStatus
  page?: number
  size?: number
}

export interface OrganizationInvitationPage {
  content: OrganizationInvitation[]
  page: { size: number; number: number; totalElements: number; totalPages: number }
}

export interface OrganizationMember {
  membershipId: string
  userId: string
  userStatus: UserStatus
  email: string | null
  displayName: string | null
  role: OrganizationMemberRole
  joinedAt: string
  updatedAt: string
  version: number
}

export interface OrganizationMemberListOptions {
  /** Mutually exclusive with userId. */
  search?: string
  userId?: string
  userStatus?: UserStatus
  page?: number
  size?: number
}

export interface OrganizationMemberPage {
  content: OrganizationMember[]
  page: { size: number; number: number; totalElements: number; totalPages: number }
}

export interface AuthorizationPageMetadata {
  size: number
  number: number
  totalElements: number
  totalPages: number
}

export interface AuthorizationPageOptions { page?: number; size?: number }
export interface AuthorizationIdempotencyOptions { idempotencyKey?: string }

export interface Role {
  id: string
  key: string
  name: string
  description: string | null
  system: boolean
  version: number
  createdAt: string
  updatedAt: string
  etag: string
}
export interface RolePage { content: Role[]; page: AuthorizationPageMetadata }
export interface CreateRoleInput { key: string; name: string; description?: string | null }
export interface UpdateRoleInput { key?: string; name?: string; description?: string | null }

export interface Permission {
  id: string
  resource: string
  action: string
  key: string
  name: string
  description: string | null
  source: 'CODE' | 'MANUAL'
  version: number
  createdAt: string
  updatedAt: string
  etag: string
}
export interface PermissionPage { content: Permission[]; page: AuthorizationPageMetadata }
export interface CreatePermissionInput { resource: string; action: string; name: string; description?: string | null }
export interface UpdatePermissionInput { name?: string; description?: string | null }

export interface RolePermissionBinding { roleId: string; permissionId: string; createdAt: string }
export interface RolePermissionBindingPage { content: RolePermissionBinding[]; page: AuthorizationPageMetadata; etag: string }
export interface RolePermissionSet { roleId: string; permissionIds: string[]; version: number; etag: string }

export interface UserRoleCondition { expression?: string | null; description?: string | null }
export interface UserRoleAssignment {
  id: string
  userId: string
  roleId: string
  organizationId: string | null
  conditionExpression: string | null
  conditionDescription: string | null
  version: number
  createdAt: string
  updatedAt: string
  etag: string
}
export interface UserRoleAssignmentPage { content: UserRoleAssignment[]; page: AuthorizationPageMetadata }
export interface CreateUserRoleInput { roleId: string; condition?: UserRoleCondition | null }
export interface UpdateUserRoleInput { condition: UserRoleCondition | null }

interface TokenResponse {
  access_token?: string
  token_type?: string
  expires_in?: number
  scope?: string
  error?: string
  error_description?: string
}

const DEFAULT_TIMEOUT_MS = 5_000
const DEFAULT_TOKEN_SKEW_SECONDS = 30
const SUPPORTED_SCOPES = new Set<PortalOpenApiScope>([
  USERS_READ_SCOPE,
  PORTAL_OPEN_API_READ_SCOPE,
  PORTAL_OPEN_API_WRITE_SCOPE,
  REGISTRATION_GRANTS_READ_SCOPE,
  REGISTRATION_GRANTS_WRITE_SCOPE,
  REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE,
  ORGANIZATIONS_READ_SCOPE,
  ORGANIZATIONS_WRITE_SCOPE,
  ORGANIZATION_INVITATIONS_READ_SCOPE,
  ORGANIZATION_INVITATIONS_WRITE_SCOPE,
  ORGANIZATION_MEMBERS_READ_SCOPE,
  ORGANIZATION_MEMBERS_WRITE_SCOPE,
  ROLES_READ_SCOPE, ROLES_WRITE_SCOPE,
  PERMISSIONS_READ_SCOPE, PERMISSIONS_WRITE_SCOPE,
  ROLE_PERMISSIONS_READ_SCOPE, ROLE_PERMISSIONS_WRITE_SCOPE,
  ROLE_ASSIGNMENTS_READ_SCOPE,
  USER_ROLES_READ_SCOPE, USER_ROLES_WRITE_SCOPE,
])
const SUPPORTED_METHODS = new Set<PortalOpenApiMethod>(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
const PORTAL_ERROR_CODES = new Set([
  'OPEN_API_SCOPE_INSUFFICIENT',
  'OPEN_API_MACHINE_TOKEN_REQUIRED',
  'OPEN_API_INVALID_AUDIENCE',
])

/**
 * Server-side client for iam-portal `/open/v1/**`.
 *
 * This client first obtains a `client_credentials` machine token from iam-server
 * with the operation's explicit scope, then
 * sends only `Authorization: Bearer <machine_token>` to iam-portal. It is not a
 * browser/React client and must not be bundled with a public SPA.
 */
export class PortalOpenApiClient {
  private readonly issuer: string
  private readonly portalEndpoint: string
  private readonly clientId: string
  private readonly clientSecret: string
  private readonly tokenSkewSeconds: number
  private readonly timeoutMs: number
  private readonly tokenCache = new Map<PortalOpenApiScope, { token?: PortalOpenApiMachineToken }>()

  constructor(config: PortalOpenApiClientConfig) {
    if (!config.issuer?.trim()) {
      throw new Error('PortalOpenApiClient issuer is required')
    }
    if (!config.portalEndpoint?.trim()) {
      throw new Error('PortalOpenApiClient portalEndpoint is required')
    }
    if (!config.clientId?.trim() || !config.clientSecret?.trim()) {
      throw new Error('PortalOpenApiClient requires M2M clientId and clientSecret')
    }
    if (config.timeoutMs !== undefined && config.timeoutMs <= 0) {
      throw new Error('PortalOpenApiClient timeoutMs must be positive')
    }
    if (config.tokenSkewSeconds !== undefined && config.tokenSkewSeconds < 0) {
      throw new Error('PortalOpenApiClient tokenSkewSeconds must be non-negative')
    }

    this.issuer = stripTrailingSlash(config.issuer)
    this.portalEndpoint = stripTrailingSlash(config.portalEndpoint)
    this.clientId = config.clientId
    this.clientSecret = config.clientSecret
    this.tokenSkewSeconds = config.tokenSkewSeconds ?? DEFAULT_TOKEN_SKEW_SECONDS
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS
  }

  async requestJson<T>(method: PortalOpenApiMethod, path: string, body?: unknown): Promise<T> {
    const normalizedMethod = method.toUpperCase() as PortalOpenApiMethod
    if (!SUPPORTED_METHODS.has(normalizedMethod)) {
      throw new PortalOpenApiError(`Unsupported Portal Open API method: ${method}`, 0, 'invalid_portal_method', { method })
    }
    const scope = scopeForMethod(normalizedMethod)
    return this.requestJsonWithScope(method, path, scope, body)
  }

  /** Read the current application user. An invisible user raises a 404. */
  async getUser(userId: string, options: UserDirectoryRequestOptions = {}): Promise<UserSummary> {
    const id = directoryId(userId)
    return this.readDirectory('/open/v1/users/' + id, options.signal, body => parseUserSummary(body, id))
  }

  /** Read one page in Portal order, including empty pages beyond the end. */
  async searchUsers(options: UserSearchOptions = {}): Promise<UserPage> {
    const query = directorySearch(options)
    return this.readDirectory(query.path, options.signal, body => parseUserPage(body, query))
  }

  /** Resolve 1–100 IDs in one request, preserving duplicates and invisible positions. */
  async batchGetUsers(userIds: readonly string[], options: UserDirectoryRequestOptions = {}): Promise<UserBatchGetResponse> {
    const ids = directoryIds(userIds)
    return this.readDirectory('/open/v1/users:batchGet', options.signal, body => parseUserBatch(body, ids), ids)
  }

  private async readDirectory<T>(path: string, signal: AbortSignal | undefined, decode: (body: unknown) => T, userIds?: string[]): Promise<T> {
    checkDirectoryEndpoint(this.portalEndpoint)
    const token = await this.machineToken(USERS_READ_SCOPE, signal)
    const headers: Record<string, string> = { Authorization: 'Bearer ' + token.accessToken, Accept: 'application/json' }
    const init: DirectoryRequest = { method: 'GET', headers, signal }
    if (userIds) {
      init.method = 'POST'
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify({ userIds })
    }
    return directoryRequest('portal', this.portalUrl(path), init, this.timeoutMs, decode)
  }

  async listRegistrationGrants(options: RegistrationGrantListOptions = {}): Promise<RegistrationGrantPage> {
    return this.requestRegistrationGrantJson<RegistrationGrantPage>(
      'GET',
      `/open/v1/registration-grants${registrationGrantQuery(options)}`,
      REGISTRATION_GRANTS_READ_SCOPE,
    )
  }

  async createRegistrationGrant(input: CreateRegistrationGrantInput, idempotencyKey: string): Promise<CreatedRegistrationGrant> {
    const response = await this.requestJsonWithScope<unknown>(
      'POST', '/open/v1/registration-grants', REGISTRATION_GRANTS_WRITE_SCOPE, input, registrationCommandHeaders(idempotencyKey),
    )
    return parseCreatedRegistrationGrant(response)
  }

  async rotateRegistrationGrant(grantId: string, expectedVersion: number, idempotencyKey: string): Promise<CreatedRegistrationGrant> {
    const path = registrationGrantPath(grantId)
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 0) throw invalidRegistrationGrantResponse()
    const created = parseCreatedRegistrationGrant(await this.requestJsonWithScope<unknown>(
      'POST', `${path}/rotate`, REGISTRATION_GRANTS_WRITE_SCOPE, { expectedVersion }, registrationCommandHeaders(idempotencyKey),
    ))
    if (created.grant.id !== grantId) throw invalidRegistrationGrantResponse()
    return created
  }

  async deliverRegistrationGrant(grantId: string, input: RegistrationGrantDeliveryInput, idempotencyKey: string): Promise<RegistrationGrantDelivery> {
    const path = registrationGrantPath(grantId)
    if (typeof input.recipient !== 'string' || !input.recipient.trim() || (input.variant !== 'LINK' && input.variant !== 'CODE')) {
      throw invalidRegistrationGrantResponse()
    }
    const delivery = parseRegistrationGrantDelivery(await this.requestJsonWithScope<unknown>(
      'POST', `${path}/deliveries`, REGISTRATION_GRANTS_WRITE_SCOPE, input, registrationCommandHeaders(idempotencyKey),
    ))
    if (delivery.grantId !== grantId || delivery.variant !== input.variant) throw invalidRegistrationGrantResponse()
    return delivery
  }

  async getRegistrationGrantDelivery(grantId: string, deliveryId: string): Promise<RegistrationGrantDelivery> {
    const path = registrationGrantPath(grantId)
    registrationGrantPath(deliveryId)
    const delivery = parseRegistrationGrantDelivery(await this.requestJsonWithScope<unknown>(
      'GET', `${path}/deliveries/${encodeURIComponent(deliveryId)}`, REGISTRATION_GRANTS_READ_SCOPE,
    ))
    if (delivery.grantId !== grantId || delivery.id !== deliveryId) throw invalidRegistrationGrantResponse()
    return delivery
  }

  async getRegistrationGrant(grantId: string): Promise<RegistrationGrant> {
    const grant = parseRegistrationGrant(await this.requestRegistrationGrantJson<unknown>('GET', registrationGrantPath(grantId), REGISTRATION_GRANTS_READ_SCOPE))
    if (grant.id !== grantId) throw invalidRegistrationGrantResponse()
    return grant
  }

  async pauseRegistrationGrant(grantId: string): Promise<RegistrationGrant> {
    return this.requestRegistrationGrantJson('POST', `${registrationGrantPath(grantId)}/pause`, REGISTRATION_GRANTS_WRITE_SCOPE)
  }

  async resumeRegistrationGrant(grantId: string): Promise<RegistrationGrant> {
    return this.requestRegistrationGrantJson('POST', `${registrationGrantPath(grantId)}/resume`, REGISTRATION_GRANTS_WRITE_SCOPE)
  }

  async revokeRegistrationGrant(grantId: string, reason?: string): Promise<RegistrationGrant> {
    return this.requestRegistrationGrantJson(
      'POST', `${registrationGrantPath(grantId)}/revoke`, REGISTRATION_GRANTS_WRITE_SCOPE,
      reason === undefined ? undefined : { reason },
    )
  }

  async listRegistrationGrantRedemptions(grantId: string, options: Pick<RegistrationGrantListOptions, 'page' | 'size'> = {}): Promise<RegistrationGrantRedemptionPage> {
    return this.requestRegistrationGrantJson(
      'GET', `${registrationGrantPath(grantId)}/redemptions${registrationGrantQuery(options)}`,
      REGISTRATION_GRANTS_REDEMPTIONS_READ_SCOPE,
    )
  }

  /** List Application-bound Organizations with optional search, paging, and sorting. */
  async listOrganizations(options: OrganizationListOptions = {}): Promise<OrganizationPage> {
    const query = organizationQuery(options)
    const response = await this.organizationJson('GET', '/open/v1/organizations' + query.suffix, ORGANIZATIONS_READ_SCOPE)
    return parseOrganizationPage(response.body, query, parseOrganization)
  }

  /** Create an Organization. The Idempotency-Key is sent only when explicitly supplied. */
  async createOrganization(input: CreateOrganizationInput, options: IdempotencyOptions = {}): Promise<TaggedOrganization> {
    return this.requestOrganization(
      'POST', '/open/v1/organizations', ORGANIZATIONS_WRITE_SCOPE, input, idempotencyHeaders(options),
    )
  }

  /** Get one Organization scoped to the M2M token's Application. */
  async getOrganization(organizationId: string): Promise<TaggedOrganization> {
    return this.requestOrganization('GET', organizationPath(organizationId), ORGANIZATIONS_READ_SCOPE)
  }

  /** Patch an Organization using its current ETag. */
  async updateOrganization(organizationId: string, input: UpdateOrganizationInput, options: IfMatchOptions): Promise<TaggedOrganization> {
    return this.requestOrganization(
      'PATCH', organizationPath(organizationId), ORGANIZATIONS_WRITE_SCOPE, input, organizationIfMatch(options?.ifMatch),
    )
  }

  /** First deletion requires the current ETag. Only an already archived Organization permits a headerless retry. */
  async deleteOrganization(organizationId: string, options: IfMatchOptions = {}): Promise<void> {
    const { ifMatch } = options
    await this.requestDelete(
      organizationPath(organizationId), ORGANIZATIONS_WRITE_SCOPE,
      ifMatch === undefined ? undefined : organizationIfMatch(ifMatch),
    )
  }

  /** List Organization invitations, including delivery and lifecycle state. */
  async listOrganizationInvitations(organizationId: string, options: OrganizationInvitationListOptions = {}): Promise<OrganizationInvitationPage> {
    const query = organizationInvitationQuery(options)
    const path = organizationPath(organizationId) + '/invitations' + query.suffix
    const response = await this.organizationJson('GET', path, ORGANIZATION_INVITATIONS_READ_SCOPE)
    const result = parseOrganizationPage(response.body, query, parseOrganizationInvitation)
    if (query.status !== undefined && result.content.some(row => row.status !== query.status)) {
      throw invalidOrganizationManagementResponse()
    }
    return result
  }

  /** Create an Organization invitation. No raw invitation proof is exposed by this helper. */
  async createOrganizationInvitation(organizationId: string, input: CreateOrganizationInvitationInput, options: IdempotencyOptions = {}): Promise<OrganizationInvitation> {
    const response = await this.organizationJson('POST', organizationPath(organizationId) + '/invitations',
      ORGANIZATION_INVITATIONS_WRITE_SCOPE, { body: input, headers: idempotencyHeaders(options), status: 201 })
    return parseOrganizationInvitation(response.body)
  }

  async getOrganizationInvitation(organizationId: string, invitationId: string): Promise<OrganizationInvitation> {
    const response = await this.organizationJson(
      'GET', organizationInvitationPath(organizationId, invitationId), ORGANIZATION_INVITATIONS_READ_SCOPE,
    )
    return parseOrganizationInvitation(response.body, invitationId)
  }

  /** Resend a pending invitation. A 429 exposes its Retry-After header on PortalOpenApiError. */
  async resendOrganizationInvitation(organizationId: string, invitationId: string): Promise<OrganizationInvitation> {
    const response = await this.organizationJson('POST', organizationInvitationPath(organizationId, invitationId) + '/resend',
      ORGANIZATION_INVITATIONS_WRITE_SCOPE)
    return parseOrganizationInvitation(response.body, invitationId)
  }

  /** Cancel an invitation. Portal owns terminal-state/idempotency semantics. */
  async cancelOrganizationInvitation(organizationId: string, invitationId: string): Promise<void> {
    await this.requestDelete(organizationInvitationPath(organizationId, invitationId), ORGANIZATION_INVITATIONS_WRITE_SCOPE)
  }

  async listOrganizationMembers(organizationId: string, options: OrganizationMemberListOptions = {}): Promise<OrganizationMemberPage> {
    const query = organizationMemberQuery(options)
    const path = organizationPath(organizationId) + '/members' + query.suffix
    return this.memberRequest(path, body => parseOrganizationMemberPage(body, query))
  }

  /** Return null only for a valid empty page in a visible organization. */
  async getMembershipByUser(organizationId: string, userId: string): Promise<OrganizationMember | null> {
    const { content } = await this.listOrganizationMembers(organizationId, { userId: directoryId(userId), page: 0, size: 2 })
    return content.length === 0 ? null : content[0]
  }

  async getOrganizationMember(organizationId: string, membershipId: string): Promise<OrganizationMember> {
    return this.memberRequest(organizationMemberPath(organizationId, membershipId),
      body => parseOrganizationMember(body, membershipId))
  }

  /** Change a member's role using the quoted version of this membership. */
  async updateOrganizationMemberRole(organizationId: string, membershipId: string, role: OrganizationMemberRole, options: IfMatchOptions): Promise<OrganizationMember> {
    const path = organizationMemberPath(organizationId, membershipId)
    const headers = organizationIfMatch(options?.ifMatch)
    return this.memberRequest(path, body => {
      const member = parseOrganizationMember(body, membershipId)
      if (member.role !== role) throw invalidOrganizationManagementResponse()
      return member
    }, { role, headers })
  }

  private async memberRequest<T>(path: string, decode: (body: unknown) => T,
    change?: { role: OrganizationMemberRole; headers: Record<string, string> }): Promise<T> {
    checkDirectoryEndpoint(this.portalEndpoint)
    const scope = change ? ORGANIZATION_MEMBERS_WRITE_SCOPE : ORGANIZATION_MEMBERS_READ_SCOPE
    const headers = await this.portalHeaders(scope, change?.headers)
    headers.Accept = 'application/json'
    const init: DirectoryRequest = { method: 'GET', headers }
    if (change) {
      init.method = 'PATCH'
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify({ role: change.role })
    }
    return directoryRequest('member', this.portalUrl(path), init, this.timeoutMs, decode)
  }

  /** Remove an Organization member. Last-owner conflicts remain typed Portal errors. */
  async removeOrganizationMember(organizationId: string, membershipId: string): Promise<void> {
    await this.requestDelete(organizationMemberPath(organizationId, membershipId), ORGANIZATION_MEMBERS_WRITE_SCOPE)
  }

  async listRoles(options: AuthorizationPageOptions = {}): Promise<RolePage> {
    return parseRolePage(await this.requestJsonWithScope('GET', `/open/v1/roles${authorizationPageQuery(options)}`, ROLES_READ_SCOPE))
  }

  async getRole(roleId: string): Promise<Role> {
    const role = await this.requestAuthorizationObject('GET', authorizationPath('roles', roleId), ROLES_READ_SCOPE, undefined, parseRole)
    return requireAuthorizationIdentity(role, role.id, roleId)
  }

  async createRole(input: CreateRoleInput, options: AuthorizationIdempotencyOptions = {}): Promise<Role> {
    return this.requestAuthorizationObject('POST', '/open/v1/roles', ROLES_WRITE_SCOPE, input, parseRole, idempotencyHeaders(options))
  }

  async updateRole(roleId: string, input: UpdateRoleInput, ifMatch: string): Promise<Role> {
    const role = await this.requestAuthorizationObject('PATCH', authorizationPath('roles', roleId), ROLES_WRITE_SCOPE, input, parseRole, requiredIfMatchHeaders(ifMatch))
    return requireAuthorizationIdentity(role, role.id, roleId)
  }

  async deleteRole(roleId: string, ifMatch: string): Promise<void> {
    await this.requestDelete(authorizationPath('roles', roleId), ROLES_WRITE_SCOPE, requiredIfMatchHeaders(ifMatch))
  }

  async listPermissions(options: AuthorizationPageOptions = {}): Promise<PermissionPage> {
    return parsePermissionPage(await this.requestJsonWithScope('GET', `/open/v1/permissions${authorizationPageQuery(options)}`, PERMISSIONS_READ_SCOPE))
  }

  async getPermission(permissionId: string): Promise<Permission> {
    const permission = await this.requestAuthorizationObject('GET', authorizationPath('permissions', permissionId), PERMISSIONS_READ_SCOPE, undefined, parsePermission)
    return requireAuthorizationIdentity(permission, permission.id, permissionId)
  }

  async createPermission(input: CreatePermissionInput, options: AuthorizationIdempotencyOptions = {}): Promise<Permission> {
    validatePermissionGrant(input.resource, input.action)
    return this.requestAuthorizationObject('POST', '/open/v1/permissions', PERMISSIONS_WRITE_SCOPE, input, parsePermission, idempotencyHeaders(options))
  }

  async updatePermission(permissionId: string, input: UpdatePermissionInput, ifMatch: string): Promise<Permission> {
    const permission = await this.requestAuthorizationObject('PATCH', authorizationPath('permissions', permissionId), PERMISSIONS_WRITE_SCOPE, input, parsePermission, requiredIfMatchHeaders(ifMatch))
    return requireAuthorizationIdentity(permission, permission.id, permissionId)
  }

  async deletePermission(permissionId: string, ifMatch: string): Promise<void> {
    await this.requestDelete(authorizationPath('permissions', permissionId), PERMISSIONS_WRITE_SCOPE, requiredIfMatchHeaders(ifMatch))
  }

  async listRolePermissions(roleId: string, options: AuthorizationPageOptions = {}): Promise<RolePermissionBindingPage> {
    const response = await this.requestJsonWithScopeResponse<unknown>('GET', `${authorizationPath('roles', roleId)}/permissions${authorizationPageQuery(options)}`, ROLE_PERMISSIONS_READ_SCOPE)
    const page = parseRolePermissionBindingPage(response.body)
    if (page.content.some((binding) => binding.roleId !== roleId)) throw invalidAuthorizationResponse()
    return { ...page, etag: requiredEtag(response.etag) }
  }

  async replaceRolePermissions(roleId: string, permissionIds: string[], ifMatch: string): Promise<RolePermissionSet> {
    permissionIds.forEach((id) => authorizationId(id, 'permission'))
    const result = await this.requestAuthorizationObject('PUT', `${authorizationPath('roles', roleId)}/permissions`, ROLE_PERMISSIONS_WRITE_SCOPE, { permissionIds }, parseRolePermissionSet, requiredIfMatchHeaders(ifMatch))
    return requireAuthorizationIdentity(result, result.roleId, roleId)
  }

  /** Read one page of assignments in Portal order. Membership and effective access require separate checks. */
  async listRoleAssignments(roleId: string, options: RoleAssignmentListOptions = {}): Promise<RoleAssignmentPage> {
    const query = roleAssignmentQuery(roleId, options)
    checkDirectoryEndpoint(this.portalEndpoint)
    const token = await this.machineToken(ROLE_ASSIGNMENTS_READ_SCOPE, query.signal)
    const headers = { Authorization: 'Bearer ' + token.accessToken, Accept: 'application/json' }
    return directoryRequest('assignment', this.portalUrl(query.path), { method: 'GET', headers, signal: query.signal },
      this.timeoutMs, body => parseRoleAssignmentPage(body, query))
  }

  async listUserRoles(userId: string, options: AuthorizationPageOptions = {}): Promise<UserRoleAssignmentPage> {
    const page = parseUserRoleAssignmentPage(await this.requestJsonWithScope('GET', `${authorizationUserRolePath(userId)}${authorizationPageQuery(options)}`, USER_ROLES_READ_SCOPE))
    if (page.content.some((assignment) => assignment.userId !== userId)) throw invalidAuthorizationResponse()
    return page
  }

  async createUserRole(userId: string, input: CreateUserRoleInput, options: AuthorizationIdempotencyOptions = {}): Promise<UserRoleAssignment> {
    authorizationId(input.roleId, 'role')
    const assignment = await this.requestAuthorizationObject('POST', authorizationUserRolePath(userId), USER_ROLES_WRITE_SCOPE, input, parseUserRoleAssignment, idempotencyHeaders(options))
    if (assignment.userId !== userId || assignment.roleId !== input.roleId) throw invalidAuthorizationResponse()
    return assignment
  }

  async updateUserRole(userId: string, assignmentId: string, input: UpdateUserRoleInput, ifMatch: string): Promise<UserRoleAssignment> {
    const assignment = await this.requestAuthorizationObject('PATCH', `${authorizationUserRolePath(userId)}/${authorizationId(assignmentId, 'assignment')}`, USER_ROLES_WRITE_SCOPE, input, parseUserRoleAssignment, requiredIfMatchHeaders(ifMatch))
    if (assignment.userId !== userId || assignment.id !== assignmentId) throw invalidAuthorizationResponse()
    return assignment
  }

  async deleteUserRole(userId: string, assignmentId: string, ifMatch: string): Promise<void> {
    const path = `${authorizationUserRolePath(userId)}/${authorizationId(assignmentId, 'assignment')}`
    await this.requestDelete(path, USER_ROLES_WRITE_SCOPE, requiredIfMatchHeaders(ifMatch))
  }

  private async requestAuthorizationObject<T>(method: PortalOpenApiMethod, path: string, scope: PortalOpenApiScope, body: unknown, parser: (value: unknown, etag: string) => T, headers?: Record<string, string>): Promise<T> {
    const response = await this.requestJsonWithScopeResponse<unknown>(method, path, scope, body, headers)
    return parser(response.body, requiredEtag(response.etag))
  }

  private async requestRegistrationGrantJson<T>(method: PortalOpenApiMethod, path: string, scope: PortalOpenApiScope, body?: unknown): Promise<T> {
    return this.requestJsonWithScope(method, path, scope, body)
  }

  private async requestOrganization(method: DirectoryRequest['method'], path: string, scope: PortalOpenApiScope,
    body?: unknown, headers?: Record<string, string>): Promise<TaggedOrganization> {
    const response = await this.organizationJson(method, path, scope, {
      body, headers, tagged: true, status: method === 'POST' ? 201 : 200,
    })
    const organization = parseOrganization(response.body)
    if (response.etag !== '"' + organization.version + '"' ||
        (method !== 'POST' && path.toLowerCase() !== organizationPath(organization.id))) {
      throw invalidOrganizationManagementResponse()
    }
    return { ...organization, etag: response.etag }
  }

  private async organizationJson(method: DirectoryRequest['method'], path: string, scope: PortalOpenApiScope,
    options: { body?: unknown; headers?: Record<string, string>; tagged?: boolean; status?: 200 | 201 } = {}) {
    checkDirectoryEndpoint(this.portalEndpoint)
    const url = this.portalUrl(path)
    const headers = await this.portalHeaders(scope, options.headers)
    headers.Accept = 'application/json'
    const init: DirectoryRequest = { method, headers }
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify(options.body)
    }
    return this.withTimeout(async signal => {
      const response = await sendOrganizationRequest(url, { ...init, signal }, options.tagged === true)
        .catch(() => {
          if (signal.aborted) throw signal.reason
          throw new TypeError('Organization request failed')
        })
      const { status, retryAfter, etag } = response
      if (status < 200 || status >= 300) {
        const bytes = await response.arrayBuffer().catch(() => null)
        const error = new Response(status === 304 ? null : bytes, {
          status, headers: retryAfter === undefined ? {} : { 'Retry-After': retryAfter },
        })
        throw await this.portalError(error)
      }
      const bytes = await response.arrayBuffer().catch(() => {
        if (signal.aborted) throw signal.reason
        throw invalidOrganizationManagementResponse()
      })
      if (status !== (options.status ?? 200)) throw invalidOrganizationManagementResponse()
      try {
        const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
        return { body: parseManagementJson(text), etag }
      } catch {
        throw invalidOrganizationManagementResponse()
      }
    })
  }

  private async requestJsonWithScope<T>(method: PortalOpenApiMethod, path: string, scope: PortalOpenApiScope, body?: unknown, extraHeaders?: Record<string, string>): Promise<T> {
    return (await this.requestJsonWithScopeResponse<T>(method, path, scope, body, extraHeaders)).body
  }

  private async portalHeaders(scope: PortalOpenApiScope, extraHeaders?: Record<string, string>): Promise<Record<string, string>> {
    const token = await this.getMachineToken(scope)
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token.accessToken}`,
    }
    for (const [key, value] of Object.entries(extraHeaders ?? {})) {
      if (isForbiddenResourceHeader(key)) {
        throw new PortalOpenApiError(`Portal Open API header is managed by the SDK: ${key}`, 0, 'invalid_portal_header', { header: key })
      }
      headers[key] = value
    }
    return headers
  }

  private async requestDelete(path: string, scope: PortalOpenApiScope, extraHeaders?: Record<string, string>): Promise<void> {
    const url = this.portalUrl(path)
    const headers = await this.portalHeaders(scope, extraHeaders)
    const init: RequestInit & { duplex: 'half' } = {
      method: 'DELETE', headers, redirect: 'manual',
      // An empty one-shot stream keeps the wire body empty and prevents Node fetch replaying a 421.
      body: new Blob().stream(),
      duplex: 'half',
    }
    await this.withTimeout(async signal => {
      const response = await fetch(url, { ...init, signal })
      if (response.status !== 204) throw await this.deleteError(response)
    })
  }

  private async deleteError(response: Response): Promise<PortalOpenApiError> {
    try {
      if (response.status >= 400) return await this.portalError(response)
      // A redirect or unexpected success body is not a Portal error envelope.
      await response.body?.cancel()
    } catch {
      // A truncated or timed-out body still leaves a usable HTTP status and retry hint.
    }
    return new PortalOpenApiError(
      `Expected HTTP 204 for Portal deletion, received HTTP ${response.status}`,
      response.status, response.ok ? 'invalid_delete_response' : `HTTP_${response.status}`,
      undefined, response.headers.get('Retry-After') ?? undefined,
    )
  }

  private async requestJsonWithScopeResponse<T>(method: PortalOpenApiMethod, path: string, scope: PortalOpenApiScope, body?: unknown, extraHeaders?: Record<string, string>): Promise<{ body: T; etag?: string }> {
    const normalizedMethod = method.toUpperCase() as PortalOpenApiMethod
    if (!SUPPORTED_METHODS.has(normalizedMethod)) {
      throw new PortalOpenApiError(`Unsupported Portal Open API method: ${method}`, 0, 'invalid_portal_method', { method })
    }
    const url = this.portalUrl(path)
    const headers = await this.portalHeaders(scope, extraHeaders)
    const init: RequestInit = {
      method: normalizedMethod,
      headers,
    }

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify(body)
    }

    const response = await this.withTimeout(signal => fetch(url, { ...init, signal }))
    if (!response.ok) {
      throw await this.portalError(response)
    }

    if (response.status === 204) {
      return { body: undefined as T }
    }

    const text = await response.text()
    if (!text) {
      return { body: undefined as T, etag: response.headers.get('ETag') ?? undefined }
    }
    return { body: JSON.parse(text) as T, etag: response.headers.get('ETag') ?? undefined }
  }

  async getMachineToken(scope: PortalOpenApiScope): Promise<PortalOpenApiMachineToken> {
    // Keep the cached credentials private even if a caller mutates its returned token.
    return { ...await this.machineToken(scope) }
  }

  private async machineToken(scope: PortalOpenApiScope, signal?: AbortSignal): Promise<PortalOpenApiMachineToken> {
    this.assertSupportedScope(scope)

    // Clearing a scope detaches its entry, including any issuance still in flight.
    let entry = this.tokenCache.get(scope)
    if (!entry) {
      entry = {}
      this.tokenCache.set(scope, entry)
    }
    if (entry.token && entry.token.expiresAtMs > Date.now()) {
      return entry.token
    }

    const token = await this.requestMachineToken(scope, signal)
    entry.token = token
    return token
  }

  clearTokenCache(scope?: PortalOpenApiScope): void {
    if (scope) {
      this.tokenCache.delete(scope)
      return
    }
    this.tokenCache.clear()
  }

  private async requestMachineToken(scope: PortalOpenApiScope, signal?: AbortSignal): Promise<PortalOpenApiMachineToken> {
    const body = new URLSearchParams()
    body.set('grant_type', 'client_credentials')
    body.set('scope', scope)

    const url = this.issuer + '/oauth2/token'
    const init = {
      method: 'POST' as const,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${encodeBasicAuth(this.clientId, this.clientSecret)}`,
      },
      body: body.toString(),
    }
    if (scope === USERS_READ_SCOPE || scope === ROLE_ASSIGNMENTS_READ_SCOPE ||
        scope === ORGANIZATION_MEMBERS_READ_SCOPE || scope === ORGANIZATION_MEMBERS_WRITE_SCOPE) {
      checkDirectoryEndpoint(this.issuer)
      const token = await directoryRequest('token', url, { ...init, signal }, this.timeoutMs, value => directoryToken(value, scope))
      return this.expiringToken(scope, token.accessToken, token.expiresIn)
    }

    const response = await this.withTimeout(signal => fetch(url, { ...init, signal }))
    const payload = await parseTokenResponse(response)
    if (!response.ok) {
      throw new PortalOpenApiTokenError(
        payload.error_description || payload.error || `Token request failed with HTTP ${response.status}`,
        payload.error || 'token_request_failed',
        response.status,
        payload,
      )
    }

    if (!payload.access_token || !payload.access_token.trim()) {
      throw new PortalOpenApiTokenError('Token response is missing access_token', 'missing_bearer_token', response.status, payload)
    }
    if (payload.token_type?.toLowerCase() !== 'bearer') {
      throw new PortalOpenApiTokenError('Token response is missing bearer token_type', 'missing_bearer_token', response.status, payload)
    }
    if (typeof payload.expires_in !== 'number' || !Number.isFinite(payload.expires_in) || payload.expires_in <= 0) {
      throw new PortalOpenApiTokenError('Token response is missing positive expires_in', 'invalid_token_response', response.status, payload)
    }

    const responseScopes = new Set((payload.scope ?? scope).split(/\s+/).filter(Boolean))
    if (!responseScopes.has(scope)) {
      throw new PortalOpenApiTokenError(`Token response does not include requested scope ${scope}`, 'invalid_scope', response.status, payload)
    }

    return this.expiringToken(scope, payload.access_token, payload.expires_in)
  }

  private expiringToken(scope: PortalOpenApiScope, accessToken: string, expiresIn: number): PortalOpenApiMachineToken {
    const ttlMs = Math.max((expiresIn - this.tokenSkewSeconds) * 1000, 0)
    return {
      accessToken,
      scope,
      expiresAtMs: Date.now() + ttlMs,
    }
  }

  private assertSupportedScope(scope: string): asserts scope is PortalOpenApiScope {
    if (!scope) {
      throw new PortalOpenApiTokenError('Portal Open API token requests require an explicit scope', 'invalid_scope')
    }
    if (!SUPPORTED_SCOPES.has(scope as PortalOpenApiScope)) {
      throw new PortalOpenApiTokenError(`Unsupported Portal Open API scope: ${scope}`, 'invalid_scope')
    }
  }

  private portalUrl(path: string): string {
    if (!path.startsWith('/open/v1/')) {
      throw new PortalOpenApiError('Portal Open API path must start with /open/v1/', 0, 'invalid_portal_path', { path })
    }
    return `${this.portalEndpoint}${path}`
  }

  private async withTimeout<T>(request: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      return await request(controller.signal)
    } finally {
      clearTimeout(timer)
    }
  }

  private async portalError(response: Response): Promise<PortalOpenApiError> {
    const details = await parseResponseBody(response)
    const code = extractErrorCode(details) ?? `HTTP_${response.status}`
    const message = PORTAL_ERROR_CODES.has(code)
      ? code
      : extractErrorMessage(details) ?? `Portal Open API request failed with HTTP ${response.status}`
    return new PortalOpenApiError(message, response.status, code, details, response.headers.get('Retry-After') ?? undefined)
  }
}

function registrationGrantPath(grantId: string): string {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[157][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(grantId)) {
    throw new PortalOpenApiError('Registration grant id must be a UUID', 0, 'invalid_registration_grant_id')
  }
  return `/open/v1/registration-grants/${encodeURIComponent(grantId)}`
}

function registrationGrantQuery(options: RegistrationGrantListOptions | Pick<RegistrationGrantListOptions, 'page' | 'size'>): string {
  const params = new URLSearchParams()
  if ('type' in options && options.type !== undefined) params.set('type', options.type)
  if ('status' in options && options.status !== undefined) params.set('status', options.status)
  if ('search' in options && options.search !== undefined) params.set('search', options.search)
  if (options.page !== undefined) params.set('page', String(options.page))
  if (options.size !== undefined) params.set('size', String(options.size))
  const query = params.toString()
  return query ? `?${query}` : ''
}

function organizationPath(organizationId: string): string {
  return `/open/v1/organizations/${organizationIdPathSegment(organizationId, 'organization')}`
}

function organizationInvitationPath(organizationId: string, invitationId: string): string {
  return `${organizationPath(organizationId)}/invitations/${organizationIdPathSegment(invitationId, 'invitation')}`
}

function organizationMemberPath(organizationId: string, membershipId: string): string {
  return `${organizationPath(organizationId)}/members/${organizationIdPathSegment(membershipId, 'membership')}`
}

function organizationIdPathSegment(value: string, resource: string): string {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)) {
    throw new PortalOpenApiError(`${resource[0]?.toUpperCase()}${resource.slice(1)} id must be a UUID`, 0, `invalid_${resource}_id`)
  }
  return encodeURIComponent(value)
}

function organizationQuery(options: OrganizationListOptions) {
  const params = new URLSearchParams()
  if (options.search !== undefined) params.set('search', options.search)
  const paging = organizationPaging(params, options)
  const sort = organizationSortValue('sort', options.sort, ['createdAt', 'updatedAt', 'name', 'slug'])
  const direction = organizationSortValue('direction', options.direction, ORGANIZATION_SORT_DIRECTIONS)
  if (sort !== undefined) params.set('sort', sort)
  if (direction !== undefined) params.set('direction', direction.toLowerCase())
  return { ...paging, suffix: organizationQuerySuffix(params) }
}

function organizationInvitationQuery({ status, page, size }: OrganizationInvitationListOptions) {
  const params = new URLSearchParams()
  if (status !== undefined) params.set('status', status)
  const paging = organizationPaging(params, { page, size })
  return { ...paging, status, suffix: organizationQuerySuffix(params) }
}

function organizationPaging(params: URLSearchParams, { page, size }: { page?: number; size?: number }) {
  if (page !== undefined) params.set('page', String(page))
  if (size !== undefined) params.set('size', String(size))
  return { number: page ?? 0, size: size ?? 20 }
}

function organizationQuerySuffix(params: URLSearchParams): string {
  const query = params.toString()
  return query ? '?' + query : ''
}

function organizationMemberQuery(options: OrganizationMemberListOptions) {
  const { search, userId: rawId, userStatus, page, size } = options
  const userId = rawId === undefined ? undefined : directoryId(rawId)
  if ((search !== undefined && (typeof search !== 'string' || userId !== undefined)) ||
      (userStatus !== undefined && !isUserStatus(userStatus))) {
    throw new PortalOpenApiError('Invalid organization member filters', 0, 'invalid_organization_query')
  }
  const params = new URLSearchParams()
  if (search !== undefined) params.set('search', search)
  if (userId !== undefined) params.set('userId', userId)
  if (userStatus !== undefined) params.set('userStatus', userStatus)
  const paging = organizationPaging(params, { page, size })
  return { ...paging, userId, userStatus, suffix: organizationQuerySuffix(params) }
}

function organizationSortValue(key: string, input: unknown, allowed: readonly string[]): string | undefined {
  if (input === undefined) return undefined
  const values = Array.isArray(input) ? input : [input]
  if (values.length === 0) return undefined
  const value: unknown = values[0]
  if (values.length !== 1 || typeof value !== 'string' || !allowed.includes(value)) {
    throw new PortalOpenApiError(
      `${key} must contain one of ${allowed.join(', ')}`, 0, 'invalid_organization_query',
    )
  }
  return value
}

function idempotencyHeaders(options: IdempotencyOptions): Record<string, string> | undefined {
  return options.idempotencyKey === undefined ? undefined : { 'Idempotency-Key': options.idempotencyKey }
}

function organizationIfMatch(value: unknown): Record<string, string> {
  if (typeof value !== 'string' || !/^"(?:0|[1-9][0-9]{0,18})"$/.test(value) ||
      BigInt(value.slice(1, -1)) > 9223372036854775807n) {
    throw new PortalOpenApiError('If-Match must be a strong quoted version from 0 to 9223372036854775807', 0, 'invalid_if_match')
  }
  return { 'If-Match': value }
}

function requiredIfMatchHeaders(ifMatch: string): Record<string, string> {
  if (!/^"\d+"$/.test(ifMatch)) throw invalidAuthorizationResponse('If-Match must be a strong quoted numeric ETag')
  return { 'If-Match': ifMatch }
}

function requiredEtag(etag: string | undefined): string {
  if (etag === undefined || !/^"\d+"$/.test(etag)) throw invalidAuthorizationResponse('Missing or malformed strong ETag')
  return etag
}

function authorizationPageQuery(options: AuthorizationPageOptions): string {
  const page = options.page ?? 0
  const size = options.size ?? 20
  if (!Number.isInteger(page) || page < 0 || !Number.isInteger(size) || size < 1 || size > 100) {
    throw invalidAuthorizationResponse('page must be non-negative and size must be between 1 and 100')
  }
  return `?page=${page}&size=${size}`
}

function authorizationId(value: string, resource: string): string {
  if (!isCanonicalUuid(value)) {
    throw new PortalOpenApiError(`${resource} id must be a UUID`, 0, `invalid_${resource}_id`)
  }
  return encodeURIComponent(value)
}

function authorizationPath(resource: 'roles' | 'permissions', id: string): string {
  return `/open/v1/${resource}/${authorizationId(id, resource === 'roles' ? 'role' : 'permission')}`
}

function authorizationUserRolePath(userId: string): string {
  return `/open/v1/users/${authorizationId(userId, 'user')}/roles`
}

function validatePermissionGrant(resource: string, action: string): void {
  const segment = /^(?:\*|[a-z0-9_-]{1,128})$/
  if (!segment.test(resource) || !segment.test(action) || (resource === '*' && action !== '*')) {
    throw new PortalOpenApiError('Invalid permission grant', 0, 'invalid_permission_key')
  }
}

function authorizationRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalidAuthorizationResponse()
  return value as Record<string, unknown>
}

function requireAuthorizationIdentity<T>(value: T, actual: string, expected: string): T {
  if (actual !== expected) throw invalidAuthorizationResponse()
  return value
}

function authorizationString(payload: Record<string, unknown>, field: string): string {
  const value = payload[field]
  if (typeof value !== 'string' || value.length === 0) throw invalidAuthorizationResponse()
  return value
}

function authorizationNullableString(payload: Record<string, unknown>, field: string): string | null {
  const value = payload[field]
  if (value !== null && typeof value !== 'string') throw invalidAuthorizationResponse()
  return value
}

function authorizationNumber(payload: Record<string, unknown>, field: string): number {
  const value = payload[field]
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw invalidAuthorizationResponse()
  return value
}

function authorizationTimestamp(payload: Record<string, unknown>, field: string): string {
  const value = authorizationString(payload, field)
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/.exec(value)
  const parsed = new Date(value)
  if (!match || Number.isNaN(parsed.getTime())
    || parsed.getUTCFullYear() !== Number(match[1]) || parsed.getUTCMonth() + 1 !== Number(match[2])
    || parsed.getUTCDate() !== Number(match[3]) || parsed.getUTCHours() !== Number(match[4])
    || parsed.getUTCMinutes() !== Number(match[5]) || parsed.getUTCSeconds() !== Number(match[6])) throw invalidAuthorizationResponse()
  return value
}

function parseAuthorizationPageMetadata(value: unknown, contentLength: number): AuthorizationPageMetadata {
  const payload = authorizationRecord(value)
  const page = { size: authorizationNumber(payload, 'size'), number: authorizationNumber(payload, 'number'), totalElements: authorizationNumber(payload, 'totalElements'), totalPages: authorizationNumber(payload, 'totalPages') }
  const expectedPages = page.size > 0 ? Math.ceil(page.totalElements / page.size) : -1
  const expectedContent = page.totalElements === 0 ? 0 : Math.min(page.size, page.totalElements - page.number * page.size)
  if (page.size < 1 || page.size > 100 || contentLength > page.size || contentLength > page.totalElements
    || page.totalPages !== expectedPages || (page.totalElements === 0 ? page.number !== 0 : page.number >= page.totalPages)
    || contentLength !== expectedContent) throw invalidAuthorizationResponse()
  return page
}

function parseRole(value: unknown, etag = ''): Role {
  const p = authorizationRecord(value)
  if (typeof p.system !== 'boolean') throw invalidAuthorizationResponse()
  return { id: authorizationUuid(p, 'id'), key: authorizationString(p, 'key'), name: authorizationString(p, 'name'), description: authorizationNullableString(p, 'description'), system: p.system, version: authorizationNumber(p, 'version'), createdAt: authorizationTimestamp(p, 'createdAt'), updatedAt: authorizationTimestamp(p, 'updatedAt'), etag }
}

function parseRolePage(value: unknown): RolePage {
  const p = authorizationRecord(value)
  if (!Array.isArray(p.content)) throw invalidAuthorizationResponse()
  return { content: p.content.map((item) => parseRole(item)), page: parseAuthorizationPageMetadata(p.page, p.content.length) }
}

function parsePermission(value: unknown, etag = ''): Permission {
  const p = authorizationRecord(value)
  const resource = authorizationString(p, 'resource'); const action = authorizationString(p, 'action')
  try { validatePermissionGrant(resource, action) } catch { throw invalidAuthorizationResponse() }
  const key = authorizationString(p, 'key')
  if (key !== `${resource}:${action}`) throw invalidAuthorizationResponse()
  const source = authorizationString(p, 'source')
  if (source !== 'CODE' && source !== 'MANUAL') throw invalidAuthorizationResponse()
  return { id: authorizationUuid(p, 'id'), resource, action, key, name: authorizationString(p, 'name'), description: authorizationNullableString(p, 'description'), source, version: authorizationNumber(p, 'version'), createdAt: authorizationTimestamp(p, 'createdAt'), updatedAt: authorizationTimestamp(p, 'updatedAt'), etag }
}

function parsePermissionPage(value: unknown): PermissionPage {
  const p = authorizationRecord(value)
  if (!Array.isArray(p.content)) throw invalidAuthorizationResponse()
  return { content: p.content.map((item) => parsePermission(item)), page: parseAuthorizationPageMetadata(p.page, p.content.length) }
}

function parseRolePermissionBinding(value: unknown): RolePermissionBinding {
  const p = authorizationRecord(value)
  return { roleId: authorizationUuid(p, 'roleId'), permissionId: authorizationUuid(p, 'permissionId'), createdAt: authorizationTimestamp(p, 'createdAt') }
}

function parseRolePermissionBindingPage(value: unknown): Omit<RolePermissionBindingPage, 'etag'> {
  const p = authorizationRecord(value)
  if (!Array.isArray(p.content)) throw invalidAuthorizationResponse()
  return { content: p.content.map(parseRolePermissionBinding), page: parseAuthorizationPageMetadata(p.page, p.content.length) }
}

function parseRolePermissionSet(value: unknown, etag: string): RolePermissionSet {
  const p = authorizationRecord(value)
  if (!Array.isArray(p.permissionIds) || p.permissionIds.some((id) => typeof id !== 'string' || !isCanonicalUuid(id))) throw invalidAuthorizationResponse()
  return { roleId: authorizationUuid(p, 'roleId'), permissionIds: p.permissionIds, version: authorizationNumber(p, 'version'), etag }
}

function parseUserRoleAssignment(value: unknown, etag = ''): UserRoleAssignment {
  const p = authorizationRecord(value)
  const organizationId = p.organizationId
  if (organizationId !== null && (typeof organizationId !== 'string' || !isCanonicalUuid(organizationId))) throw invalidAuthorizationResponse()
  return { id: authorizationUuid(p, 'id'), userId: authorizationUuid(p, 'userId'), roleId: authorizationUuid(p, 'roleId'), organizationId, conditionExpression: authorizationNullableString(p, 'conditionExpression'), conditionDescription: authorizationNullableString(p, 'conditionDescription'), version: authorizationNumber(p, 'version'), createdAt: authorizationTimestamp(p, 'createdAt'), updatedAt: authorizationTimestamp(p, 'updatedAt'), etag }
}

function parseUserRoleAssignmentPage(value: unknown): UserRoleAssignmentPage {
  const p = authorizationRecord(value)
  if (!Array.isArray(p.content)) throw invalidAuthorizationResponse()
  return { content: p.content.map((item) => parseUserRoleAssignment(item)), page: parseAuthorizationPageMetadata(p.page, p.content.length) }
}

function authorizationUuid(payload: Record<string, unknown>, field: string): string {
  const value = authorizationString(payload, field)
  if (!isCanonicalUuid(value)) throw invalidAuthorizationResponse()
  return value
}

function isCanonicalUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value)
}

function invalidAuthorizationResponse(message = 'Invalid authorization management response'): PortalOpenApiError {
  return new PortalOpenApiError(message, 0, 'invalid_authorization_response')
}

function isForbiddenResourceHeader(key: string): boolean {
  return ['authorization', 'x-iam-client-id', 'x-application-id', 'x-app-key'].includes(key.toLowerCase())
}

// OpenOrgService uses String.isBlank(), whose whitespace differs from JavaScript's trim().
const JAVA_BLANK = /^[\t-\r\u001c-\u0020\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]*$/u

function parseOrganization(value: unknown): Organization {
  const payload = organizationManagementRecord(value)
  const { name } = payload
  if (typeof name !== 'string' || JAVA_BLANK.test(name)) throw invalidOrganizationManagementResponse()
  const id = organizationManagementString(payload, 'id')
  const createdAt = organizationManagementString(payload, 'createdAt')
  const updatedAt = organizationManagementString(payload, 'updatedAt')
  if (!isCanonicalUuid(id) || !isInstant(createdAt) || !isInstant(updatedAt)) {
    throw invalidOrganizationManagementResponse()
  }
  return {
    id, createdAt, updatedAt, name,
    slug: organizationManagementString(payload, 'slug'),
    version: organizationManagementNumber(payload, 'version'),
  }
}

function parseOrganizationInvitation(value: unknown, expectedId?: string): OrganizationInvitation {
  const payload = organizationManagementRecord(value)
  const id = organizationManagementString(payload, 'id')
  const role = organizationManagementString(payload, 'role')
  const status = organizationManagementString(payload, 'status')
  const deliveryStatus = organizationManagementString(payload, 'deliveryStatus')
  const expiresAt = organizationManagementString(payload, 'expiresAt')
  const createdAt = organizationManagementString(payload, 'createdAt')
  const updatedAt = organizationManagementString(payload, 'updatedAt')
  if (!isCanonicalUuid(id) || (expectedId !== undefined && id !== expectedId.toLowerCase()) ||
      !isOrganizationMemberRole(role) || !isOrganizationInvitationStatus(status) ||
      !isOrganizationInvitationDeliveryStatus(deliveryStatus) || !isInstant(expiresAt) ||
      !isInstant(createdAt) || !isInstant(updatedAt)) {
    throw invalidOrganizationManagementResponse()
  }
  return {
    id, role, status, deliveryStatus, expiresAt, createdAt, updatedAt,
    email: organizationManagementString(payload, 'email'),
  }
}

function parseOrganizationPage<T>(value: unknown, query: ReturnType<typeof organizationPaging>, parse: (item: unknown) => T) {
  const payload = organizationManagementRecord(value)
  if (!Array.isArray(payload.content)) throw invalidOrganizationManagementResponse()
  const page = parseOrganizationPageMetadata(payload.page, query, payload.content.length)
  return { content: payload.content.map((item: unknown) => parse(item)), page }
}

function parseOrganizationMember(value: unknown, expectedId?: string): OrganizationMember {
  const payload = exactRecord(value, [
    'membershipId', 'userId', 'email', 'displayName', 'role', 'joinedAt', 'updatedAt', 'version', 'userStatus',
  ], 'organization member')
  const membershipId = organizationManagementString(payload, 'membershipId')
  const role = organizationManagementString(payload, 'role')
  const joinedAt = organizationManagementString(payload, 'joinedAt')
  const updatedAt = organizationManagementString(payload, 'updatedAt')
  const { email, displayName, userStatus } = payload
  if (!isCanonicalUuid(membershipId) || (expectedId !== undefined && membershipId !== expectedId.toLowerCase()) ||
      !isOrganizationMemberRole(role) || !isUserStatus(userStatus) || !isInstant(joinedAt) || !isInstant(updatedAt) ||
      (email !== null && typeof email !== 'string') || (displayName !== null && typeof displayName !== 'string')) {
    throw invalidOrganizationManagementResponse()
  }
  return {
    membershipId, userId: directoryId(payload.userId), userStatus, email, displayName, role, joinedAt, updatedAt,
    version: organizationManagementNumber(payload, 'version'),
  }
}

function parseOrganizationMemberPage(value: unknown, query: ReturnType<typeof organizationMemberQuery>): OrganizationMemberPage {
  const payload = exactRecord(value, ['content', 'page'], 'member list')
  if (!Array.isArray(payload.content)) throw invalidOrganizationManagementResponse()
  const fields = exactRecord(payload.page, ['size', 'number', 'totalElements', 'totalPages'], 'member page')
  const page = parseOrganizationPageMetadata(fields, query, payload.content.length)
  if (query.userId !== undefined && page.totalElements > 1) throw invalidOrganizationManagementResponse()
  const content = payload.content.map((item: unknown) => parseOrganizationMember(item))
  if (content.some(member => (query.userId !== undefined && member.userId !== query.userId) ||
      (query.userStatus !== undefined && member.userStatus !== query.userStatus))) {
    throw invalidOrganizationManagementResponse()
  }
  return { content, page }
}

// Spring PageImpl narrows the rounded-up page count to a Java int.
const MAX_PAGE_INT = 2_147_483_647

function parseOrganizationPageMetadata(value: unknown, query: ReturnType<typeof organizationPaging>,
  contentLength: number): OrganizationPage['page'] {
  const payload = organizationManagementRecord(value)
  const size = organizationManagementNumber(payload, 'size')
  const number = organizationManagementNumber(payload, 'number')
  const totalElements = organizationManagementNumber(payload, 'totalElements')
  const totalPages = organizationManagementNumber(payload, 'totalPages')
  if (number !== query.number || number > MAX_PAGE_INT || size !== query.size || size < 1 || size > 100 ||
      totalPages !== Math.min(MAX_PAGE_INT, Math.ceil(totalElements / size)) ||
      contentLength !== Math.max(0, Math.min(size, totalElements - number * size))) {
    throw invalidOrganizationManagementResponse()
  }
  return { size, number, totalElements, totalPages }
}

function organizationManagementRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalidOrganizationManagementResponse()
  return value as Record<string, unknown>
}

function organizationManagementString(payload: Record<string, unknown>, field: string): string {
  const value = payload[field]
  if (typeof value !== 'string' || !value.trim()) throw invalidOrganizationManagementResponse()
  return value
}

function organizationManagementNumber(payload: Record<string, unknown>, field: string): number {
  const value = payload[field]
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw invalidOrganizationManagementResponse()
  return value
}

function isOrganizationMemberRole(value: string): value is OrganizationMemberRole {
  return value === 'OWNER' || value === 'ADMIN' || value === 'MEMBER'
}

function isOrganizationInvitationStatus(value: string): value is OrganizationInvitationStatus {
  return value === 'PENDING' || value === 'ACCEPTED' || value === 'CANCELLED' || value === 'EXPIRED'
}

function isOrganizationInvitationDeliveryStatus(value: string): value is OrganizationInvitationDeliveryStatus {
  return INVITATION_DELIVERY_STATUSES.some((status) => status === value)
}

function invalidOrganizationManagementResponse(): PortalOpenApiError {
  return new PortalOpenApiError('Invalid organization management response', 0, 'invalid_organization_response')
}

function parseCreatedRegistrationGrant(value: unknown): CreatedRegistrationGrant {
  const response = registrationRecord(value)
  const grant = parseRegistrationGrant(response.grant)
  const token = registrationOptionalSecret(response.registrationGrantToken)
  const code = registrationOptionalSecret(response.registrationAccessCode)
  const url = registrationOptionalSecret(response.registrationInvitationUrl)
  const replay = response.secretAlreadyIssued
  if (typeof replay !== 'boolean' || (grant.type !== 'EMAIL_LINK' && grant.type !== 'ACCESS_CODE')) throw invalidRegistrationGrantResponse()
  if (replay) {
    if (token !== undefined || code !== undefined || url !== undefined) throw invalidRegistrationGrantResponse()
    return { grant, secretAlreadyIssued: true }
  }
  if ((grant.type === 'EMAIL_LINK' && (!token || code || !url)) || (grant.type === 'ACCESS_CODE' && (!code || token || url))) {
    throw invalidRegistrationGrantResponse()
  }
  if (url) {
    if (url !== url.trim() || /[\u0000-\u001f\u007f]/.test(url)) throw invalidRegistrationGrantResponse()
    let parsed: URL
    try { parsed = new URL(url) } catch { throw invalidRegistrationGrantResponse() }
    if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password) throw invalidRegistrationGrantResponse()
  }
  return {
    grant,
    secretAlreadyIssued: false,
    ...(token ? { registrationGrantToken: token } : {}),
    ...(code ? { registrationAccessCode: code } : {}),
    ...(url ? { registrationInvitationUrl: url } : {}),
  }
}

function registrationRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalidRegistrationGrantResponse()
  return value as Record<string, unknown>
}

function registrationString(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) throw invalidRegistrationGrantResponse()
  return value
}

function registrationNullableString(value: unknown): string | null {
  if (value === null) return null
  return registrationString(value)
}

function registrationOptionalSecret(value: unknown): string | undefined {
  return value === undefined || value === null ? undefined : registrationString(value)
}

function registrationNumber(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw invalidRegistrationGrantResponse()
  return value
}

function parseRegistrationGrant(value: unknown): RegistrationGrant {
  const p = registrationRecord(value)
  const type = p.type
  const status = p.status
  if (type !== 'EMAIL_LINK' && type !== 'ACCESS_CODE' && type !== 'ORG_INVITATION') throw invalidRegistrationGrantResponse()
  if (status !== 'ACTIVE' && status !== 'PAUSED' && status !== 'REDEEMED' && status !== 'EXPIRED' && status !== 'REVOKED') throw invalidRegistrationGrantResponse()
  return {
    id: registrationString(p.id), version: registrationNumber(p.version), type, status,
    displayName: registrationNullableString(p.displayName), allowedEmail: registrationNullableString(p.allowedEmail),
    allowedDomain: registrationNullableString(p.allowedDomain), expiresAt: registrationNullableString(p.expiresAt),
    maxUses: p.maxUses === null ? null : registrationNumber(p.maxUses), usedCount: registrationNumber(p.usedCount),
    sourceType: registrationString(p.sourceType), createdAt: registrationString(p.createdAt), updatedAt: registrationString(p.updatedAt),
    revokedAt: registrationNullableString(p.revokedAt), revokeReason: registrationNullableString(p.revokeReason),
  }
}

function parseRegistrationGrantDelivery(value: unknown): RegistrationGrantDelivery {
  const p = registrationRecord(value)
  const variant = p.variant
  const status = p.status
  if (variant !== 'LINK' && variant !== 'CODE') throw invalidRegistrationGrantResponse()
  if (status !== 'QUEUED' && status !== 'SENDING' && status !== 'DELIVERED' && status !== 'FAILED' && status !== 'UNKNOWN') throw invalidRegistrationGrantResponse()
  if (typeof p.retryable !== 'boolean') throw invalidRegistrationGrantResponse()
  const maxAttempts = p.maxAttempts === null ? null : registrationNumber(p.maxAttempts)
  if (maxAttempts === 0) throw invalidRegistrationGrantResponse()
  return {
    id: registrationString(p.id), grantId: registrationString(p.grantId), recipient: registrationString(p.recipient), variant, status,
    failureCode: registrationNullableString(p.failureCode), attemptCount: registrationNumber(p.attemptCount), maxAttempts,
    nextAttemptAt: registrationNullableString(p.nextAttemptAt), retryable: p.retryable,
    expiresAt: registrationString(p.expiresAt), createdAt: registrationString(p.createdAt),
  }
}

function registrationCommandHeaders(key: string): Record<string, string> {
  if (typeof key !== 'string' || !key.trim() || [...key].length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(key)) {
    throw new PortalOpenApiError('Idempotency-Key must be a nonblank caller-owned key of at most 200 characters', 0, 'invalid_idempotency_key')
  }
  return { 'Idempotency-Key': key }
}

function invalidRegistrationGrantResponse(): PortalOpenApiError {
  return new PortalOpenApiError('Invalid registration grant response', 0, 'invalid_registration_grant_response')
}

function scopeForMethod(method: PortalOpenApiMethod): PortalOpenApiScope {
  if (method === 'GET') {
    return PORTAL_OPEN_API_READ_SCOPE
  }
  return PORTAL_OPEN_API_WRITE_SCOPE
}

function stripTrailingSlash(value: string): string {
  return value.replace(/\/+$/, '')
}

function encodeBasicAuth(clientId: string, clientSecret: string): string {
  const bytes = new TextEncoder().encode(`${clientId}:${clientSecret}`)
  const maybeBuffer = (globalThis as {
    Buffer?: { from(input: Uint8Array): { toString(encoding: 'base64'): string } }
  }).Buffer
  if (maybeBuffer) {
    return maybeBuffer.from(bytes).toString('base64')
  }

  let binary = ''
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }
  return globalThis.btoa(binary)
}

async function parseTokenResponse(response: Response): Promise<TokenResponse> {
  const body = await parseResponseBody(response)
  if (typeof body === 'object' && body !== null) {
    return body as TokenResponse
  }
  return {}
}

async function parseResponseBody(response: Response): Promise<unknown> {
  const text = await response.text()
  if (!text) {
    return undefined
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    return text
  }
}

function extractErrorCode(details: unknown): string | undefined {
  if (!details || typeof details !== 'object') {
    return undefined
  }
  const record = details as Record<string, unknown>
  const candidates = [record.code, record.error, record.errorCode]
  return candidates.find((value): value is string => typeof value === 'string' && value.length > 0)
}

function extractErrorMessage(details: unknown): string | undefined {
  if (!details || typeof details !== 'object') {
    return typeof details === 'string' ? details : undefined
  }
  const record = details as Record<string, unknown>
  const candidates = [record.message, record.error_description, record.error]
  return candidates.find((value): value is string => typeof value === 'string' && value.length > 0)
}
