// Server-only exports for confidential Node.js, CLI, and backend runtimes.
export { BffSessionClient } from './web-auth/bff-session.js'
export type { BffConfig, BffResult, BffLogoutResult } from './web-auth/bff-session.js'
export { MemorySessionProvider } from './web-auth/memory-session-provider.js'
export type { MemorySessionProviderConfig } from './web-auth/memory-session-provider.js'
export { BffError } from './web-auth/session-provider.js'
export type { BffErrorCode, BffRecord, BffLogin, BffSessionProvider, ProviderResult } from './web-auth/session-provider.js'
export { InvitationBff, ConfidentialInvitationClient } from './web-auth/invitation-bff.js'
export { InvitationError } from './client/invitation-journeys.js'
export type { InvitationBffConfig, InvitationBffSession } from './web-auth/invitation-bff.js'
export type { IamSdkConfig } from './config.js'

export { WebAuthClient, WebAuthError } from './web-auth/web-auth-client.js'
export type {
  WebAuthErrorCode,
  WebAuthClientConfig,
  WebAuthTransaction,
  WebAuthTokenSet,
  WebAuthSession,
  WebAuthTransactionStore,
  WebAuthSessionStore,
  WebAuthBeginLoginResult,
  WebAuthCallbackInput,
  WebAuthCallbackResult,
  WebAuthRefreshInput,
  WebAuthRefreshResult,
  WebAuthLogoutInput,
  WebAuthLogoutResult,
} from './web-auth/web-auth-client.js'

export { JwtVerifier, parseRolesClaim, AuthenticationDependencyError } from './jwt/verifier.js'
export { ClientCredentialsTokenClient, MachineTokenError, isMachineToken, machineFromVerifiedJwt, hasMachineScope } from './jwt/machine.js'
export type { MachinePrincipal, MachineAccessToken } from './jwt/machine.js'
export type { IamJwtPayload } from './jwt/verifier.js'
export { AccessTokenVerifier } from './jwt/access-token-verifier.js'
export type { ServerResourceConfig } from './jwt/access-token-verifier.js'

export type { PermissionDefinition, PermissionKey } from './authz/permission.js'
export { permKey, toAuthority, fromAuthority } from './authz/permission.js'
export type { PermissionResolver } from './authz/resolver.js'
export { HttpPermissionResolver } from './authz/http-resolver.js'
export {
  PERMISSIONS_SYNC_SCOPE,
  PermissionManifestClient,
  PermissionManifestError,
  permissionDeclarationRevision,
  preparePermissionManifest,
  runPermissionManifestStartup,
} from './authz/permission-manifest.js'
export type {
  PermissionManifest,
  PermissionManifestClientConfig,
  PermissionManifestCounts,
  PermissionManifestContinueEvent,
  PermissionManifestDeclaration,
  PermissionManifestDrift,
  PermissionManifestFailurePolicy,
  PermissionManifestItem,
  PermissionManifestMode,
  PermissionManifestObservation,
  PermissionManifestRequestOptions,
  PermissionManifestResult,
  PermissionManifestStartupMode,
  PermissionManifestStartupOptions,
  PermissionManifestStartupResult,
  PreparedPermissionManifest,
} from './authz/permission-manifest.js'
export {
  matchPermission,
  hasPermission,
  hasAllPermissions,
  hasAnyPermission,
} from './authz/wildcard.js'

export { IamClient } from './client/iam-client.js'
export { AuthorizationError } from './client/authorization-error.js'
export type { AuthorizationResponse, AuthorizationCheckResult } from './client/types.js'
export {
  PortalOpenApiClient,
  PortalOpenApiError,
  PortalOpenApiTokenError,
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
  ROLES_READ_SCOPE,
  ROLES_WRITE_SCOPE,
  PERMISSIONS_READ_SCOPE,
  PERMISSIONS_WRITE_SCOPE,
  ROLE_PERMISSIONS_READ_SCOPE,
  ROLE_PERMISSIONS_WRITE_SCOPE,
  ROLE_ASSIGNMENTS_READ_SCOPE,
  USER_ROLES_READ_SCOPE,
  USER_ROLES_WRITE_SCOPE,
} from './client/portal-open-api-client.js'
export type {
  UserStatus,
  UserSummary,
  UserDirectoryRequestOptions,
  UserSearchOptions,
  UserPage,
  UserBatchItem,
  UserBatchGetResponse,
} from './client/user-directory.js'
export type { RoleAssignment, RoleAssignmentListOptions, RoleAssignmentPage } from './client/role-assignments.js'
export type {
  RequestPasswordResetInput,
  ResetPasswordInput,
  ResolvePermissionsResponse,
  PermissionsSnapshot,
} from './client/types.js'
export type {
  PortalOpenApiClientConfig,
  PortalOpenApiMachineToken,
  PortalOpenApiMethod,
  PortalOpenApiScope,
  RegistrationGrant,
  RegistrationGrantType,
  CreateRegistrationGrantType,
  RegistrationGrantStatus,
  CreateRegistrationGrantInput,
  CreatedRegistrationGrant,
  RegistrationGrantDeliveryInput,
  RegistrationGrantDelivery,
  RegistrationGrantListOptions,
  RegistrationGrantPage,
  RegistrationGrantRedemption,
  RegistrationGrantRedemptionPage,
  Organization,
  CreateOrganizationInput,
  UpdateOrganizationInput,
  OrganizationListOptions,
  OrganizationPage,
  IdempotencyOptions,
  IfMatchOptions,
  OrganizationInvitation,
  CreateOrganizationInvitationInput,
  OrganizationInvitationListOptions,
  OrganizationInvitationPage,
  OrganizationInvitationStatus,
  OrganizationInvitationDeliveryStatus,
  OrganizationMember,
  OrganizationMemberRole,
  OrganizationMemberListOptions,
  OrganizationMemberPage,
  OrganizationSortDirection,
  AuthorizationPageMetadata,
  AuthorizationPageOptions,
  AuthorizationIdempotencyOptions,
  Role,
  RolePage,
  CreateRoleInput,
  UpdateRoleInput,
  Permission,
  PermissionPage,
  CreatePermissionInput,
  UpdatePermissionInput,
  RolePermissionBinding,
  RolePermissionBindingPage,
  RolePermissionSet,
  UserRoleCondition,
  UserRoleAssignment,
  UserRoleAssignmentPage,
  CreateUserRoleInput,
  UpdateUserRoleInput,
} from './client/portal-open-api-client.js'
