# @axis-iam/vertex

Core Axis Vertex runtime for TypeScript applications. It provides the browser-safe root export and the explicit
`@axis-iam/vertex/server` entry point for confidential server integrations.

This README describes the current **unpublished candidate**, not an npm beta release. Package version `0.1.0` does not identify the new APIs; older preview tarballs remain separate. See the [candidate and integration map](../../docs/current-integration.md) before choosing matching reviewed artifacts.

## Framework-neutral session coordination

The browser-safe root exports `SessionLifecycle<T>` and `SessionInvalidatedError`. `run` shares the same promise while
an operation is pending. `invalidate()` advances the generation, releases that flight and cancels its timer; callers
must check the supplied generation with `assertCurrent` after every await and before applying side effects.
`scheduleAt` takes an absolute millisecond deadline and bounds individual timers to the platform limit. The class
owns no tokens, storage or transport; adapters enforce those contracts. React's TokenManager composes this engine.

## Primary browser authentication

`AuthenticationTransaction` is the framework-neutral primary sign-in protocol used by the React Custom, Embedded and Dialog entries. Configure the discovered issuer/token endpoint, public `clientId`, exact `redirectUri` and strict scopes. `start` creates real S256 state/verifier binding and an OIDC nonce for `openid`.

```ts
import { AuthenticationTransaction } from '@axis-iam/vertex'

const transaction = await AuthenticationTransaction.start({
  issuer: discovery.issuer,
  tokenEndpoint: discovery.token_endpoint,
  clientId: 'public-app',
  redirectUri: 'https://app.example/callback',
  scopes: ['openid', 'profile'],
  assertOwner: () => session.assertCurrent(generation),
})
const view = await transaction.authenticate({
  method: 'PASSWORD', identifier: { kind: 'EMAIL', value: email }, password,
})
if (view.state === 'MFA_REQUIRED') await transaction.verifyMfa('TOTP', authenticatorCode)
const tokens = await transaction.exchange()
```

`challenge(method, identifier)` returns server cooldown and challenge expiry. Proof authentication accepts `EMAIL_OTP`, `SMS_OTP`, or `EMAIL_MAGIC_LINK` plus `proof`; MFA accepts `TOTP` or `RECOVERY_CODE`. Always finish the same controlled transaction. `get`, `cancel`, `getSnapshot` and `invalidate` expose status and ownership control without exposing secrets. Parent expiry is absolute.

Proof/MFA/complete calls retain the identical request and key after an uncertain response. Explicitly repeat the same input or query status. A lost completion response can be recovered by `get()` then `exchange()` with the retained key, including a server `COMPLETED` status. Never exchange a code twice: `TOKEN_EXCHANGE_UNCERTAIN` invalidates this transaction and requires fresh sign-in. Callers must bind `assertOwner` and discard results after unmount/account replacement.

Memory is the default. Only `persistForNavigation()` opts into short-lived tab storage for Magic link return. `restoreMagicLink(config, callbackUrl)` requires that original record plus exact redirect/state/transaction and five-field AUTH_PROOF fragment. Re-enter the original typed identifier and call `authenticateMagicLink(url, identifier)`, continue MFA if required, then exchange. Control/verifier are never placed in the link; identifiers, proofs, passwords and ordinary tokens are never stored in the pending record. Clear the consumed fragment in the host. Explicit cancellation removes pending control. `discardNavigation({ issuer, clientId })` removes a matching saved record on account replacement/logout.

Provider navigation uses `await transaction.authorizeProvider(providerId)`, returning `{authorizationUrl,expiresAt}` and explicitly saving the pending binding. On the exact callback, call `AuthenticationTransaction.restoreProvider(config, url)` then `completeProviderCallback(url)`. The normal code/state branch requires server COMPLETED and exchanges once; AUTH_CONTINUATION requires the same transaction and server MFA_REQUIRED, returns only a view, then continues MFA/complete. No callback token/proof/control is accepted. Missing original-tab control, owner change, wrong client/state/redirect, duplicate/mixed branches and expiry fail closed. Restore consumes the tab context once.

The public `PendingAuthorizationStore` is shared by CUSTOM and existing HOSTED navigation. HOSTED saves only state/verifier/owner/context/deadline, never fabricated transaction control; it retains its real server authorization/branding route. Both use bounded sessionStorage with explicit failure, not ordinary token storage. Provider authorize accepts exactly one optional `registrationGrantToken` (max 2048) or `registrationAccessCode` (max 128); these gate registration, not authentication/MFA. The separate server_session transport is documented below.

## Live current-user authorization (server only)

Construct `IamClient` with your Server `endpoint` and confidential `clientId` and `clientSecret`.
Pass the current user's raw access token to `authorize` immediately before the business write.
The Server derives the Application, user and Organization from that credential. Verify that the
operation targets the same Organization as the authenticated context. To change Organizations,
switch context first and use the resulting token. Use account permission summaries for display.
The host owns object, state and concurrency checks when committing the write.

```ts
import { IamClient } from '@axis-iam/vertex/server'

export async function resolveTicket(
  client: IamClient,
  userAccessToken: string,
  commit: () => Promise<void>,
) {
  const decision = await client.authorize(userAccessToken, ['ticket:read', 'ticket:resolve'])
  if (!decision.allowed) return 'denied'
  await commit()
  return 'committed'
}
```

Each call sends one user Bearer POST to `/api/v1/authorize` with only `checks`. The SDK omits
client credentials and cookies, blocks redirects and performs zero automatic retries.
Supply 1–50 concrete `resource:action` keys. Each segment accepts 1–128 lowercase ASCII letters,
digits, underscores or hyphens. Wildcards are reserved for stored grants.
`AuthorizationResponse.results` preserves order and duplicates. Each `AuthorizationCheckResult` has
a `permission:`-prefixed `check`, a boolean `allowed` and an optional explanatory `reason`.
A partial denial returns `allowed: false`. Use each decision only for that operation.

Let failures propagate before calling `commit`. Catch `AuthorizationError` from the same server
entry point to inspect `kind` (`http` or `protocol`) and `status`. HTTP failures may include a trusted
`code` and `retryAfterSeconds`. For example, HTTP 503 can identify `AUTHORIZATION_UNAVAILABLE` or
`TOKEN_REVOCATION_UNAVAILABLE`. A five-second deadline covers the response body and raises
`TimeoutError`. Invalid input and network failures raise `TypeError`. After recovery, obtain a
fresh decision before proceeding.

## Permission manifest synchronization (server only)

Use a confidential client with the exact `permissions:sync` grant. Supply separate issuer and Portal endpoints.
Run validation in CI and upsert during deployment with a stable key for this operation.

```ts
import { PermissionManifestClient, type PermissionManifestClientConfig, type PermissionManifest } from '@axis-iam/vertex/server'

export async function preview(config: PermissionManifestClientConfig, manifest: PermissionManifest) {
  const client = new PermissionManifestClient(config)
  const result = await client.validate(manifest)
  return result.drift.filter(item => item.kind === 'CODE_PROVENANCE_MISSING').map(item => item.key)
}

export async function deploy(config: PermissionManifestClientConfig, manifest: PermissionManifest, key: string) {
  return new PermissionManifestClient(config).upsert(manifest, key)
}
```

Each result corresponds to one declared key in sorted order. Each validation conflict matches a drift entry by
key, reason and source. Only undeclared CODE permissions can appear as `ABSENT_DECLARATION`. An applied write
with conflicts raises `INVALID_MANIFEST_RESPONSE`.
Token requests and submissions share three attempts, five seconds per attempt including body reads, and fifteen
seconds overall including backoff. Shorter configured limits apply. Validation sends no idempotency key. Upsert
reuses its key and bytes on retry. Pass `{ signal }` as the final argument to cancel either operation.
`clearTokenCache()` detaches pending issuances from the cache. An observer receives one outcome for each accepted
command. Its exceptions and rejected promises leave that outcome intact. Schedule slow work outside the callback
because synchronous code blocks the event loop.

`runPermissionManifestStartup` reports `networkAttempted` per invocation. It becomes true on entry to fetch,
even when the transport throws. Local validation failures and cancellation before the first send report false
under development `CONTINUE`. The required `onContinueError` callback receives mode, outcome, status and a
known code. Unrecognized server codes map to `INVALID_ERROR_RESPONSE` in this notification.

## Application user directory (server only)

Grant an IAM_MANAGEMENT machine client `users:read` for the target Application. Keep the secret
and this client in your backend. Authorize the caller's access to the records and search criteria
before reading the directory. The machine grant covers the entire Application.

```ts
import { PortalOpenApiClient, type UserSummary } from '@axis-iam/vertex/server'

const directory = new PortalOpenApiClient({
  issuer: process.env.IAM_ISSUER!,
  portalEndpoint: process.env.IAM_PORTAL_ENDPOINT!,
  clientId: process.env.IAM_MANAGEMENT_CLIENT_ID!,
  clientSecret: process.env.IAM_MANAGEMENT_CLIENT_SECRET!,
})

// Use the verified user subject for this issuer and Application.
async function currentUser(subject: string): Promise<UserSummary> {
  return directory.getUser(subject)
}

async function findActiveUsers(search: string) {
  return directory.searchUsers({ search, status: 'ACTIVE', page: 0, size: 20 })
}

// Pass at most 100 authorized records from the same Application.
async function actorLabels(records: readonly { userId: string, savedLabel: string }[]) {
  if (!records.length) return []
  const { items } = await directory.batchGetUsers(records.map(record => record.userId))
  return items.map(({ user }, i) => user?.displayName ?? user?.username ?? records[i].savedLabel)
}
```

Store the issuer, Application ID and user ID together. A summary contains only `id`, nullable
`displayName` and `username`, and `status` (`ACTIVE`, `PENDING`, `SUSPENDED` or `DEACTIVATED`).
Deactivated accounts remain visible. For a historical view always use your own saved snapshot.
Check permissions separately before performing an action.

Search matches literal text in display names, usernames or primary emails. Use up to 128 Unicode
code points after trimming. Each call returns one `{ content, page }` in creation time and ID
descending order. Pages start at 0, default to 20 users and accept sizes 1–100. A page past the
end is empty and retains the totals. Data can change between pages, so deduplicate by ID when
reconciling. Batch calls accept 1–100 UUIDs including duplicates. Split larger inputs explicitly.
An invisible user produces a 404 on single lookup and a `{ userId, user: null }` at each requested
position in a batch. A failed batch rejects the entire call.

Invalid arguments raise `TypeError`. Catch `PortalOpenApiTokenError` for token acquisition failures
and `PortalOpenApiError` for directory failures. Check `status`, `code` and optional `retryAfter`
(seconds as a string). Malformed successes raise `invalid_token_response` or
`invalid_user_directory_response`. Each HTTP request has a separate `timeoutMs` deadline through
body consumption (default 5000). Pass `{ signal }` in search options or as a second argument to
single and batch calls. Transport codes include `request_timeout`, `request_aborted` and
`transport_error`. The SDK makes no automatic retries. After restoring a revoked grant, call
`directory.clearTokenCache('users:read')` and explicitly repeat the read.

## Read role assignments (server only)

Grant the target Application's IAM_MANAGEMENT client `role_assignments:read`. Use the
`PortalOpenApiClient` from `@axis-iam/vertex/server` shown above. Authorize access to the role
and requested scope before reading. Omit both filters for all visible assignments, use
`{ assignmentScope: 'APPLICATION' }` for application rows, or supply an organization UUID
with `assignmentScope: 'ORGANIZATION'` for that organization alone.

```ts
import type { PortalOpenApiClient, RoleAssignmentListOptions } from '@axis-iam/vertex/server'

async function assignmentLabels(client: PortalOpenApiClient, roleId: string,
  options: RoleAssignmentListOptions, canReadUsers: boolean) {
  const { content, page } = await client.listRoleAssignments(roleId, options)
  const ids = [...new Set(content.map(row => row.userId))]
  const users = canReadUsers && ids.length > 0
    ? (await client.batchGetUsers(ids, { signal: options.signal })).items
    : []
  const byId = new Map(users.map(item => [item.userId, item.user]))
  return {
    page,
    content: content.map(row => {
      const user = byId.get(row.userId)
      return { ...row, user, label: user?.displayName ?? user?.username ?? row.userId }
    }),
  }
}
```

Set `canReadUsers` only when the caller may see profiles and the client also has `users:read`.
The example keeps each assignment ID, including multiple rows for one user. A missing batch
profile stays `null`. With ID-only display it skips the batch. Directory errors propagate.

Each call returns one `RoleAssignmentPage` ordered by creation time then assignment ID ascending.
Pages start at 0, default to size 20 and accept 1–100 rows with an offset up to 2,147,483,647.
Past-end pages retain totals. An invisible role or selected organization raises 404.
Pass `signal` to cancel. The directory timeout, error and explicit retry rules above apply,
with `invalid_role_assignment_response` for malformed successes or imprecise counts. After
restoring a revoked grant, clear `role_assignments:read` from the token cache before retrying.

`conditional` indicates a stored condition. Check membership separately when needed and use
the acting user's current access token with `authorize` for the actual business decision.

## Organization management (server only)

Use `PortalOpenApiClient` from `@axis-iam/vertex/server` with the target Application's management
client. Grant `organizations:read` and `organizations:write` for organization reads and writes,
and `organization_members:read` and `organization_members:write` for membership operations.

```ts
import type { PortalOpenApiClient } from '@axis-iam/vertex/server'

async function rename(client: PortalOpenApiClient, orgId: string, name: string) {
  const org = await client.getOrganization(orgId)
  return client.updateOrganization(orgId, { name }, { ifMatch: org.etag })
}

async function promote(client: PortalOpenApiClient, orgId: string, membershipId: string) {
  const member = await client.getOrganizationMember(orgId, membershipId)
  return client.updateOrganizationMemberRole(orgId, membershipId, 'ADMIN', {
    ifMatch: `"${member.version}"`,
  })
}

async function findMember(client: PortalOpenApiClient, orgId: string, userId: string) {
  const member = await client.getMembershipByUser(orgId, userId)
  if (member === null) return null
  return { membershipId: member.membershipId, status: member.userStatus, name: member.displayName }
}

async function suspendedMembers(client: PortalOpenApiClient, orgId: string, search: string) {
  return client.listOrganizationMembers(orgId, { search, userStatus: 'SUSPENDED', page: 0, size: 20 })
}
```

Use either `search` or a UUID `userId` on the member list. Combine either with `userStatus`
(`ACTIVE`, `PENDING`, `SUSPENDED` or `DEACTIVATED`). Omitting the status includes all four.
`getMembershipByUser` requests page 0 with size 2 once. It returns `null` for a valid empty
result. An invisible organization raises a 404. Transport failures, malformed pages and
inconsistent matches reject the call. Check `PortalOpenApiError.status` and `code`, or catch
`PortalOpenApiTokenError` for credential failures.

Use a Portal version that returns `userStatus` on every member list item, detail and role update.
All three include `email` and `displayName`, each of which can be `null`. Missing fields raise
`invalid_organization_response`. Use the current `membershipId` for details and role changes.
After a user leaves and rejoins, look up the new membership before acting.

`client.listOrganizations({ sort: 'name', direction: 'asc' })` requests ascending name order.
Choose one field (`createdAt`, `updatedAt`, `name` or `slug`) and one lowercase direction (`asc` or
`desc`). Omit either option to use its server default (`createdAt` and `desc`, respectively).

Both updates require `ifMatch`. Use the organization's `etag` for a profile change and the
membership's quoted `version` for a role change.

For the first deletion, call `client.deleteOrganization(org.id, { ifMatch: org.etag })` with
the current organization. A caller retrying an archive can use `client.deleteOrganization(org.id)`.
Portal returns 204 for an already archived organization in this Application and 400 for an active
one without a version. Member removal takes only the organization ID and membership ID.

Pass a strong double-quoted decimal version from 0 through 9223372036854775807 with no leading
zeros. The SDK sends this string verbatim. Numeric JSON versions must be safe JavaScript integers
to prevent rounding. On a 409, read the same organization or membership again and decide whether
to submit a new change. The SDK never retries a write automatically.

## Management deletion responses (server only)

`deleteOrganization`, `cancelOrganizationInvitation`, `removeOrganizationMember`, `deleteRole`,
`deletePermission` and `deleteUserRole` resolve to `undefined` only when the original DELETE returns
HTTP 204. The client stops at redirects. Other 2xx responses, including 202 Accepted, raise
`PortalOpenApiError` with code `invalid_delete_response`. Check `status` and any `retryAfter` hint,
then read the current state before deciding whether to retry.

## Registration grant management (server only)

Import `PortalOpenApiClient`, `PortalOpenApiError`, `RegistrationGrantDeliveryInput`, and
`RegistrationGrantDelivery` from `@axis-iam/vertex/server`. Create requires a caller-owned
`idempotencyKey` as its second argument. `CreatedRegistrationGrant.secretAlreadyIssued`
distinguishes an initial response from a same-key replay: only the initial EMAIL_LINK response
includes `registrationGrantToken` and the complete `registrationInvitationUrl`; replay contains
no secret or URL. ACCESS_CODE initially includes only `registrationAccessCode`.

Creation does not send email. Explicitly call
`deliverRegistrationGrant(grantId, { recipient, locale, variant: 'LINK' }, sendKey)` and then
`getRegistrationGrantDelivery(grantId, deliveryId)` for authoritative status, not a resend.
Use `rotateRegistrationGrant(grantId, lastRead.version, rotateKey)` to rotate a secret;
its same-key replay is also secretless. Keep command keys stable for caller-directed retries.
These mutations do not automatically retry. Read/status uses `registration_grants:read`;
create, delivery and rotation use `registration_grants:write`.

## Confidential WEB/BFF authentication

Import `WebAuthClient` and its store contracts from `@axis-iam/vertex/server`. The client implements OIDC discovery,
Authorization Code + S256 PKCE, HTTP Basic confidential token exchange, refresh-token rotation, and local-first
logout. It is server-only and is not exported from the browser-safe package root.

```ts
import {
  WebAuthClient,
  type WebAuthTransactionStore,
  type WebAuthSessionStore,
} from '@axis-iam/vertex/server'

const client = new WebAuthClient({
  issuer: 'https://auth.example.com',
  clientId: process.env.IAM_WEB_CLIENT_ID!,
  clientSecret: process.env.IAM_WEB_CLIENT_SECRET!,
  applicationOrigin: 'https://app.example.com',
  redirectUri: 'https://app.example.com/auth/callback',
  successRedirect: '/dashboard',
  postLogoutRedirect: '/signed-out',
  transactionStore,
  sessionStore,
})
```

`WebAuthTransactionStore.consume` must atomically read and delete one transaction.
`WebAuthSessionStore.replace` must atomically compare the expected revision and replace the session. Store values
contain the verifier or tokens and therefore belong only in customer-controlled server storage. The SDK provides no
implicit store. For the complete connected-application contract use `BffSessionClient` with an explicit
`MemorySessionProvider` (or a provider implementing its atomic contract) and the framework adapters below.

### Connected application sessions

`BffSessionClient`, `MemorySessionProvider`, `BffSessionProvider`, and `BffError` are exported only from
`@axis-iam/vertex/server`. Express `createBff` and Nest `mountBff` install the finite `/auth` contract.
Storage is mandatory; create one provider for the process and share it across every handler.

```ts
import { MemorySessionProvider } from '@axis-iam/vertex/server'
const provider = new MemorySessionProvider({ workers: 1, replicas: 1 })
// Pass provider to createBff / mountBff. On application shutdown:
await provider.close()
```

RAM is volatile and supports one process only. Defaults: 10,000 sessions, 1,000 prelogins, 65,536 bytes per record,
600-second prelogin TTL, 3,600-second session absolute/idle caps, 60-second cleanup. Capacity returns a typed 503;
live records are not evicted. Close erases records and stops cleanup. There is no required DB, encryption key or
driver. Multiple workers/replicas require a real shared provider; a scope label or sticky sessions do not establish
distributed safety.

`BffSessionProvider` owns atomic `create`, snapshot `read`, `compareAndSet`, `rotate` (consume prelogin and publish
new identity together), terminal `invalidate`, and `close`. CAS binds version/owner/fence; it must never insert an
absent record, change createdAt, extend absolute expiry, or change the user/session binding. `rotate` retains only
a short-lived non-authenticating predecessor link so racing logout can invalidate its successor. An external provider
must implement and validate these semantics, including expiry, capacity, isolated copies, errors and shutdown.
Ordinary framework session get/set is insufficient. No production shared backend is bundled or certified.

Refresh persists OWNED then SEND_INTENT before HTTP. A sent timeout, expired intent, lost fence or failed commit
requires new authorization; the old RT cannot be replayed. IAM 5xx/read failures remain service errors. Protected
requests load the provider, enforce immutable deadlines, refresh if needed and then fetch authenticated identity,
permissions and online validity. Context getters read the resulting request value. Default upstream timeout is 5s,
request auth budget 10s, refresh skew 30s, lease 15s, zero token retries. Optional RT absence is supported without
adding scopes. Token/profile/control data never comes from browser authority or decoded AT text.

Logout invalidates locally before bounded revocation. Its result distinguishes local invalidation, current-session
revocation, refresh-family-only revocation, unavailable remote and no usable credential. Expired AT is never refreshed
solely for logout. SSO navigation is not automatic.

`ConnectedAppSessionTransport` is exported from the browser root. It uses `/auth` by default and permits only the C0
login/session/capability/registration/recovery actions. `CookieSessionTransport` retains `/console` and existing
Console actions. Neither exposes a browser Token endpoint or arbitrary URL/header proxy.

The ConnectedApp transport explicitly maps C0 registration `registrationId` (the local opaque reference) to the
React session model's `ref`; it rejects Console-shaped registration responses. Console's own `ref` wire contract
is unchanged. Registration completion returns a registration result, not authenticated application credentials.

Token HTTP `invalid_grant` and `invalid_client` refusals surface sanitized `OAUTH_INVALID_GRANT` and
`OAUTH_INVALID_CLIENT` (401); other recognized OAuth request refusals use `OAUTH_REQUEST_REJECTED`.
Known Token or identity dependency failures remain `IAM_UNAVAILABLE` (503). A lost response or failed Token
commit remains `AUTH_EXCHANGE_UNCERTAIN` / `REFRESH_UNCERTAIN` (401). Every consumed failed attempt is fenced
and terminated regardless of reported status; none of these results authorizes Token/code replay.

### Existing helper migration

`WebAuthTokenSet.refreshToken` is now optional. `WebAuthClient.refresh({sessionId})` acquires persisted CAS authority
before send and keeps the original `expiresAt`; store `replace` must not recreate deleted records. `refreshIntent`
is server-only. The default local session TTL changes from 86,400 to 3,600 seconds. A local helper alone does not
provide the complete BFF online-validity/CSRF routes; use `createBff` for that contract.

`WebAuthClient.logout({sessionId?,sso?})` returns `{redirectUrl,local,remote}`. The default destination is the configured
local postLogoutRedirect after attempting current IAM revocation. `sso:true` explicitly requests discovered
end-session navigation. Express `createWebAuth` uses `ssoLogout:true` for that opt-in; its default changes in the same
way and partial logout returns 503. `REFRESH_UNCERTAIN` is 401, current action ownership 409 and IAM/store failure 503.
`prepareLogin`, `exchangeAuthorizationCode`, `rotateTokens` and `revokeTokens` are server protocol primitives;
callers of the first three own binding, consumption and persisted exclusive authority. `BffSessionClient` does this
for the supported routes.

## Explicit Cookie Session Transport

`CookieSessionTransport({origin,basePath:'/console'})` implements the finite public `SessionTransport.request(SessionRequest)`
contract. It permits only declared same-origin session/login/account/purpose/MFA actions, Cookie credentials and bound CSRF.
No arbitrary URL/headers, bearer or browser PKCE/control fields exist. Customer BFFs can implement that interface without
using our console. `ServerSession` owns safe view/owner/version/deadline and local invalidation; `SessionLogin` owns no
secret and supports primary/MFA/Provider/cancel. Browser Token methods are not simulated. See the React guide for actual
IamProvider/AccountCenter wiring and one-time enrollment/recovery-code material handling.

For the `currentOrganization` action, the Cookie transport validates HTTP 200 and a single JSON
selection before returning it. A custom transport can call `readCurrentAccountOrganization(response)`
while it still has the HTTP response. `parseCurrentAccountOrganization(value)` checks an already
decoded selection. Both validate the same six fields and reject malformed data with
`SessionTransportError`. A selection read preserves the CSRF value for subsequent writes.

`IdTokenVerifier` is the separate Hosted OpenID response validator. Configure exact issuer,
clientId and same-origin jwksUri; `verify(idToken, expectedNonce)` verifies the producer's ES256
signature and required issuer/audience/sub/iat/exp/nonce claims, including azp binding where
present or required. It throws `IdTokenValidationError` (`OIDC_ID_TOKEN_INVALID`) without
claim/provider text. It does not decode Access Tokens or supply UI permissions. Hosted
`PendingAuthorization.nonce` is finite tab-local navigation material, never an ordinary token.

## Resolved Authentication Capabilities

`parseAuthCapabilities(raw)` is framework-neutral. It returns the producer-ordered
`identifierMethods`, resolved nullable `defaultLogin`/`defaultIdentifierKind`, and effective
`allowedSignupIdentifierKinds`. Missing/duplicate/invalid pairs, inconsistent first/default
combinations and PHONE signup fail closed with `AuthCapabilitiesError`. It never resolves
the preference from auth-policy or enables a disabled method. Empty local capabilities have
null defaults; an empty signup array explicitly disables local registration, not existing login.

Compose these capabilities with public `AuthenticationTransaction`/`AuthenticationFlow` actions:
`challenge` first, then proof `authenticate`, and retain the original MFA/complete protocol.
The finite Cookie transport adds `magic` with exactly `{transactionId,proof,state}` and typed
EMAIL/USERNAME `registrationStart` with the optional mutually-exclusive token/access-code grant.
No grant preview/redemption, browser token, control secret or PKCE material is added to Cookie
state. `SessionTransportError.retryAfterSeconds` carries a valid numeric server Retry-After.

### Identifier range snapshots

`parseAuthCapabilities` includes the required `identifierRestrictions` snapshot, also available
through `parseIdentifierRestrictions`. Its `signup` purpose applies to registration/new binding;
`login` applies only when that restriction explicitly includes existing identifier sign-in.
Each purpose exposes `email.restricted` and `phone.{restricted,allowedRegions}`. Unrestricted
phone regions are `null`, never an empty allow-list. Email domains are never public. These are
rendering constraints, not an account-wide fence or a replacement for server authorization.

### Account-security operation protocol

The root export provides `MfaOperationClient`, `MfaOperation`, `MfaCapabilities`,
`MfaOperationReauthentication`, typed action/delivery/results and strict response
parsers. Pass the explicit mode (`oauth_tokens` or `server_session`) when parsing:
Server UUID `id` and opaque BFF `ref` normalize to the public operation's `ref`.
There is no ID/ref guessing and no legacy TOTP enrollment endpoint fallback.

`CookieSessionTransport` implements finite MFA capability/create/get/reauthentication,
current-email proof, provider authorization/callback, scoped TOTP/WebAuthn step-up,
begin/complete/cancel actions. Browser writes use the delivered same-origin Cookie
and CSRF contract; they cannot supply arbitrary bearer headers, URLs or upstream
provider verifiers. Strict payload validation rejects legacy `STEP_UP_PROOF`
reauthentication, wrong challenge fields, extra fields and null confirmation codes.

GET is a safe operation receipt, never setup material. Only begin can deliver the
TOTP secret/QR; only recovery-code completion can deliver a code set, once.
`delivery: ALREADY_DELIVERED` does not mean the material can be fetched again.
The operation result determines session impact, not account-summary heuristics.

### Authenticated identifier management and Provider targets

`AccountIdentifiers` contains required authenticated `management.add` capabilities
for USERNAME/EMAIL/PHONE and each item's VERIFY/SET_PRIMARY/REMOVE/REPLACE/TRANSFER
capabilities. `IdentifierManagementCapability` preserves `allowed`, stable
`unavailableReasons`, `requirements` and exact `replacementPrimaryIds`.
`management.proofOptions` is the actual current-account proof inventory. Use the
exported strict `parseIdentifierManagement` / `parseIdentifierActions`; missing or
contradictory snapshots fail closed instead of granting default actions.
These snapshots are not authorization grants and do not replace mutation-time
policy, range, ownership, version and last-path checks. Anonymous login/signup
metadata does not describe self-service permissions or grandfathered identifiers.

`IdentityOperation.providerTarget` is a nullable `IdentityProviderTarget`, parsed
by `parseIdentityProviderTarget`. It contains providerId, nullable masked name and
email, and an opaque 64-lowercase-hex reference for the actual verified LINK target.
Do not infer it from catalog/existing identities or send its reference as a new
completion field. Cancelled/expired/rejected and pre-proof views have no target;
committed status/replay retains the same presentation. No raw subject, provider
token, claims or verifier is part of the public target.

### Application invitation journeys

`InvitationJourneyClient` (public root) uses actual user bearer authority with issuer cookies explicitly omitted.
`registrationContext(continuation)` instead binds a one-use continuation to a private, expiring Client-scoped
registration context. It returns only a safe journey view; the context is never an ordinary Access Token.
The two authorities are exclusive. `authenticatedSession(ref)` explicitly discards that finite context after a
normal Client login; there is no automatic bearer fallback when a context expires or fails.

```ts
import { InvitationJourneyClient, consumeInvitationContinuation } from '@axis-iam/vertex'
const continuation = consumeInvitationContinuation(window.location, window.history)
const invitations = new InvitationJourneyClient({
  issuer, clientId, applicationId, getAccessToken, timeoutMs: 10000,
})
// After ordinary Application Client OAuth, not issuer Cookie login:
const journey = await invitations.exchange(continuation!)
const current = await invitations.get(journey.ref)
// Only in response to the user's explicit confirmation:
await invitations.confirm(current.ref, {
  expectedInvitationVersion: current.invitationVersion, expectedRole: current.role,
}, crypto.randomUUID())
```

`register`, `registration`, `verifyRegistration`, `resendRegistration`, `cancelRegistration` reuse the finite
journey authority and real EMAIL/USERNAME registration. PHONE registration is not supported. Registration never
joins an organization; `confirm` is separate. `startAuthentication`, `authenticate`, `challenge`, `mfa` and
`cancelAuthentication` expose finite first-factor/TOTP/recovery-code steps. Provider sign-in uses ordinary Client
OAuth **before** consuming the continuation, never a hosted-only finite provider endpoint.

A timeout, malformed successful response, or lost network response can leave a mutation committed. No mutation
is retried by this client. Read `get(ref)` or registration status before deciding another action. A 409 is not
success; reread role/version, call `continue(ref, current.invitationVersion)` to review a `ROLE_CHANGED` source,
then obtain a new explicit confirmation. `clear()` aborts pending work and erases
context on logout/owner replacement. `signal` provides native lifecycle cancellation. The SDK does not log proof,
context, password, OTP, bearer, or issuer owner-cookie values.

#### Finite Node BFF

`InvitationBff`, `ConfidentialInvitationClient`, `WebAuthClient`, and `IamClient` are server-only `/server` exports.

Catch errors from `ConfidentialInvitationClient` with `InvitationError` imported from
`@axis-iam/vertex/server`. Use the error class from the same public entry point as the client;
independently bundled browser/server or ESM/CJS entry points do not promise constructor identity.
The stable `code` and HTTP `status` remain the wire-error contract.
`SessionInvitationJourneyClient` and `CookieSessionTransport` consume the finite safe-view route allowlist.
The host owns HttpOnly/Secure/SameSite session cookies, prelogin/bootstrap, CSRF issuance, actual OAuth callback,
verified `/me` identity and session-store persistence. Do not trust identity or owner from browser JSON or a
merely decoded JWT. `resolveSession` returns `{owner, csrfToken, expiresAt, accessToken, identity}`; `identity`
is null for prelogin and otherwise `{applicationId,clientId,userId}` verified by the host. Both authority fields
must be null or both populated. Owner may survive its first login but must change on user/App/Client replacement.

```ts
import { InvitationBff } from '@axis-iam/vertex/server'
const invitations = new InvitationBff({
  issuer, applicationId, clientId, clientSecret, applicationOrigin,
  basePath: '/bff/invitation-journeys', resolveSession,
})
// Adapt only this exact route subtree to native Request / Response.
const response = await invitations.handle(request)
```

Writes require the exact application Origin and host session CSRF; caller Authorization/context headers and
cross-site/same-site metadata are denied. No arbitrary URL/header proxy exists. Context-backed requests use
confidential Basic authentication server-side; normal OAuth requests use the actual user bearer. No upstream
Cookie, raw context or control reaches the browser. Same-identity terminal refs can be recovered after adapter
restart only if the backend authorizes the read. Pending context loss requires reopening the original invitation.
`releaseOwner` / `dispose` erase state. The bounded in-memory adapter is single-process, not a multi-instance
persistent session store. Route to one owning process or provide host-level affinity; do not silently fail over.

`WebAuthClient` creates an OpenID nonce and verifies the signed ID Token's issuer, client audience/azp, lifetime,
subject and nonce using discovery/JWKS before committing authentication. Access Tokens remain opaque credentials;
safe identity and permissions come from authenticated IAM APIs.

`ServerSession.invalidationReason` distinguishes `unauthorized` (a current-generation HTTP 401)
from explicit `cleared`, session `replaced`, and `disposed` lifecycle changes. Every path still
invalidates the old generation and authentication as before; an old response cannot invalidate a
new session. Adapters may use this signal for a non-sensitive, owner-bound read receipt, never
to retain old-session credentials, proofs or mutation authority.

`exchange({ reconcileCompletion: true })` opts into one automatic reconciliation of an uncertain `/complete` with the same body and original key. It never replays password/OTP/MFA, sends a challenge, or retries a sent `/token` exchange. The default low-level exchange remains explicitly controlled. React uses this bounded option. `AuthenticationTransaction.isProviderCallback(binding, url)` inspects an exact pending CUSTOM return without consuming it; an `error=access_denied&state=...` return is validated, consumed and surfaced as `AUTH_PROVIDER_DENIED`, without token I/O.
## Application resource machine JWTs

Create an `APPLICATION_RESOURCE` M2M client in the target Application and explicitly grant existing Permission
keys. The machine has independent grants; user roles and permission-manifest updates do not grant it access.
Keep its secret on a trusted server. Opaque access tokens are not supported by this integration.

```ts
import { ClientCredentialsTokenClient } from '@axis-iam/vertex/server'

const caller = new ClientCredentialsTokenClient({
  issuer: process.env.IAM_ISSUER!,
  clientId: process.env.IAM_CLIENT_ID!,
  clientSecret: process.env.IAM_CLIENT_SECRET!,
  scopes: ['orders:read'],
})
const token = await caller.requestToken()
```

Send `token.accessToken` only as a Bearer credential to the intended resource; never log it. Every token request
requires distinct, nonempty exact scopes from this client's current grants. There is no refresh token or target override.
The resource configures its trusted issuer and resource audience separately from incoming claims and opts in with
`allowMachineTokens: true`. ES256 machine JWTs require a 300 second lifetime and use 30 seconds of clock skew.
Express exposes `req.machine` and `requireMachineScope('orders:read')`; Nest exposes `CurrentMachine` and
`RequireMachineScope('orders:read')`. Existing user-only accessors and permission guards reject machines unless
explicitly enabled. Machine authorization uses verified exact scopes and makes no user-role resolution request.
Missing/invalid tokens return 401, missing scopes or user-only routes return 403, and unavailable trusted keys return 503.
