# Axis Vertex JavaScript SDK

JavaScript and TypeScript packages for integrating Axis Vertex authentication, RBAC permissions, and security controls.

## Opaque resource access tokens (candidate)

Deploy resource verification before changing a Client's issuance format. JWT remains the default accepted format.
For Node resource APIs, explicitly configure `acceptedTokenFormats: ['JWT', 'OPAQUE']` and
`introspection: { endpoint: issuer + '/oauth2/introspect', clientId: resourceClientId, clientSecret: serverSecret }`
alongside the trusted `issuer`, `endpoint` and `resourceAudience`. Use `AccessTokenVerifier` from
`@axis-iam/vertex/server`, `iamAuth` for Express, or `IamModule.forRoot` for Nest. Enable
`allowMachineTokens: true` only for resource APIs accepting application machine callers.

The introspecting WEB/M2M confidential Client must have explicit verification permission in the same Application.
Keep its credentials on the resource server; SPA/Native/browser code never receives them. Each Opaque request
checks IAM current state with zero positive/negative cache, no retries or JWT fallback. Invalid/inactive tokens
return 401, missing scope 403, and introspection failures 503. JWT and Opaque coexist during JWT→Opaque→JWT;
changing issuance does not revoke existing tokens. Retain JWT acceptance until old JWTs expire. ID tokens and
IAM management tokens remain JWT. The `examples` and clean consumer use exact candidate tarballs, not a new release.

## Current candidate and integration map

This checkout is an **unpublished documentation/API candidate**, not a new npm release. The package manifests still
say `0.1.0`; that version alone does not identify these APIs. Existing `0.1.0` self-hosted preview tarballs are older
immutable artifacts and must not be assumed to include the current transaction, account-security or invitation APIs.
Use the exact reviewed source commit and matching approved artifacts; no registry installation is claimed here.
See the [current integration map](docs/current-integration.md) for authentication, callbacks, security and invitations.

## Permission manifest synchronization (server only)

Import `PermissionManifestClient` only from `@axis-iam/vertex/server` and pass an explicit structured manifest,
separate issuer/Portal endpoints, and an M2M client persisted with `permissions:sync`. Startup defaults to
`DISABLED`; CI validate and deployment upsert are explicit, and development requires `FAIL_FAST` or `CONTINUE`.
Nest uses `permissionManifest: { portalApiEndpoint, manifest, startup }`. Codegen upload consumes structured JSON.
Each command shares three HTTP attempts and fifteen seconds across issuer, Portal and retry waits. Each attempt
includes reading the body and lasts at most five seconds. Upsert retries send the same body and idempotency key.
Results match every submitted key in sorted order. Each validation conflict has matching drift for that key.
A successful upsert is conflict-free. Drift may also include undeclared keys. A missing code origin
appears as `CODE_PROVENANCE_MISSING` in the conflict reason and drift kind.

Disabled startup returns `{ networkAttempted: false, continued: false, result: null }`. Each accepted command
reports mode, outcome, status and duration once to its observer. Development `CONTINUE` requires a redacted
error notification with a known code or a redacted error category. `networkAttempted` tracks whether this startup
entered fetch, including sends that failed immediately. Keep both callbacks brief. The SDK ignores callback exceptions and observes rejected promises
without waiting for completion. Synchronous work blocks the host event loop.

## Which JS surface should I use?

| Package | Runtime | Client type | Uses secret? | Main job |
| --- | --- | --- | --- | --- |
| `@axis-iam/vertex-react` | Browser / React SPA | `SPA` public ApplicationClient | No | Components and hooks for sign-in, sign-up, user UI, and permission gating |
| `@axis-iam/vertex` | Shared core | Public/shared | No | JWT parsing helpers, permission utilities, and browser-safe shared types |
| `@axis-iam/vertex/server` | Node.js / CLI / backend runtime | `WEB` or `M2M` confidential ApplicationClient | Yes | Confidential `IamClient`, `PortalOpenApiClient`, HTTP permission resolver, permission sync, and server verification helpers |
| `@axis-iam/vertex-express` | Express | `WEB` or `M2M` confidential ApplicationClient | Yes | Middleware for protected routes and permission checks |
| `@axis-iam/vertex-nestjs` | NestJS | `WEB` or `M2M` confidential ApplicationClient | Yes | Guards, decorators, and protected route helpers |
| `@axis-iam/vertex-codegen` | CLI / build tooling | `WEB` or `M2M` confidential ApplicationClient | Yes | Permission sync/upload against IAM |

Browser/React always means SPA/public client + PKCE + no `clientSecret`. Server/runtime tooling always means confidential client + bearer-token inspection or permission sync. Redirect sign-in in the React package uses the Axis Vertex login page through a SPA public client. Embedded sign-in discovers backend-enabled provider buttons for the current SPA client and asks Axis Vertex to start the selected broker flow.

## Application Client Contract

Create one business Application for your product, then create the ApplicationClients it needs:

- React/browser uses a `SPA` public ApplicationClient. It has no secret; browser config only takes `clientId`.
- Native/mobile uses a `NATIVE` public ApplicationClient. It has no secret.
- Express/NestJS/Node server packages and `@axis-iam/vertex-codegen` use a `WEB` or `M2M` confidential ApplicationClient with `clientSecret`.
- If a customer WEB app implements interactive browser login itself, the authorization-code flow must use both confidential client authentication at the token endpoint and S256 PKCE (`code_challenge_method=S256` plus matching `code_verifier`). Store OAuth `state` and the PKCE verifier server-side or in an equivalent secure BFF session.
- `clientId` means `ApplicationClient.clientId`.
- `resourceAudience` means `Application.resourceAudience`, for example `api://socratiq`. Resource servers use it to verify access-token `aud`.
- Browser signup, SMS, and passwordless requests use the SPA public `clientId` as JSON `client_id`; they do not take an IAM internal Application UUID or send `X-Application-Id`.

## Packages

| Package | Description | Version |
|---------|-------------|---------|
| [`@axis-iam/vertex`](./packages/core/) | Core runtime -- JWT verification, permission resolution, API client | Unpublished candidate (`0.1.0` manifest) |
| [`@axis-iam/vertex-react`](./packages/react/) | React SDK -- pre-built auth components, RBAC hooks, security hooks | Unpublished candidate (`0.1.0` manifest) |
| [`@axis-iam/vertex-nestjs`](./packages/nestjs/) | NestJS integration -- `IamModule`, guards, and decorators | Unpublished candidate (`0.1.0` manifest) |
| [`@axis-iam/vertex-express`](./packages/express/) | Express middleware -- JWT auth + RBAC permission checking | Unpublished candidate (`0.1.0` manifest) |
| [`@axis-iam/vertex-codegen`](./packages/codegen/) | CLI tool -- sync and upload permission definitions to IAM server | Unpublished candidate (`0.1.0` manifest) |
| [`@axis-iam/vertex-testing`](./packages/test/) | Test utilities -- mock resolver, test helpers | Unpublished candidate (`0.1.0` manifest) |

`@axis-iam/vertex/server`, Express, NestJS, and codegen are server-side surfaces. They verify tokens, resolve permissions through confidential clients, call management APIs, or sync permission definitions. They are not browser login flows and do not replace the Axis Vertex login page.

The decode-only React server helpers and incomplete Hosted-login redirect helper have been retired. Use `JwtVerifier` from `@axis-iam/vertex/server` (or the Express/Nest adapters) for verified server bearer handling. `WebAuthClient` and Express `createWebAuth` are the existing confidential WEB callback helpers; they remain distinct from the explicit CookieSessionTransport/server_session client.

## Quick Start

These examples target the current candidate's public package names. Before installation, obtain approved matching
core/framework tarballs built from the exact reviewed commit and set the `VERTEX_*_TARBALL` variables to their paths.
The commands below do not select a registry release or the older preview tarballs.

### NestJS

```bash
npm install "$VERTEX_CORE_TARBALL" "$VERTEX_NESTJS_TARBALL"
```

```ts
import { Controller, Get, Module } from '@nestjs/common'
import { NestFactory } from '@nestjs/core'
import { permKey, type IamJwtPayload } from '@axis-iam/vertex'
import { IamModule, RequirePerm, CurrentUser, Public } from '@axis-iam/vertex-nestjs'

const MyPermissions = {
  POSTS_READ: permKey('posts', 'read'),
  POSTS_CREATE: permKey('posts', 'create'),
} as const

@Controller('posts')
class PostsController {
  @Get()
  @RequirePerm(MyPermissions.POSTS_READ)
  list(@CurrentUser() user: IamJwtPayload & { permissions: string[] }) {
    return { posts: [], userId: user.sub }
  }

  @Get('health')
  @Public()
  health() {
    return { status: 'ok' }
  }
}

@Module({
  imports: [
    IamModule.forRoot({
      endpoint: process.env.IAM_ENDPOINT!,
      // WEB/M2M confidential ApplicationClient for this Node/NestJS server.
      clientId: process.env.IAM_CLIENT_ID!,
      clientSecret: process.env.IAM_CLIENT_SECRET!,
      // Application.resourceAudience copied from Portal/Admin SDK Config.
      resourceAudience: process.env.IAM_RESOURCE_AUDIENCE ?? 'api://socratiq',
      permissions: [
        { ...MyPermissions.POSTS_READ, displayName: 'Read posts' },
        { ...MyPermissions.POSTS_CREATE, displayName: 'Create posts' },
      ],
    }),
  ],
  controllers: [PostsController],
})
class AppModule {}
```

See full example: [`examples/nestjs-demo/`](./examples/nestjs-demo/)

### Express

```bash
npm install "$VERTEX_CORE_TARBALL" "$VERTEX_EXPRESS_TARBALL"
```

```ts
import express from 'express'
import { permKey } from '@axis-iam/vertex'
import { iamAuth, requirePerm } from '@axis-iam/vertex-express'

const MyPermissions = {
  POSTS_READ: permKey('posts', 'read'),
  POSTS_CREATE: permKey('posts', 'create'),
} as const

const app = express()

// Verify JWT + resolve permissions on every request
app.use(iamAuth({
  endpoint: process.env.IAM_ENDPOINT!,
  // WEB/M2M confidential ApplicationClient for this Express server.
  clientId: process.env.IAM_CLIENT_ID!,
  clientSecret: process.env.IAM_CLIENT_SECRET!,
  // Application.resourceAudience copied from Portal/Admin SDK Config.
  resourceAudience: process.env.IAM_RESOURCE_AUDIENCE ?? 'api://socratiq',
}))

// Require specific permissions per route
app.get('/posts', requirePerm(MyPermissions.POSTS_READ), (req, res) => {
  res.json({ posts: [] })
})

app.post('/posts', requirePerm(MyPermissions.POSTS_CREATE), (req, res) => {
  res.json({ created: true })
})
```

See full example: [`examples/express-demo/`](./examples/express-demo/)

### Express WEB/BFF Hosted Login

`createWebAuth` implements confidential Authorization Code + S256 PKCE while keeping the client secret, verifier,
and complete token set on the server. The browser receives only opaque HttpOnly cookies. Applications must provide
durable transaction and session stores with the atomic operations declared by `@axis-iam/vertex/server`; the SDK
does not select an in-memory or persistence fallback.

```ts
import express from 'express'
import { createWebAuth } from '@axis-iam/vertex-express'

const webAuth = createWebAuth({
  issuer: 'https://auth.example.com',
  clientId: process.env.IAM_WEB_CLIENT_ID!,
  clientSecret: process.env.IAM_WEB_CLIENT_SECRET!,
  applicationOrigin: 'https://app.example.com',
  redirectUri: 'https://app.example.com/auth/callback',
  successRedirect: '/dashboard',
  postLogoutRedirect: '/signed-out',
  transactionStore, // durable save + atomic consume
  sessionStore,     // create/read + revision-checked replace + delete
})

const app = express()
app.get('/auth/login', webAuth.login)
app.get('/auth/callback', webAuth.callback)
app.post('/auth/refresh', webAuth.refresh)
app.post('/auth/logout', webAuth.logout)
app.get('/api/me', webAuth.requireSession, async (req, res) => {
  // accessToken is an explicit server-only request property. Never serialize it.
  const profile = await loadProfile(req.webAuthSession!.accessToken)
  res.json(profile)
})
```

Cookies default to `Secure`, `HttpOnly`, and `SameSite=Lax`. Local HTTP development requires an explicit
`secureCookies: false` override and non-`__Host-` / non-`__Secure-` cookie names. Success and post-logout redirects
are fixed at construction and must remain on `applicationOrigin`.

### React SPA Phase 1 quickstart

```bash
npm install "$VERTEX_CORE_TARBALL" "$VERTEX_REACT_TARBALL"
```

In the IAM Portal:

1. Create one business Application for your product.
2. Create a `SPA` public ApplicationClient for the React app.
3. Add the SPA redirect URI, for example `https://app.example.com/callback`.
4. Add the SPA post-logout redirect URI, for example `https://app.example.com/signed-out`.
5. Add the SPA origin to that ApplicationClient's allowed origins, for example `https://app.example.com`.
6. Configure Application-level `loginInitiationUri` and `postVerificationRedirectUri` for app-owned continuation after IAM hosted email verification.
7. Configure App-level IdPs if needed. Redirect mode lists them on the backend-owned IAM login page. Embedded mode discovers them from IAM for this SPA client. Do not link to `/oauth2/authorization/{id}` from the SDK.

```tsx
import { useState } from 'react'
import {
  IamProvider,
  ForgotPassword,
  ResetPassword,
  SignIn,
  SignUp,
  useRegistrationGrantPreview,
  useIdentityProviders,
  useProviderLogin,
  useAuth,
  usePasswordReset,
  usePermission,
  PermissionGate,
  ConnectedAccounts,
  AccountCenter,
  OrganizationSwitcher,
  OrganizationInvitationAccept,
  UserButton,
} from '@axis-iam/vertex-react'

function App() {
  return (
    <IamProvider
      clientId="your-spa-public-client-id"
      issuerUri="https://auth.example.com"
      redirectUri="https://app.example.com/callback"
      postLogoutRedirectUri="https://app.example.com/signed-out"
    >
      <Dashboard />
    </IamProvider>
  )
}

function Dashboard() {
  const { isAuthenticated, user, login, logout, handleRedirectCallback } = useAuth()
  const canCreate = usePermission('posts:create')
  const [accountCenterOpen, setAccountCenterOpen] = useState(false)

  async function completeCallback() {
    const result = await handleRedirectCallback({ cleanUrl: '/' })
    if (result.status === 'error') throw result.error
  }

  if (!isAuthenticated) return <SignIn />

  return (
    <div>
      <UserButton />
      <p>Hello, {user?.name}</p>
      {canCreate && <button>New Post</button>}
      <PermissionGate permission="admin:access" fallback={null}>
        <AdminPanel />
      </PermissionGate>
      <button type="button" onClick={() => setAccountCenterOpen(true)}>Account settings</button>
      <AccountCenter
        open={accountCenterOpen}
        onOpenChange={setAccountCenterOpen}
        organizationId={user?.orgId ?? null}
        sessionsProps={{ onLoggedOut: () => { void logout({ redirect: true }) } }}
      />
      <OrganizationSwitcher
        onSwitch={(response) => {
          if (response.tokenRefreshRequired) {
            // Refresh or reauthenticate in the app flow before relying on a new org_id claim.
          }
        }}
      />
      <ConnectedAccounts redirectUri="https://app.example.com/account-link/callback" />
    </div>
  )
}
```

The default Authorization Code + PKCE scope set is `openid profile email offline_access`, so a public
SPA client configured with the `refresh_token` grant receives a rotated OAuth refresh token. Supplying
`scopes` overrides that default; omitting `offline_access` intentionally creates a non-refreshable OAuth
session.

`IamProvider` keeps OAuth tokens and resolved permissions in memory by default. This avoids browser-readable durable storage for `access_token`, `refresh_token`, `id_token`, and permissions; users must sign in again after a full page reload. Apps that deliberately accept the XSS/storage risk can opt in to reload-scoped persistence:

```tsx
<IamProvider
  clientId="your-spa-public-client-id"
  issuerUri="https://auth.example.com"
  redirectUri="https://app.example.com/callback"
  tokenStorage="sessionStorage"
>
  <Dashboard />
</IamProvider>
```

Short-lived sign-in OAuth PKCE verifier/state use `sessionStorage` for redirect correlation. Identity-operation provider verifiers remain in memory in the initiating window. With explicit `tokenStorage: 'sessionStorage'`, only a nonsecret pending operation ID is additionally saved under its issuer/client/Application/user/session context.

Pre-GA breaking change: browser persistence uses version 6 of `axis_iam_session`: tokens, explicit OAuth transport provenance, original response-derived `expiresAt`, and owner. Required `/me` plus permissions views reload after restoration and refresh. No permissions or local JWT identity are restored. Embedded/Dialog/Custom primary sign-in uses controlled transactions, completion and OAuth PKCE; legacy Direct sessions are rejected and require reauthentication. There is no primary-action fallback. See the React guide for uncertainty, cancellation and navigation storage.

`useAuth().refreshToken()` and the timer share a refresh transaction; old responses cannot restore a signed-out session or overwrite a newer login. Temporary failures expose `tokenRefreshError`, retain the session until its existing expiry, and require explicit retry. See the [React lifecycle contract and packed consumer harness](packages/react/README.md) for failure, cleanup, and validation details.

`clientId` in React is the `SPA` public `ApplicationClient.clientId`; do not pass or expose a `clientSecret` in browser code. If you pass `audience`, use the Application `resourceAudience` copied from Portal/Admin SDK Config, not a client id. The React SDK discovers `GET {issuer}/.well-known/openid-configuration`, uses Authorization Code + PKCE, and exchanges tokens as a public client. Axis Vertex publishes JWKS at `{issuer}/oauth2/jwks`.

Account-center and B2B Organization surfaces are browser-safe connected-app helpers. Use `AccountCenter` when the host owns one entry trigger and the SDK should provide the accessible `profile`, `methods`, `password`, `security`, `sessions`, and `permissions` dialog navigation. It is controlled with `open` / `onOpenChange`; use `initialSection`, `organizationId`, and individual panel props for composition. The standalone `AccountProfilePanel`, `ConnectedAccounts`, `PasswordChangeForm`, `AccountSecurityPanel` / `AccountSecurityDialog`, `AccountSessionsPanel`, and `AccountPermissionsPanel` remain available. Use [AccountSecurity](packages/react/examples/AccountSecurity.tsx) for public-package prebuilt/headless examples and action-specific binding/authenticator capabilities. The `OAuthClient` facade also exposes password change/forgot/reset, email verification send/verify, session list/revoke/logout, membership checks, and current-user permission summary/check helpers. Organization switching calls `POST /api/v1/auth/me/organizations/current` and returns the backend continuation response; the SDK does not edit JWT `org_id` claims locally.

### Auth entry dialog

`AuthDialog` is the controlled entry point for applications that want an SDK-provided sign-in/sign-up surface. It frames the same public `useAuthFlow` engine and active form used by standalone Embedded components. The default is embedded mode for an in-place dialog. `mode="redirect"` remains available when the application wants the existing hosted redirect behavior.

```tsx
import { useState } from 'react'
import { AuthDialog, SignInButton } from '@axis-iam/vertex-react'

function AuthEntry() {
  const [open, setOpen] = useState(false)

  return (
    <AuthDialog
      open={open}
      onOpenChange={setOpen}
      initialView="sign-in"
      allowSignUp
      signInProps={{ onSuccess: () => setOpen(false) }}
      signUpProps={{ registrationGrant: { type: 'ACCESS_CODE', registrationAccessCode: shortLivedProof } }}
    >
      <SignInButton>Continue</SignInButton>
    </AuthDialog>
  )
}
```

`SignInButton` and `SignUpButton` have localized defaults and accept ordinary button props, children, `className`, and `appearance`. `AuthDialog` is controlled: close controls, Escape, the backdrop, and its trigger call `onOpenChange`; the host owns the resulting state. It renders a centered dialog on desktop and a full-screen surface at mobile widths, traps keyboard focus while open, and restores trigger focus when it closes. Provider locale/localization, `light`/`dark`/`system`, branding, and Appearance precedence are inherited from `IamProvider`; changing them does not recreate the OAuth client or discard an open embedded form. `signUpProps.registrationGrant` is used only for registration/provider signup and is never persisted by the dialog.

Use the surfaces according to their request ownership:

- Hosted redirect: `<SignIn />` or `<SignUp />` with `mode="redirect"` sends the browser to the IAM-hosted authentication page. In `AuthDialog mode="redirect"`, login and signup share that one hosted entry unless `signUpProps.registrationGrant` contains a non-blank hosted-supported `EMAIL_LINK` or `ACCESS_CODE` proof; the application policy must also permit registration before a Sign Up switch appears. `ORG_INVITATION` remains embedded-only because hosted signup rejects it.
- Embedded: `<SignIn mode="embedded" />` and `<SignUp mode="embedded" />` render SDK forms in place. `AuthDialog mode="embedded"` displays a small Sign In / Sign Up switch when registration is available. It mounts one active form and clears the previous attempt on switching.
- AuthDialog: the dialog is a controlled composition and does not create another authentication flow. Choose embedded mode for in-place forms, or redirect mode for a hosted entry (with an explicit registration grant only when a distinct hosted signup path is required).

Custom presentation uses the public `useAuthFlow()` hook. Embedded, Dialog and Custom share the same primary transaction actions, capabilities, registration policy, MFA continuation and cancellation behavior. Hosted keeps its own Authorization Code + S256 PKCE protocol. See the [React auth-entry guide](packages/react/README.md#authentication-entries) and the [public Custom example](packages/react/examples/CustomAuth.tsx).

`AccountCenter` includes responsive modal styling, so Tailwind or host CSS is not required. On desktop it
uses a left menu and one content pane; on small screens it becomes a full-screen dialog with a Menu return
control. A host supplies only its trigger and controlled state. The same additive `appearance`, `className`,
and `style` contract remains available:

```tsx
const accountAppearance = {
  primaryColor: '#164e63',
  textColor: '#17202a',
  mutedTextColor: '#52606d',
  surfaceColor: '#ffffff',
  subtleColor: '#f4f7f8',
  borderColor: '#d7e0e5',
  successColor: '#15803d',
  warningColor: '#a16207',
  dangerColor: '#b42318',
  focusColor: '#0284c7',
  borderRadius: '6px',
}

function AccountSettings({ organizationId }: { organizationId?: string | null }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>Account settings</button>
      <AccountCenter open={open} onOpenChange={setOpen} appearance={accountAppearance} organizationId={organizationId} />
    </>
  )
}
```

The host owns its trigger and state while the SDK owns the dialog and section navigation. `backgroundColor`,
`inputBackgroundColor`, and the other existing/new appearance
tokens can be omitted independently; safe defaults fill every omitted token.

`IamProvider` has a dependency-free host-owned UI configuration contract. Pass the current locale once through
`locale`; built-in `en` and `zh-CN` catalogs are complete, while `zh`, `zh-Hans`, and `zh-CN` resolve to
Simplified Chinese and `en-*` resolves to English. Pass typed `localization` partial overrides only for the copy
you own; the SDK merges them over the selected complete catalog. `colorScheme` accepts `'light'`, `'dark'`, or
`'system'`; `appearance` remains the light/custom appearance and `darkAppearance` is the additive dark override.
Locale and theme changes update text in place without recreating the OAuth client, closing dialogs, clearing form
state, resetting an Account Center section, or refetching data. The SDK does not persist locale or add an i18n runtime.
All SDK-owned visible text, placeholders, ARIA labels, loading/error/success/busy states, and locale-sensitive dates
use this provider-level source. SDK errors use stable error codes first; unrecognized responses render a generic safe
localized message rather than a raw server response.

```tsx
import { IamProvider, type PartialIamLocalization } from '@axis-iam/vertex-react'

const localization: PartialIamLocalization = {
  auth: { signIn: '立即登录' },
  accountCenter: { title: '账户设置' },
}

<IamProvider
  clientId="your-spa-public-client-id"
  issuerUri="https://auth.example.com"
  redirectUri="https://app.example.com/callback"
  locale={i18n.resolvedLanguage}
  colorScheme="system"
  darkAppearance={{ primaryColor: '#0284c7' }}
  localization={localization}
>
  <Dashboard />
</IamProvider>
```

`iamLocalizationEnglish` and `iamLocalizationZhCN` are exported for inspection, but consumers never need to copy
or merge a full catalog. The host owns locale/theme state; the SDK adds no i18n runtime or persistence.

Current-user permission checks call `GET /api/v1/auth/me/permissions` or `POST /api/v1/auth/me/permissions:check` with the user's bearer token. Wildcard semantics are backend-owned for these remote checks; local wildcard utilities remain offline helpers only.

Application invitation continuations use the dedicated journey API, not a raw-token preview/accept endpoint:

```tsx
function InvitationRoute() {
  return <OrganizationInvitationAccept loginMode="embedded" />
}
```

The component synchronously removes `continuation` from the URL, keeps it in memory, and exchanges it only
with the actual Application Client after ordinary OAuth sign-in, or on the user's explicit registration choice.
Account creation/verification never accepts an invitation. The user confirms the displayed role separately.
A lost mutation response requires an authoritative result/status read, not an automatic retry.
`journeyRef` is the safe result/recovery URL value; a ref never replaces missing registration authority.
See `packages/react/examples/InvitationJourney.tsx` and the package READMEs for Embedded, Hosted popup,
Dialog, Custom, Headless, and finite server-session/BFF composition. AccountCenter gains no organization UI.

Generate shared permission constants locally from the same explicit structured manifest:

```bash
pnpm vertex-codegen generate --manifest iam-permission-manifest.json --output src/generated/permissions.gen.ts
```

The generated `PermissionKey` values can be passed unchanged to NestJS `RequirePerm`, React `usePermission`, and
`PermissionGate`; see `examples/shared-permission-consumer`. Generation reads local JSON only and performs zero
network work. Server-side runtime permission resolution remains available through `IamClient` from
`@axis-iam/vertex/server`; it is intentionally absent from the browser-safe root entry. Publication remains a
separate server-only V2 command: `@axis-iam/vertex-codegen upload` obtains an exact `permissions:sync` machine token and
calls Portal. The compatibility V1 registrar and remote `sync` command remain only pending M7 retirement and are
not active onboarding paths.

Import `PortalOpenApiClient` from `@axis-iam/vertex/server` in a server, CLI or background job. Grant the Application's confidential IAM_MANAGEMENT client the scopes for the operations it calls. The SDK sends Basic client authentication to `{issuer}/oauth2/token` with `grant_type=client_credentials` and one exact scope. Only the resulting Bearer token authenticates requests to Portal.

```ts
import { PortalOpenApiClient } from '@axis-iam/vertex/server'

const portal = new PortalOpenApiClient({
  issuer: process.env.IAM_ISSUER!,             // iam-server, for /oauth2/token
  portalEndpoint: process.env.IAM_PORTAL_URL!, // iam-portal, for /open/v1/**
  clientId: process.env.IAM_M2M_CLIENT_ID!,
  clientSecret: process.env.IAM_M2M_CLIENT_SECRET!,
})

const roles = await portal.listRoles({ page: 0, size: 20 }) // roles:read, returns { content, page }
await portal.createRole({ key: 'manager', name: 'Manager' }) // roles:write
```

Both `getUser` (GET) and `batchGetUsers` (POST) use `users:read`. Listing role assignments requires `role_assignments:read`. Each client caches tokens separately by scope until expiry minus the configured skew. A missing or unauthorized request scope fails with `invalid_scope`. Inspect `PortalOpenApiError.code` for `OPEN_API_MACHINE_TOKEN_REQUIRED`, `OPEN_API_INVALID_AUDIENCE` or `OPEN_API_SCOPE_INSUFFICIENT`. After restoring a grant, clear that scope with `portal.clearTokenCache('roles:read')` and explicitly repeat the operation.

Do not import `PortalOpenApiClient`, `IamClient`, or `@axis-iam/vertex/server` from browser/React code, and do not pass `clientSecret` to `@axis-iam/vertex-react`.

### Server Registration Grant Management

Registration Grant management is available only from `@axis-iam/vertex/server`. The M2M client must be explicitly allowed `registration_grants:read`, `registration_grants:write`, and `registration_grants:redemptions:read`.

```ts
const created = await portal.createRegistrationGrant({ type: 'EMAIL_LINK', allowedEmail: 'new.user@example.test' }, 'customer-create-command-1')
if (!created.registrationGrantToken) throw new Error('missing one-time proof')
// Deliver immediately. Never log, cache, or persist the proof.
await portal.revokeRegistrationGrant(created.grant.id)
```

`redirectUri` and `postLogoutRedirectUri` are OAuth ApplicationClient-level allowlisted URIs. `loginInitiationUri` and `postVerificationRedirectUri` are Application-level continuation settings and can be read with `useAuth().getAppContinuation()`. The SDK returns the configured `postLogoutRedirectUri` separately; it never guesses logout redirect from Application continuation fields.

On your OAuth callback route, prefer `handleRedirectCallback()` over manual query parsing. It reads `code`, `state`, `error`, and `error_description` from the current URL or a supplied URL, calls the existing `handleCallback(code, state)` on success, and scrubs callback parameters when running in the browser. `handleCallback(code, state)` remains available for existing integrations.

`logout({ redirect: true, postLogoutRedirectUri })` clears local tokens in all cases. It starts IAM RP-Initiated Logout only when discovery exposes `end_session_endpoint` and the SDK has an `id_token_hint`; otherwise it performs local logout and, when a client-level post-logout URI is configured or supplied, redirects there instead of sending the user to an invalid IAM logout page.

`<SignIn />` in redirect mode starts the standard OAuth flow. If App-level IdPs are enabled, the backend-owned IAM login page lists only runtime-supported providers. Do not use the legacy `/oauth2/authorization/{id}` App-level IdP route in customer apps.

`<SignIn mode="embedded" />` renders an identifier-first SDK UI and backend-discovered provider buttons. Users explicitly select `EMAIL`, `USERNAME`, or `PHONE` from the effective discovered set before entering a value. The SDK never infers kind from email/phone-like text. It offers only methods available for that identifier and intent; signup accepts only server-allowed `EMAIL`/`USERNAME`. PHONE uses explicit region/E.164 input, never locale-based country inference. Redirect mode remains hosted IAM UI and is not affected by embedded behavior.

Primary password, email OTP, SMS OTP and Magic link actions use the Core `AuthenticationTransaction` protocol at `/api/v1/auth/transactions`. Create binds the public client, exact redirect, scopes, random state, S256 and optional OIDC nonce. Controlled challenge/authenticate/MFA/complete calls return state and finally an authorization code; the discovered token endpoint exchanges it once. The SDK loads `/me` and `/me/permissions` before announcing success. No primary endpoint returns tokens directly.

See the [React transaction guide](packages/react/README.md#public-transaction-flow) for exact public actions, Magic link original-tab requirements, TOTP/recovery-code MFA, parent/challenge deadlines, cancellation failure and lost-response recovery. Core exposes the same framework-neutral `AuthenticationTransaction` class. Java, Go and Python currently expose server verification/account APIs and no public primary browser login API; this migration adds no browser protocol facade to those packages.

For embedded provider buttons, discovery determines availability. Provider authorization uses the same public authentication transaction and exact `{ "providerId": "..." }`, original control and backend-returned URL. Embedded/Dialog and Custom share `useAuthFlow` automatic popup/full-page return handling, including required MFA. Use `actions.signInWithProvider(id)` from a user action for the complete popup flow. Full-page navigation uses `actions.startProvider(id)` and the same hook on the registered callback route. No normal completion click is needed. See the React guide for original-tab binding, busy state and safe recovery.

For custom login pages, use the headless hooks:

```tsx
function CustomProviderLogin() {
  const { state, actions } = useAuthFlow()
  if (state.step === 'loading') return <p>Loading sign-in options...</p>
  // A complete host form also renders required MFA and state.error beside the normal form;
  // see packages/react/examples/CustomAuth.tsx.

  return (
    <>
      {state.providers.map((provider) => (
        <button key={provider.id} disabled={state.pending !== null}
          onClick={() => void actions.signInWithProvider(provider.id).catch(() => {
            // state.error carries the typed failure; show it beside the normal login form.
          })}>
          Continue with {provider.displayName}
        </button>
      ))}
    </>
  )
}
```

Use `state.pending` for ordinary busy. A final `useAuthFlow` login failure restores the form and exposes `state.error`; locally committed tokens belonging to that failed attempt are discarded immediately, with best-effort remote revocation that never blocks a new login. Do not add a separate “reload account” state or require logout/reset before retrying. Remove the former `state.recovery` / `retrySessionViews()` integration. No success callback fires until authoritative profile and permissions are ready. Completion response uncertainty receives one bounded original-key reconciliation; credentials/messages and a sent code exchange are never replayed by the SDK. Existing vendored hosts require a separate bundle upgrade; package version `0.1.0` alone does not identify this unpublished candidate.

Sign-in methods, registration capabilities, provider IDs and labels come from IAM discovery for the current `ApplicationClient`. `IamConfig` does not accept static `authMethods` or `socialProviders`; these retired options fail configuration validation. Customize presentation through `appearance`, `colorScheme`, localization or `renderProviderButton`, without changing the discovered provider identity or availability.

`IamProvider` loads the safe `/api/v1/auth/me` view plus `/me/permissions` under the current owner before reporting authentication. It never decodes Access Tokens or uses callback/profile metadata to establish authority.

#### Connected accounts

Manage identifiers and connected providers on an authenticated account settings page through durable identity operations. Provider confirmation binds its proof to the operation using PKCE and finishes in the initiating window.

```tsx
import { ConnectedAccounts, useIdentityOperations } from '@axis-iam/vertex-react'

// Inside IamProvider; register this exact callback URI on your Application Client.
<ConnectedAccounts redirectUri="/identity-operation/callback" />

// Custom presentation uses the same durable state and actions.
const { state, actions } = useIdentityOperations()
await actions.reopen(operationId)
await actions.reauthenticate({ method: 'PASSWORD', password })
// The server advertises remaining proof methods; request target proof only after reauth.
await actions.challenge('EMAIL_OTP')
await actions.complete('EMAIL_OTP', code)
```

`<ConnectedAccounts />` reads identifiers, the versioned login-method envelope and linkable providers. All changes use `/api/v1/auth/me/identity-operations`; no ticket exchange or direct login-method deletion remains. Reauthentication, target proof, final completion and cancellation are separate actions. Provider confirmation uses operation-bound PKCE; keep the initiating window open, then finish the callback there.

Real Google/GitHub account-link browser validation requires IAM running, provider credentials, stable IAM provider callbacks, the SDK callback URI allowed for the SPA client, a logged-in test account, and an operator completing upstream provider login. Without those inputs, local SDK tests validate the contract with mocked IAM responses only.

Troubleshooting:

- Redirect URI mismatch: the absolute `redirectUri` passed to `IamProvider` must match one URI configured on the SPA ApplicationClient.
- CORS failure: add the browser origin to the SPA ApplicationClient `allowedOrigins`; `Application.frontendOrigins` suggestions do not grant CORS.
- Invalid issuer/JWKS: `issuerUri` must be the Axis Vertex issuer root, and discovery should advertise `jwks_uri` ending in `/oauth2/jwks`.

#### End-user signup

`<SignUp mode="embedded" />` starts an email verification operation for your customer application; the completion callback receives a registration result:

```tsx
function Register() {
  return (
    <SignUp
      mode="embedded"
      onSuccess={(registration) => {
        // Navigate to your sign-in page or show a success state.
      }}
    />
  )
}
```

Embedded `<SignUp mode="embedded" />` resolves public auth-methods and auth-policy before showing registration. Signup, self-registration, method readiness, registration-grant policy and password constraints remain authoritative. The retired email verification mode is absent from both public types and validation; there is no OFF/OPTIONAL fallback.

Email registration uses the registration operation protocol: `POST /api/v1/auth/signup` creates a `PENDING_VERIFICATION` operation; challenge/complete/cancel address that operation. A valid email proof is required before activation. Resend honors `auth-methods.resend.emailVerificationCooldownSeconds` and server rate limits. The component neither stores OAuth tokens nor announces sign-in after registration. See the React guide for access-code and grant inputs.

#### Registration grants

Applications with `signupMode: "INVITE_REQUIRED"` render an access-code entry field and do not send
a no-proof signup request. For email-link or Organization invitation routes, keep the proof in a
short-lived application variable and pass it to the embedded component. `OPEN` applications may
also pass a proof so IAM can apply its normal registration post-action semantics.

```tsx
import { SignUp, useRegistrationGrantPreview, type RegistrationGrantInput } from '@axis-iam/vertex-react'

function RegistrationRoute({ registrationGrant }: { registrationGrant?: RegistrationGrantInput }) {
  const previewRegistrationGrant = useRegistrationGrantPreview()

  async function preview() {
    if (registrationGrant) await previewRegistrationGrant(registrationGrant)
  }

  return <SignUp mode="embedded" registrationGrant={registrationGrant} />
}
```

`RegistrationGrantInput` is a discriminated union, so an email-link token, access code, and
Organization invitation proof cannot be supplied together. The preview helper calls the public
unauthenticated preview endpoint and never attaches a bearer token. Keep proof values in memory;
do not write them to browser storage, cookies, URLs, logs, analytics, or rendered content.

Provider sign-in uses the delivered transaction DTO containing only `providerId`.
Provider signup supports mutually exclusive `registrationGrantToken` (2048 max) or
`registrationAccessCode` (128 max) through typed `registrationGrant` options; no legacy broker fallback is used.
Embedded non-Provider registration retains its separate typed grant contract.

IAM Developer Portal registration is a separate IAM-owned onboarding flow. SDKs must not call `POST /portal/v1/auth/register`; developers register through the IAM Developer Portal web app, not through customer application SDK signup.

#### Password reset

Password reset is a generic customer application user flow. It is separate from IAM Developer Portal developer registration.

```tsx
function ForgotPasswordPage() {
  return <ForgotPassword redirectUri="https://app.example.com/reset-password" />
}

function ResetPasswordPage({ token }: { token: string }) {
  return (
    <ResetPassword
      token={token}
      onSuccess={() => {
        // Navigate to your sign-in page.
      }}
    />
  )
}

function CustomResetButton() {
  const { requestPasswordReset, resetPassword, isLoading, error } = usePasswordReset()

  // requestPasswordReset({ email, redirectUri })
  // resetPassword({ token, newPassword })
  return null
}
```

The SDK calls:

```http
POST /api/v1/auth/password/forgot
{
  "email": "user@example.com",
  "client_id": "your-spa-public-client-id",
  "redirect_uri": "https://app.example.com/reset-password"
}
```

```http
POST /api/v1/auth/password/reset
{
  "token": "opaque-reset-token",
  "newPassword": "NewSecret123!"
}
```

Reset success does not auto-login. Show a success state and send the user through the normal sign-in flow.

`<SignIn />` can link to an app-owned reset page without depending on a router:

```tsx
<SignIn forgotPasswordUrl="/forgot-password" />
<SignIn mode="embedded" onForgotPassword={() => openForgotPassword()} />
```

See the runnable paired quickstart runbook: [`examples/react-demo/`](./examples/react-demo/)

## Profile Metadata And Authorization Attributes

Signup/profile responses may include `metadata`. In the React SDK this is profile metadata for display or registration-related profile extensions. It is not App User authorization attributes.

App User authorization attributes are app-scoped management-plane fields shown or edited in Portal/Admin App User detail and may be used by IAM policy, ABAC, or token-claim generation. This SDK does not add a Portal/Admin App User management API in this scope. Runtime authorization checks use JWT identity plus resolved permissions from login responses or `GET /api/v1/auth/me/permissions`; they never use signup/profile metadata.

## Permission Model

All packages use the `resource:action` permission format with wildcard support:

```ts
import { permKey, hasPermission, matchPermission } from '@axis-iam/vertex'

// Type-safe permission keys
const POSTS_READ = permKey('posts', 'read')   // { resource: 'posts', action: 'read' }

// Wildcard matching
matchPermission('posts:read', 'posts:read')   // true
matchPermission('posts:read', 'posts:*')      // true
matchPermission('posts:read', '*:*')           // true
matchPermission('posts:read', 'users:read')   // false

// Check against user's permission list
hasPermission('posts:read', ['posts:*', 'users:read'])  // true
```

## Development

## Server Authorization Management

Authorization management is available only from `@axis-iam/vertex/server`. Configure the confidential client from environment variables and grant only the exact families it needs:

```ts
import { PortalOpenApiClient } from '@axis-iam/vertex/server'
const iam = new PortalOpenApiClient({ issuer: process.env.IAM_ISSUER!, portalEndpoint: process.env.IAM_PORTAL_ENDPOINT!, clientId: process.env.IAM_CLIENT_ID!, clientSecret: process.env.IAM_CLIENT_SECRET! })
const role = await iam.createRole({ key: 'support', name: 'Support' }, { idempotencyKey: crypto.randomUUID() })
await iam.updateRole(role.id, { description: 'Support agents' }, role.etag)
```

Use the exact `roles:read/write`, `permissions:read/write`, `role_permissions:read/write`, and `user_roles:read/write` scope families. These APIs are intentionally absent from root and React/browser exports.

Grant `role_assignments:read` separately to read one page for a role with the server client.
This call selects assignments for one authorized organization in the same Application.

```ts
const assignments = await iam.listRoleAssignments(roleId, {
  assignmentScope: 'ORGANIZATION', organizationId, page: 0, size: 20,
})
```

Each row identifies an assignment. Check membership and live user authorization separately.
For optional labels with `users:read`, see the [single-page batch example](packages/core/README.md#read-role-assignments-server-only).

```bash
pnpm install         # Install all dependencies
pnpm build           # Build all packages
pnpm test            # Run all tests
pnpm clean           # Remove dist/ from all packages
```

## License

Apache License 2.0

### Application identity operations

Password login and registration accept an explicit `LoginIdentifier` (`EMAIL`, `USERNAME`, or `PHONE` with an explicit region when needed). Text never changes the selected kind. Email registration returns a registration operation, not a User or session. Use `client.identity.startRegistration`, `getRegistration`, and `registrationAction` (`challenges`, `complete`, `cancel`). The Registration-Control secret stays in memory and is separate from the email code. If it is lost, restart and choose your own password. Only a completed operation offers sign-in; completion does not sign in automatically.

`client.identity` exposes identifier/version facts, durable create/get/reauthenticate/challenge/authorize/providerCallback/complete/cancel/confirmTransfer actions and independent recovery authorization/status/challenge/completion/cancellation. `useIdentityOperations` exposes the same shared state to Custom and AccountCenter. Preserve the operation ID when a cancellation is uncertain and GET it before retrying. Provider confirmation uses PKCE and a separate window so the initiating context keeps the verifier in memory. The callback page contains no token handling; return to the initiating window to finish confirmation. A receiving account opens the operation ID in its own session and reauthenticates before ACCEPT; REJECT ends the transfer.

`listAccountLoginMethods` returns `{ loginMethodVersion, methods }`; capabilities and unavailable reasons come from the server. Profile PATCH accepts displayName/avatarUrl only; username changes use identifier operations. The old link-ticket/exchange/direct DELETE protocol and hooks are retired. Users without a primary email have a nullable email projection.

### Explicit server_session clients

Use `sessionMode: 'server_session'` plus the public `SessionTransport` for same-origin Cookie/CSRF BFF sessions.
IamProvider/useAuth/useAuthFlow and AccountCenter consume safe session/actions without requiring an Access Token.
No TokenManager is created in this mode; token-only calls reject with UNSUPPORTED_OPERATION. Customers may implement
the finite transport for their own BFF. See packages/react/README.md for configuration, Workspace, operation refs,
purpose step-up, enrollment and caller-owned recovery-code examples. Ordinary oauth_tokens refresh/logout no longer
uses Direct routes or provenance branches; legacy Direct browser sessions require reauthentication.

### Confidential WebAuth OpenID callbacks

`WebAuthClient` requests `openid profile email offline_access` by default. Each OpenID transaction stores
its own random nonce alongside one-use state, S256 verifier and deadline; the authorization URL includes
that nonce. Before creating a server session, the callback verifies the ID Token's ES256 signature through
the discovered same-issuer JWKS, issuer, Client audience, subject, lifetime and transaction nonce. Missing,
invalid or replayed ID Tokens fail with `ID_TOKEN_INVALID` and create no session. Non-OpenID scope sets
send no nonce and retain OAuth-only callback behavior. Existing pending OpenID transactions without a nonce
must restart sign-in. Access Tokens remain opaque; ID Token verification is not an API authorization check.

### Invitation first-factor enrollment

`InvitationJourneyClient` and `ConfidentialInvitationClient` expose `enrollment(ref)`,
`startEnrollment(ref, 'TOTP' | 'WEBAUTHN')`, `completeEnrollment(ref, {enrollmentRef, code | credential})`
and `cancelEnrollment(ref, enrollmentRef)`. These use the finite invitation authority, never ordinary MFA
account-management routes. Completion returns an enrollment view, not tokens; call `get(ref)` to read the
current invitation, then require a separate explicit `confirm`. `InvitationBff` and the server-session
client bridge only these exact routes with host owner/origin/CSRF protections. Keep one-time setup material
in the initiating view only, query uncertain results, and explicitly cancel before restarting lost setup.
