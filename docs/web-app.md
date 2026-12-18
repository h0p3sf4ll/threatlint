---
title: Self-host the web app
description: Configure Auth0, organization access, isolated workers, and persistent profiles for your own deployment.
---

# Self-host the web app

:::info At a glance
- **What it's for:** Host your own copy of the Threatlint web app.
- **Who it's for:** Platform engineers and administrators.
- **Before you start:** A server, an Auth0 tenant and Node.js.
:::

The web app adds Auth0 sign-in to the same Workbench used by the desktop app. Users sign in through the configured GitHub, Apple or approved enterprise SSO connections, or, when the deployment allows it, continue as an anonymous user with a temporary workspace. The login page advertises only providers explicitly enabled in the deployment configuration. Threatlint does not provide a local username/password login or password registration. Each verified identity has its own settings, repository sessions, reports, conversations, dashboards and running jobs. Visitors cannot select another identity's workspace by supplying a profile ID. In a company, finished reports and their findings are also published to a library that every member of that company can browse; see [Shared findings and reports](#shared-findings-and-reports).

The default deployment runs each user's Workbench in a separate Docker container with a separate named home volume. The gateway authenticates HTTP and WebSocket requests before forwarding them to that user's container. Desktop startup remains available through `npm run desktop` and the original local Workbench through `npm start`. Those local entry points keep the operating-system user's existing storage and credentials; they require neither Auth0 nor a company registry. The desktop app can optionally sign in to a gateway to open an organization; see [Desktop app sign-in](#desktop-app-sign-in). `npm start` never signs in.

This reference is for administrators running their own deployment. To use the hosted service, see [Profiles and saved settings](profiles.md). The production-specific [VPS operations runbook](https://github.com/h0p3sf4ll/threatlint/blob/main/docs/web-vps-deployment.md) is maintained in the repository.

## Configure Auth0

The application uses these values:

| Setting | Value |
| --- | --- |
| Auth0 domain | `threatlint.us.auth0.com` |
| SPA client ID | `eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy` |
| Application origin | `https://app.threatlint.dev` |
| Allowed Callback URLs | `https://app.threatlint.dev/` |
| Allowed Logout URLs | `https://app.threatlint.dev/` |
| Allowed Web Origins | `https://app.threatlint.dev` |
| API identifier / token audience | `https://threatlint.dev/api` |

These are application configuration values, including a public SPA client ID. The browser sign-in flow does not use an Auth0 client secret.

Complete the following in the Auth0 Dashboard before a production sign-in:

1. Open the existing application with the client ID above and confirm its type is **Single Page Application**, token endpoint authentication method is **None**, and its callback, logout and web-origin allowlists match the table. Use Authorization Code with PKCE through the browser SDK. Set the JWT signature algorithm to **RS256** and enable OIDC Conformant. See the [official SPA configuration guide](https://auth0.github.io/auth0-spa-js/index.html#configure-auth0).
2. Create or confirm the custom API with identifier **`https://threatlint.dev/api`** and **RS256** signing. Authorize this SPA to request access to that API under the tenant's application-access policy. The audience must identify this custom API, rather than the Auth0 Management API. The browser requests the `openid profile email` scopes for identity information. An access token may contain both this API and the tenant's `/userinfo` URL in its audience array; no custom claims or Auth0 Action are required. See [Auth0's audience documentation](https://auth0.com/docs/secure/tokens/access-tokens/get-access-tokens#multiple-audiences).
3. Under **Authentication > Social**, configure the desired social providers using your own production identity-provider credentials, then enable those connections for this SPA. The expected connection names are `github` and `apple`; set `AUTH0_GITHUB_CONNECTION` or `AUTH0_APPLE_CONNECTION` when the tenant uses other names. Set `AUTH0_ENABLED_PROVIDERS` to the comma-separated providers that are actually ready, in any order: the default is `github`; use `github,apple,sso` only after all social and enterprise connections are configured. Add `anonymous` to offer [anonymous workspaces](#anonymous-workspaces). The login page always lists GitHub and Apple, then SSO, then the anonymous option. Unknown, empty or duplicate provider values fail startup. Google and GitLab sign-in were removed: a value that still lists `google` or `gitlab` fails startup and says what to change. This public availability list needs no Auth0 Management API credential and does not create tenant connections or grant organization membership. Auth0 development keys are not a substitute for production provider credentials. Follow each provider's Auth0 setup guide for its provider-side callback and credential requirements. See [Auth0 social identity providers](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers).
4. Configure approved enterprise identity providers under **Authentication > Enterprise** and enable them for this SPA. The SSO action uses Auth0 Universal Login, where the tenant's connection discovery and enterprise policy select the provider.
5. Disable **all Database connections** for this SPA, including `Username-Password-Authentication`, and disable database sign-up. Enable only the configured social connections and approved enterprise connections. The backend also rejects Auth0 database identities whose subject starts with `auth0|`.

### Desktop app sign-in

The desktop app can sign in to this gateway with the same accounts and organizations as the web app (see [Open your organization in the desktop app](profiles.md#open-your-organization-in-the-desktop-app)). It is optional and off until you configure it: with `AUTH0_DESKTOP_CLIENT_ID` unset, `POST /auth/desktop/session` answers 404 and the desktop app says organization sign-in is not available. Everything else on the desktop works as before.

The desktop app is a separate Auth0 application in the same tenant, a native public client:

| Setting | Value |
| --- | --- |
| Application type | **Native** |
| Token endpoint authentication method | **None** (Authorization Code with PKCE, no client secret) |
| Grant types | **Authorization Code** and **Refresh Token** |
| Allowed Callback URLs | `http://127.0.0.1/callback` (the desktop app listens on a new loopback port for each sign-in, as RFC 8252 describes) |
| Allowed Logout URLs and Allowed Web Origins | None. Desktop sign-out does not end the browser's Auth0 session. |
| Refresh tokens | **Refresh Token Rotation** on, with an absolute lifetime your policy accepts |
| API access | The same custom API, `https://threatlint.dev/api` |
| Connections | The same social and enterprise connections as the SPA; **all Database connections** disabled |
| Organizations | Enabled with the same behavior as the SPA: **Both** personal and business users |

1. Create the Native application with the settings above and note its client ID. It must not be the SPA's client ID.
2. Set `AUTH0_DESKTOP_CLIENT_ID` to it in the gateway's environment and restart the gateway. A value that is not a client ID, or that equals `AUTH0_CLIENT_ID`, fails startup. `GET /auth/config` then names it as `desktopClientId`, which is how the desktop app learns that sign-in is available.
3. Confirm with a real sign-in from the desktop app that the tenant accepts the loopback callback on the port the app chose. Auth0 shows a callback mismatch error when it does not.

The desktop app signs in to `https://app.threatlint.dev` unless told otherwise. To point it at your own gateway, set `THREATLINT_GATEWAY_URL`, or `gatewayUrl` in `~/.threatlint/org.json` or a company installer's `org.json` (`org bootstrap` distributes it too). The value is the gateway's origin alone, such as `https://app.example.test`: `https://`, with no path, query or credentials (`http://` only for a loopback test host). A setup link cannot change it. With an invalid value, the desktop app logs why and offers no organization sign-in. The desktop app reads the tenant, the client ID, the audience and the enabled providers from that gateway's `GET /auth/config`, so they always match the web app.

The desktop app opens the person's default browser at the tenant's `/authorize` page with PKCE (S256), `state` and `nonce`, the scopes `openid profile email offline_access`, the API audience, the provider's connection and, for an organization, its `organization` ID. It exchanges the access token at `POST /auth/desktop/session` (`Authorization: Bearer <access token>`, and `X-Threatlint-Company: <slug>` for an organization). The gateway applies exactly the checks of a browser sign-in, with the desktop client ID in place of the SPA's: the token's signature, issuer, audience and authorized client, the identity provider, the `org_id` membership and the company mapping. A refusal answers as it does for the browser. The answer is a desktop session token in the JSON body; it never sets a cookie and does not end the person's browser session. Desktop sign-ins and renewals count against the same per-address sign-in limit as browser sign-ins (100 per 15 minutes), and the desktop app waits a minute after a 429 instead of retrying.

A desktop session is a bearer session:

- It is accepted only in an `Authorization: Bearer` header on a request with no `Cookie` header. A desktop token sent as a cookie, a browser session sent as a bearer, and a request carrying both are refused with 401. Because browsers never add an `Authorization` header on their own, such a request skips the same-origin checks; the `Host` check still applies.
- It reaches only `GET /auth/session`, `GET` and `POST /auth/organizations`, `POST /auth/logout`, `POST /auth/desktop/session`, `/api/access` and `/api/access/*`, and `/api/library/*`. Every other path answers 403 with code `desktop_route`, so a desktop session never starts a profile worker or opens a review WebSocket.
- It lasts no longer than its access token, and at most 7 days. Roles, membership checks and removal apply to it as to a browser session. `POST /auth/logout` with the bearer ends it.

### Anonymous workspaces

With `anonymous` in `AUTH0_ENABLED_PROVIDERS`, the login page shows **Continue as an anonymous user** below **Continue with SSO**. It opens a personal workspace without an account and without Auth0: the gateway itself creates the identity and its session cookie.

- The workspace lasts 24 hours in that browser and ends when its person signs out. Nobody can reach it again after that, not even its person, so the gateway drops its record the next time someone opens an anonymous workspace. Its profile data stays on the server like any profile's; remove old profile volumes yourself if disk space matters.
- At most 100 anonymous workspaces are open at once. After that the gateway answers that anonymous access is at capacity and asks the visitor to sign in. Opening one counts against the same per-address sign-in limit as any sign-in.
- Anonymous workspaces are personal only. A company entry point (`/c/<slug>/login`) never offers one, and they cannot discover, join or create organizations. A Supabase user is never created for them.
- They share the gateway's profile runtimes (8 at once by default) with signed-in users. An idle runtime is stopped to make room, but a burst of anonymous visitors can still make signed-in users wait.
- Signing in with an account later opens that account's own workspace. Nothing moves over from the anonymous one.

### Moving off Google sign-in

The gateway no longer accepts `google-oauth2|…` subjects. Sessions those accounts already hold end at their next request. Their saved profiles, organization memberships and access records stay on disk and still load, and company administrators can still remove them from the member list, but they cannot sign in again or be granted access. A person who signed in with Google gets a new, empty profile when they sign in with GitHub or another provider, because the profile is keyed by the verified subject. Unless Auth0 has linked the two accounts under one subject, an administrator adds the new identity to each company again. Disable the `google-oauth2` connection for this SPA in Auth0 as well.

GitLab sign-in was also removed. If you created a GitLab custom social connection in Auth0 for it, disable or delete it, so the SSO button's Universal Login cannot offer it.

Auth0 Dashboard changes require tenant administration. The repository includes no tenant credentials and does not automatically configure APIs or provider secrets. Organization self-service uses the separate, optional server-side Management API configuration below. The supplied domain and client ID alone do not establish that tenant settings are complete.

## Authentication and profile identity

The browser uses the official `@auth0/auth0-spa-js` SDK for Authorization Code with PKCE. The gateway uses the official `@auth0/auth0-express-api` SDK to validate the API access token's signature, issuer, audience and authorized SPA client. It then obtains identity information through the official `@auth0/auth0-auth-js` SDK's UserInfo operation and binds the resulting server session to that identity. Session cookies are HttpOnly and bounded by the validated access token's expiry. The desktop app's access tokens go through the same validation with its own client ID, and its session is a bearer token rather than a cookie (see [Desktop app sign-in](#desktop-app-sign-in)).

Personal profiles use the verified issuer and subject (`iss` + `sub`), which map to a stable internal profile ID. Company profiles additionally include the verified Auth0 organization ID. Email addresses are display information and never merge profiles. Signing into the same identity and organization on another browser restores that profile's saved settings. Different identity-provider accounts remain separate unless Auth0 has already linked them under the same verified subject.

## Company sign-in

Users first sign in with a configured provider. With organization management enabled, Threatlint looks up the verified identity's Auth0 memberships, including memberships added before the person's first Threatlint visit. It opens a single organization automatically, offers a choice when there are several, and offers organization creation when there are none, with the hint "Expecting an invitation? Open the link in your email." A person who opens an [invitation link](#invite-members) skips this choice: after sign-in, Threatlint accepts the invitation and opens that organization. A personal profile remains available. Choosing an organization starts a second organization-scoped Auth0 authorization; the initial personal cookie alone cannot enter it.

The [desktop app](#desktop-app-sign-in) follows the same steps: a personal sign-in, then the list from `GET /auth/organizations`, then a second organization-scoped authorization. It opens a single organization automatically, but never right after that organization refused the account. It does not create organizations or accept invitations: a person accepts an invitation on the web, then chooses the organization in the desktop app. When Auth0 or the gateway refuses the account for the chosen organization, the desktop app ends its gateway session, removes its saved sign-in and shows the same message as the web login page.

Existing company entry points remain available at `https://app.threatlint.dev/c/<slug>/login`. Administrators may seed their names through a service-owned JSON registry and set `THREATLINT_COMPANIES_FILE` to its absolute path. Start with `web/companies.example.json` and replace the example organization IDs with real IDs from the configured tenant:

```json
[
  { "slug": "acme", "name": "Acme", "auth0OrganizationId": "org_0000000000000001" }
]
```

The zeros above are an example ID, not an existing organization. Slugs and organization IDs must each be unique. Keep this file outside the website's document root, readable by the service and writable only by administrators. Restart the gateway after seed-registry changes. Discovered and self-created organizations are saved separately in the persistent gateway state; this seed file need not be rewritten. When both sources describe the same organization ID, the seed file controls its name and slug.

In Auth0, enable Organizations for this SPA, and for the desktop app's Native application when you configure one, and select **Both** personal and business users (`organization_usage=allow`) to retain personal sign-in. Create each organization, enable its approved connections and add its members. Organizations availability depends on the tenant's Auth0 plan. Do not assume email-domain matching grants membership; with a Both application, provision membership explicitly through the Dashboard or an authorized management workflow. See [organization behavior](https://auth0.com/docs/manage-users/organizations/configure-organizations/define-organization-behavior) and [auto-membership requirements](https://support.auth0.com/center/s/article/organization-auto-membership-feature-requirements).

The browser SDK passes the server-provided immutable Organization ID through its `organization` parameter. All companies use the same root callback `https://app.threatlint.dev/`; no per-company Auth0 callback is needed. The gateway requires the validated token's `org_id` to match the chosen organization and, when Management is configured, checks current Auth0 membership. A URL slug, email match or email domain cannot grant company access. Company A, company B and personal profiles remain separate for the same person. See [Auth0 organization tokens](https://auth0.com/docs/manage-users/organizations/using-tokens).

### Enable organization discovery and administration

This requires an Auth0 tenant plan with Organizations and a separate **Machine to Machine** application. Its secret belongs only in the gateway's restricted service configuration, never in the SPA, browser, worker environment, repository or image.

1. Authorize that M2M application for the same tenant's **Auth0 Management API**. Grant only `read:organizations`, `create:organizations`, `read:organization_members`, `create:organization_members`, `delete:organization_members`, `read:organization_connections`, `create:organization_connections`, and `read:users`. Threatlint requests these scopes with a server-side client-credentials exchange; the browser still requests the Threatlint custom API audience.
2. Set `AUTH0_MANAGEMENT_CLIENT_ID` and `AUTH0_MANAGEMENT_CLIENT_SECRET` on the gateway. Both are required together. These credentials must belong to the tenant configured by `AUTH0_DOMAIN`.
3. Set `AUTH0_ORGANIZATION_CONNECTION_IDS` to the comma-separated Auth0 connection IDs approved for newly created organizations, such as `con_...`. Use connection IDs rather than social connection names. These connections must already be configured for the SPA. Include every connection invited members sign in with, such as GitHub, or the organization sign-in after they accept fails. Without this list, existing membership discovery and administration work, but organization creation is disabled.
4. For existing organizations, disable **Membership on Authentication** and any applicable organization sign-up option on their connections. New organization connection requests set `assign_membership_on_login: false` and omit provider-inapplicable sign-up fields. Only the creator is explicitly added. A shared connection or matching email domain must never automatically enroll someone.
5. Restart the gateway, sign in, and verify organization discovery, creator administration, an invited member's first sign-in, and last-administrator protection. Verify that signing out and choosing the personal profile restores its separate settings.

The app generates each new organization's name/slug and records its creation request before calling Auth0. Retrying that request resumes it after a network failure or gateway restart. A completed retry never re-adds a removed creator or reverses a later role change. Preserve `organizations.json`, `organization-operations.json`, `identities.json` and the `management` directory with the rest of gateway state.

Without Management credentials, existing seeded organization sign-in continues to work. Discovery, creation, complete administrator member lists, invitations, and membership changes show an unavailable error; they do not pretend an empty list means the identity has no memberships. Existing profile-ID role assignments remain available for compatibility. With Management enabled, successful membership checks are cached for at most five seconds; a failed refresh denies access rather than using an expired result. Auth0's membership indexes are eventually consistent, so external changes can take longer to appear. Removals through Threatlint revoke that company identity's cookies and sockets immediately, while retaining its saved profile data.

See Auth0's [user organization lookup](https://auth0.com/docs/api/management/v2/users/get-user-organizations), [organization creation](https://auth0.com/docs/api/management/v2/organizations/post-organizations), and [organization member listing](https://auth0.com/docs/api/management/v2/organizations/get-organization-members) API references.

### Create Supabase users on sign-in

The gateway can give everyone who signs in with GitHub a user in the team library's Supabase project ([deploy/supabase/README.md](../deploy/supabase/README.md)), so the library owner no longer creates each account by hand. It creates the user the way that guide's **Add a member** step does: confirmed, with no password. It never makes them a library member: the owner still adds their `threatlint_members` row, so a new user sees no shared report until then.

1. In the Supabase project, open **Project Settings → API Keys** and create a secret key (`sb_secret_…`) for the gateway. A legacy `service_role` key also works.
2. Set `THREATLINT_SUPABASE_URL` to the project URL and `THREATLINT_SUPABASE_SECRET_KEY` to that key in the gateway's restricted service configuration. The key bypasses row-level security: never put it in `org.json`, an installer, the browser or a worker. Profile workers do not receive it.
3. Restart the gateway. A key that is not a secret or `service_role` key, a missing URL, or a URL that is not a Supabase project host (see `THREATLINT_SUPABASE_ALLOWED_HOSTS`) stops startup with a message that names the setting.

Only a GitHub sign-in creates a user, and only when GitHub marked the email verified. Apple and enterprise SSO sign-ins do not. An email that already has a user is left as it is. If Supabase cannot be reached or refuses, sign-in still completes, the gateway logs the reason without the email address, and the person's next GitHub sign-in tries again.

### Invitations and organizations in Supabase

In production the gateway keeps its organizations and member invitations in the same Supabase project, so every gateway replica and restart sees the same invitations. They are in the tables of [`0002_threatlint_gateway_directory.sql`](../deploy/supabase/migrations/0002_threatlint_gateway_directory.sql): organizations, invitations, each link sent, the accounts waiting for approval, and the history of each invitation.

1. Apply both migrations to the project ([deploy/supabase/README.md](../deploy/supabase/README.md), step 1).
2. Set `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_SECRET_KEY` as in [Create Supabase users on sign-in](#create-supabase-users-on-sign-in).
3. Set `THREATLINT_SUPABASE_ENCRYPTION_KEY` to 32 random bytes in base64 (`openssl rand -base64 32`) in the same restricted service configuration. Never put it in the SPA, browser, profile workers, image or repository; profile workers do not receive it. Back it up with the gateway's other secrets: without it, the encrypted columns cannot be read again.
4. Restart the gateway. A key that is not 32 bytes in base64 stops startup with a message that names the setting.

The gateway encrypts every invited email address, the names of inviters and of accounts waiting for approval, and the organization names with AES-256-GCM before they leave it, bound to their row and column. To find an open invitation to the same address, it stores an HMAC of the address as well. Supabase never holds the key. Auth0 subjects (`github|123`) and Auth0 organization IDs stay readable; Auth0 holds them in clear as well. A link's token is stored only as its SHA-256 hash.

Only the gateway reaches these tables: their rights are revoked from every API role, the secret key's `service_role` included, and the gateway calls `security definer` functions that only `service_role` may run. Nothing is deleted. An invitation ends with a status: `accepted`, `revoked`, `declined`, `expired` (recorded by the organization's next change after its link expired) or `withdrawn` (its email could not be sent). A trigger refuses every `delete` and `truncate`. To rotate the key, see [deploy/supabase/README.md](../deploy/supabase/README.md), step 7.

Each new organization is saved there before its creation completes, and at every start the gateway saves the organizations it knows and moves any invitations an earlier gateway kept in `management/invitations.json` into the project, once. An earlier invitation that is still open, for an address the organization has invited again since, is moved as revoked: the newer invitation's link is the one that works. Without the project and the key, a gateway on any address other than `127.0.0.1`, `localhost` or `[::1]` refuses invitations and organization creation with 503 and code `invitation_store_unavailable` (or `organization_operation_unavailable`), naming what to configure; sign-in and everything else keep working. A loopback development gateway without them keeps the same records, encrypted and never deleted, in `management/invitations.json` with its key in `management/invitations.key`.

There are no password-creation commands, local password endpoints or development authentication bypasses. Old `accounts.json` files from the earlier local-account implementation are ignored. Their profile files are retained, but federated sign-in creates its own profile; legacy data is not automatically associated by matching email. Any future migration must explicitly prove the destination identity and preserve the source data.

## Organization access controls

Company members have one of three roles. The gateway enforces roles on every API request before forwarding it to a profile or the shared integration service; browser controls are only a convenience.

| Role | Access |
| --- | --- |
| Administrator | Read data, run reviews, manage findings, configure connections and settings, and assign company roles. |
| Analyst | Read data, select personal models and session credentials, connect personal source sessions, run reviews, import or create tracker findings, sync tickets, and close proven false positives. Persisted integration credentials and organization connections are read-only. |
| Viewer | Read data and reports and choose their own Guided/Advanced experience. Cannot run reviews, open review WebSockets, configure models or integrations, or update trackers. |

Personal web profiles and the local desktop are owned by their individual user and have administrator permissions. A desktop app signed in to an organization has its member's role there instead, and the gateway enforces it. An invitation grants **viewer** unless the administrator chooses another role. Members who joined by other means, such as the Auth0 Dashboard, default to **analyst** until an administrator assigns a role. Self-service creation explicitly assigns its creator as administrator; joining an existing organization never promotes its first visitor. To bootstrap an existing company's administrator, set `THREATLINT_ADMIN_SUBJECTS` on the gateway to a comma-separated list of exact, verified Auth0 subjects (for example, `github|123456`). This service-owned setting applies only after that subject signs into an organization of which it is a verified member. Restart the gateway after changing it and sign in again. Never use email addresses or unverified request headers as administrator selectors.

Analysts can save their own model preferences (`/api/model-preferences`), use session model credentials, and connect or disconnect in-memory source sessions (`/api/scm/connections`) inside their isolated profile. Those choices cannot change another member's runtime or the shared organization connections. Administrator permission remains required for the persisted connections in **Settings > Integrations** and for legacy saved ServiceNow, Semgrep, GitHub App, Azure DevOps and scanner credentials. Analysts can activate an administrator-configured source connection in their own runtime without seeing its token.

Alternatively, a trusted Auth0 Action may put `['administrator']`, `['analyst']`, or `['viewer']` in the access token's `https://threatlint.dev/roles` custom claim. The gateway reads this claim only after the existing official SDK verifies the token and the organization membership. A plain `role` claim, request body, UserInfo field or `X-Threatlint-Role` header cannot assign a role. When multiple recognized roles are supplied, administrator takes precedence, followed by analyst and viewer. Claim-based changes take effect at the next login. Existing sessions created before roles were introduced default to analyst until the user signs in again.

Use **Settings > Roles & access** to list actual Auth0 members, including people who have never opened Threatlint, and assign their roles. Matching email addresses never link identities or enroll other accounts. An administrator assignment persists across later logins, including subsequent identity-provider role claims. Membership and roles are always bound to this organization and the exact verified issuer/subject. The API prevents demoting or removing the last current administrator. Role changes affect the next API request immediately; a demotion to viewer also closes an existing review socket and stops the member's Workbench, with any review sets, imports, and jobs running in it. Removal preserves profile files, revokes the removed identity's company sessions, and stops their Workbench the same way. Removing a member directly in Auth0, outside **Roles & access**, does not stop work already running in their Workbench. If a removal's Auth0 call fails, local access stays blocked until an administrator chooses **Restore access**.

The gateway stores roles and central connection/finding records under `management/organizations/<sha256 of verified organization ID>/` inside `THREATLINT_WEB_STATE_DIR`. Personal central records use `management/personal/<profile UUID>/`. Company rename/slug changes retain this shared scope. These directories are private gateway state and are never mounted in a profile worker. Keep the gateway state volume persistent and access-restricted alongside `identities.json`. With [PostgreSQL](#postgresql) configured, these records and `identities.json` are kept in the database instead; only the encryption key files stay in the directory. Repository sessions, conversations and legacy integration credentials remain isolated in each profile. Connections and findings configured through the organization management interface are shared, and so are finished reports through the [report library](#shared-findings-and-reports).

`GET /api/access` exposes the current `role`, boolean `permissions`, supported `roles`, and (for company administrators with Management configured) all current `members`. `POST /api/access/members` accepts `{ "subject": "github|123456", "role": "viewer" }` for a current member's role or to restore a member whose access is blocked; the earlier profile-UUID form is retained. A subject that is not a member is refused with 404: invite them instead. `DELETE /api/access/members/<encoded-subject>` removes an existing member. Normal session, same-origin and active-profile checks apply; none of these requests accepts a client-selected organization scope.

### Invite members

A new member joins only through an email invitation. Threatlint no longer looks up existing accounts by email, and the person does not need to have signed in before.

1. An administrator enters the person's email address and a role under **Invite a member**, then chooses **Send invitation**. The role defaults to viewer. Threatlint emails a link from support@threatlint.dev with the subject "Threatlint: Invitation to join {organization}".
2. The person opens the link (`https://app.threatlint.dev/invite#t=<token>`) and signs in with GitHub, Apple or the organization's single sign-on. They need no password and are not asked to create an organization.
3. If the account's email is verified and is the invited address, they join with the invited role and Threatlint opens the organization. A sub-address of the invited mailbox counts as the invited address: an account verified as `name+tag@example.com` (or `name+@example.com`) joins with an invitation to `name@example.com`, and the reverse, whatever the domain's own mail rules are. The domain must be the same.
4. Otherwise the invitation waits for approval: the signed-in email differs (for example, the email on their GitHub account), is missing, or is not verified. Every invitation for the administrator role waits for approval as well. **Pending invitations** then shows "Accepted by {provider} account {email}". An administrator chooses **Approve** to add exactly that account, or **Decline** to end the invitation. If someone else opens the same link before then, their account replaces the one waiting, and an approval of the earlier account is refused. While it waits, the page offers **Show my workspaces** and **Use another account**, and a later sign-in in that tab goes to the workspaces, not back to this screen. The workspaces are the account's usual list: until the approval, an account with no organization sees the usual choice to create one.
5. An account that already belongs to the organization, such as the administrator who sent the invitation and is still signed in, only opens the organization: the invitation stays pending for the person it was sent to and no role changes. An approval of an account that is already a member is refused with 409; decline it instead.

An invitation lasts 7 days and works once. **Resend** sends a new link and stops the old one; **Revoke** stops it. An organization can have at most 200 pending invitations and send at most 20 invitation emails, new or resent, in 24 hours. When a person whose access was removed opens a new invitation with the removed account, it always waits for approval and is marked as previously removed; approving it restores their access. The email names the inviting administrator's address only when Auth0 reports it as verified. An organization whose name looks like a web or email address must be renamed before it can send invitations.

Invitations need [organization administration](#enable-organization-discovery-and-administration), the [Supabase database](#invitations-and-organizations-in-supabase) and an email provider. Threatlint sends through [Resend](https://resend.com/docs/api-reference/emails/send-email):

1. In Resend, add and verify the `threatlint.dev` domain, then create an API key with sending access only. The DNS records are in [the deployment guide](web-vps-deployment.md#configure-invitation-email).
2. Set `THREATLINT_MAIL_API_KEY` to that key in the gateway's restricted service configuration. The key belongs only to the gateway: never put it in the SPA, browser, profile workers, image or repository. Profile workers do not receive it.
3. Optionally set `THREATLINT_MAIL_FROM` (default `Threatlint <support@threatlint.dev>`) and `THREATLINT_MAIL_REPLY_TO` to a mailbox someone reads. A sender or Reply-To without the key, or a value that is not an email address or `Name <address>`, stops startup.
4. Restart the gateway.

Without the key, sending an invitation answers that invitation email is unavailable. If Resend refuses or cannot be reached, the invitation is kept as withdrawn and its link never works, so the administrator can send it again; a withdrawn invitation counts against no limit. The gateway keeps invitations in [Supabase](#invitations-and-organizations-in-supabase), with only a hash of each link's token.

The invitation routes are for company administrators only; anyone else gets 403. Each answer carries an invitation as `{ id, email, role, status, createdAt, expiresAt, invitedBy: { displayName } }`, where `status` is `pending` or `awaiting_approval`; an item awaiting approval adds `claimedBy: { subject, provider, displayName, email, emailVerified }`. No answer contains a token or a link.

| Route | Body | Answer |
| --- | --- | --- |
| `GET /api/access/invitations` | none | `{ invitations: [...] }`, newest first, open invitations only |
| `POST /api/access/invitations` | `{ email, role }`; `role` is optional and defaults to `viewer` | 201 with `{ invitation }`, once the email is sent |
| `POST /api/access/invitations/<id>/resend` | none | `{ invitation }` with a new expiry; the earlier link stops working |
| `DELETE /api/access/invitations/<id>` | none | `{ invitation }` with status `revoked` |
| `POST /api/access/invitations/<id>/approve` | `{ subject }`, the `claimedBy.subject` that was shown | `{ invitation }` with status `accepted` |
| `POST /api/access/invitations/<id>/decline` | `{ subject }` | `{ invitation }` with status `declined` |

Sending and resending share one budget per administrator, and revoking, approving and declining another: 100 of each in 15 minutes, then 429 with `Retry-After: 900`. Unknown body keys, an email that is not exact, or an unknown role answer 400. A second invitation to an address that has one open, a full organization, or a claim that changed since it was shown answer 409. The organization's daily email limit answers 429. A provider failure answers 503 with code `invitation_email_unavailable`. When the Supabase database does not answer, or is not configured, the answer is 503 with code `invitation_store_unavailable` and `Retry-After: 5`.

`POST /auth/invitations/accept` takes `{ token }`, the value after `#t=` in the link, with the access token of the invitee's personal sign-in as a bearer token. It needs the personal session of that same issuer and subject; an organization or anonymous session gets 403. The gateway reads the email and whether it is verified from Auth0 UserInfo, never from the request. It answers `{ status: "accepted", company }` when the person joined, `{ status: "member", company }` when the account already belongs to the organization (nothing changes), or `{ status: "awaiting_approval" }`. An unknown, used, expired or revoked token always gets 410 with "This invitation is no longer valid. Ask your administrator to send a new one." A removed identity gets 403 and the invitation stays open. The route is limited per profile like the routes above. The `/invite` page serves the sign-in page, which moves the token from the URL fragment into session storage and removes it from the address bar; the fragment never reaches the server or its logs.

## Requirements

- Node.js 22.12.0 or later and npm on the gateway host.
- Docker Engine, with the Docker CLI available to the gateway service account.
- A persistent, access-restricted directory for profile identity and session data.
- An HTTPS reverse proxy for a public deployment.
- PostgreSQL 14 or later for a production deployment (see [PostgreSQL](#postgresql)). Without it, the gateway keeps its state in files in the state directory. Either way, one gateway serves the state: one per state directory, and one per database.
- Network access to the configured Auth0 domain and from profile containers to the model providers, source hosts, trackers and applications users choose to assess.

The gateway needs permission to create containers and named volumes. Run it as a dedicated service account on a dedicated host. Profile containers do not receive the Docker socket, gateway credentials, gateway state directory or another profile's volume.

## Build and start

Run these commands from the repository root:

```sh
docker build -f Dockerfile.web -t threatlint-profile:local .
cd web
npm ci --omit=dev --ignore-scripts
```

Copy `.env.example` to `.env`, adjust the state directory for your host, and start with Node's environment-file support:

```sh
node --env-file=.env web-server.cjs
```

Alternatively, configure environment variables in your service manager or shell and run `npm run start:web`. The default origin is `https://app.threatlint.dev`. For example, in a POSIX shell:

```sh
export AUTH0_DOMAIN=threatlint.us.auth0.com
export AUTH0_CLIENT_ID=eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy
export AUTH0_AUDIENCE=https://threatlint.dev/api
export THREATLINT_WEB_ORIGIN=https://app.threatlint.dev
export THREATLINT_WEB_STATE_DIR=/var/lib/threatlint-web
export THREATLINT_PROFILE_IMAGE=threatlint-profile:local
export THREATLINT_PROFILE_NAMESPACE=threatlint-production
export THREATLINT_DATABASE_URL='postgres://threatlint:<password>@127.0.0.1:5432/threatlint'
```

Or in PowerShell:

```powershell
$env:AUTH0_DOMAIN = 'threatlint.us.auth0.com'
$env:AUTH0_CLIENT_ID = 'eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy'
$env:AUTH0_AUDIENCE = 'https://threatlint.dev/api'
$env:THREATLINT_WEB_ORIGIN = 'https://app.threatlint.dev'
$env:THREATLINT_WEB_STATE_DIR = 'C:\ProgramData\ThreatlintWeb'
$env:THREATLINT_PROFILE_IMAGE = 'threatlint-profile:local'
$env:THREATLINT_PROFILE_NAMESPACE = 'threatlint-production'
$env:THREATLINT_DATABASE_URL = 'postgres://threatlint:<password>@127.0.0.1:5432/threatlint'
```

Start the gateway in the configured environment:

```sh
npm run start:web
```

Auth0 controls which identities may sign in. Threatlint creates the durable profile on the first accepted federated sign-in. Do not add a client secret to the SPA environment.

The gateway binds to `127.0.0.1:3000` by default. Point the reverse proxy at that address and preserve the incoming Host header. The externally visible origin must match `THREATLINT_WEB_ORIGIN`, including the port when nonstandard. Forward WebSocket upgrades as well as HTTP requests. Terminate TLS at the proxy and keep the backend listener off the public network.

Two ServiceNow settings belong to the server and apply to every profile. `THREATLINT_SNOW_ISST_TABLE` names the concrete table of the Information Security tasks (ISST) that reports are uploaded to, such as `u_example_infosec_task`, for an instance on which Threatlint cannot find it by itself. `THREATLINT_SNOW_ALLOWED_HOSTS` lists, comma separated, the host names of ServiceNow instances outside `service-now.com`, such as `snow.contoso.example`. Set them in the gateway's environment: the gateway passes them on to every profile worker, in process and Docker mode alike. It passes a table name only when a worker accepts it (lowercase letters, digits and underscores, starting with a letter, and never `task`), and of the host list only the entries that are plain host names (at most 100); anything else is dropped. No ServiceNow credential is passed on: each profile keeps its own. A worker reads them when it starts, so restart the gateway after changing them.

`THREATLINT_MAX_PROFILES` limits active profile workers and defaults to `8`. Workers without connected clients or background jobs are reclaimed after 15 minutes; when capacity is needed, the oldest safe idle worker can be reclaimed sooner. Named volumes and saved settings remain intact. Signing out closes that session's connections while detached jobs continue. If every slot is starting, connected, busy or cannot be checked safely, a new profile receives HTTP 503 with a 30-second retry hint. Size the limit for host resources; personal and company profiles each use their own worker.

Each worker runs up to **2** ServiceNow, DefectDojo, or SonarQube review sets at once, in any mix, sharing **4** review slots. Set `THREATLINT_REVIEW_SETS` (1–8) and `THREATLINT_REVIEW_SLOTS` (1–16) in the gateway's environment to change that for every worker it starts; the gateway refuses to start, naming the variable, when either is out of range. See [Review sets and shared limits](review-orchestration.md#review-sets-and-shared-limits).

An nginx location, inside the HTTPS server block for `app.threatlint.dev`:

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;
}
```

## PostgreSQL

Set `THREATLINT_DATABASE_URL` to a `postgres://` URL to keep the gateway's state in PostgreSQL: the shared report library and the gateway's records (identities, organizations, company access and integration settings). Provision a dedicated role, database and schema with [`deploy/postgres/provision.sql`](https://github.com/h0p3sf4ll/threatlint/blob/main/deploy/postgres/README.md); the role needs no superuser, database-creation or role-creation rights. Bind PostgreSQL to loopback, or require TLS for a server on another host and give its CA certificate: `?sslmode=verify-full&sslrootcert=/etc/threatlint-web/postgres-ca.pem`, a file the gateway's service user can read. Node.js does not use the operating system's certificate store, so a CA installed there is not trusted; instead of `sslrootcert` you can set `NODE_EXTRA_CA_CERTS` to the CA file in the service environment. Percent-encode reserved characters in the password.

The URL is gateway-only. The gateway removes it from its own environment at startup and never passes it, or any PostgreSQL credential, to a profile worker. Workers have no database access: the gateway pulls their reports over the private worker connection and writes them itself.

At startup the gateway first takes the state directory's lock, then connects, takes the database's gateway lock and applies any missing schema migrations, one transaction each. Migrations only add tables, columns and indexes, so an older release with database support still runs against the migrated database. On the first start with a database, it imports the gateway records already on disk; the files stay where they were and are only compared with their imports at later starts. A database that cannot be reached yet (or is still locked by a gateway that just stopped) is retried with backoff for up to 5 minutes (`THREATLINT_DATABASE_WAIT_SECONDS`, default 300). If that time runs out, or a migration or import fails, the gateway prints the reason, never the URL or password, and exits with status 1.

Only one gateway may use a database (and schema): each gateway holds a PostgreSQL advisory lock on a connection of its own for as long as it runs, saves its records only on that connection, and a second gateway on the same database is refused with a message saying so. A gateway that loses that connection refuses changes until it has the lock back and has checked that no record changed meanwhile; if another gateway took the lock or changed a record, it logs why and exits with status 1, so it never serves or overwrites that gateway's changes. Several gateways behind a load balancer are not supported.

If a record file changed after its import, the next start with the database refuses to start and names the records, so an administrator chooses which copy to keep. That happens when the gateway ran from its files again (a rollback to a release without PostgreSQL support, or `THREATLINT_DATABASE_URL` unset), and when a file was restored from an older backup, with or without its file times: the gateway cannot tell those apart by itself. When only the files changed, and they are newer than the imported ones, the message gives a code that confirms the gateway ran from them: written into `documents-reimport` in the state directory, it makes the next start import them again. The code only applies to the database as it was when the start was refused. The [PostgreSQL runbook](https://github.com/h0p3sf4ll/threatlint/blob/main/deploy/postgres/README.md#files-changed-after-the-import) shows how.

Changes to the gateway's records (sign-ins, members and roles, integration settings) are saved to the database as soon as they are made. A sign-out, a role change and a member removal are answered only once the database has saved them, after up to 5 seconds of saving and retrying; if it has not confirmed a role change or a member removal by then, the answer is 503 (`"code": "database_unavailable"`) saying that the change is in effect on this gateway but not saved yet. A sign-out, including an administrator removing themselves, is answered as done even then, with `"saved": false` and that message as `"warning"`: the session is ended and the cookie cleared either way, and the browser must go on to end the sign-in at Auth0, which it does only after a successful answer. Such a change is not taken back: the session stays ended, the new role applies and a removed member stays removed on this gateway, and the gateway keeps saving it in the background; only a restart before it is saved undoes it. A new member's role is saved before Auth0 is asked to add them, so with the database not confirming it the member is not added at all. Other changes are answered right away and saved behind the answer. While the connection holding the database lock is lost, or saving fails, or a change has waited 15 seconds without being saved, the gateway refuses further changes with 503 and changes nothing, and retries the save in the background; a PostgreSQL restart or crash ends that connection, so the first change after it is already refused. A database that stops answering altogether is noticed within about 7 seconds: the gateway checks the lock connection every 2 seconds, and while a save runs on it, it asks PostgreSQL on a connection kept for that check alone (opened when the lock is taken) whether the lock is still held, so neither a large save over a slow link nor other traffic on the gateway's connection pool delays a check or cuts a save short. A database that refuses new connections (its connection limit reached by other clients) does not count as a lost lock: such a check is inconclusive, and the save's time limit still applies. A save has a time limit of 35 seconds plus a second for every 16 KB it sends (about 8 minutes for the largest record, about 7 MB of integration settings), after which it is tried again on a new connection. The gateway uses at most 11 database connections. A change accepted before an outage shows is held in memory until the database is back; if the gateway is stopped before then, it keeps trying for up to 75 seconds whatever the database does, then logs `NOT SAVED:` with the records that were lost and exits with status 1, inside the service's 90-second stop timeout. A crash in that window loses them without a message. The [PostgreSQL runbook](https://github.com/h0p3sf4ll/threatlint/blob/main/deploy/postgres/README.md#changes-while-the-database-is-unavailable) gives the exact times and the link speeds they assume.

`GET /healthz` adds `database` (`ok`, or `unavailable` when the database does not answer or the gateway has lost its database lock or been superseded by another gateway) and `documents` (`ok`, or `retrying` while a gateway record waits to be saved again) and answers 503 with `"status": "degraded"` when either is not `ok`. Without a database it answers `{"status":"ok"}` as before.

Back up the database (`pg_dump --format=custom`) together with the state directory: integration settings in the database are encrypted with key files that stay in the state directory. The [PostgreSQL runbook](https://github.com/h0p3sf4ll/threatlint/blob/main/deploy/postgres/README.md) has the provisioning, backup, restore and password-rotation steps.

## Shared findings and reports

In a company, every finished report of every member is published to that company's report library. The **Findings** page and its **Report library** then list the findings and reports of the whole company, not only your own. Each report shows its owner; your own are marked **Yours**, and **Only mine** narrows the lists to them. Members of another company, and personal sign-ins, never see them. A personal profile has a library of its own that only its owner sees. A member's desktop app signed in to the company reads the same library through `/api/library/*`, with the same role checks; it does not publish the desktop's own reports to it.

What is shared: each report's title, agent, source, creation time, summary, quality result, ServiceNow upload outcome and findings (severity, confidence, disposition, rule, location, evidence and the finding text), with its Markdown, PDF and Word files. A repository path is reduced to its folder name. Reports of AVIT batch reviews stay in ServiceNow and are never published.

How reports arrive: the gateway reads new and changed reports from a member's running Workbench when that member opens the library (at most every 3 seconds; a request inside those 3 seconds answers at once and the gateway reads the Workbench again when they are over), every minute while the Workbench runs, and once more before an idle Workbench is stopped. A Workbench that the gateway stops early to make room for another member's sign-in (when every slot is in use) is not read first: its new reports are published at its owner's next sign-in. A request for a report the library does not hold yet, such as **View findings** right after a scan import, reads that member's Workbench at once (at most every 2 seconds), so a report that was just saved shows up within a few seconds. While one of the member's reports is being uploaded to ServiceNow (for up to ten minutes), each library request of that member waits a few seconds at most for a fresh read (one every 2 seconds), so the answer that follows the end of an upload shows its outcome. A colleague's new report appears within about a minute. The minute-by-minute pass reads up to three members' Workbenches at a time and spends at most about two minutes on one member. A Workbench still being read when the next minute comes keeps its place without holding up the others, so one slow Workbench delays only its own reports (three slow ones at once would delay everyone's by up to two minutes). A report whose Workbench does not answer is tried again by the next pass, then after one minute, doubling up to an hour. The gateway never starts a Workbench to do so: a report still in a stopped Workbench appears the next time its owner signs in. The gateway takes the owner and company from the owner's verified session, never from the report. Reports from before the library existed are published the first time their owner's Workbench runs.

Reports that are not published: a report with more than 5,000 findings, more than 16 MiB of findings text, or a Markdown file over 32 MiB is not published (a PDF or Word file over 32 MiB is left out and the report is published without it), and neither is a report that would take its owner or company past a library quota. Each member may keep up to 2,000 reports, 2 GiB of stored report data and 100,000 findings in the library, and each company (or personal library) up to 20,000 reports, 20 GiB of stored data and 500,000 findings; deleted reports do not count. Stored data is a report's Markdown, PDF and Word files plus the text the library keeps for it: its findings with their text and evidence, summary, quality notes and upload outcome. Such a report stays in its owner's own Workbench, and the **Report library** tells its owner (only its owner) which reports were not published or not updated, and why. A new version of a report the library already lists never counts as a new report and is refused only for what it adds: one that adds no findings and grows the report by at most 64 KiB, such as a new ServiceNow upload outcome, may take its owner or company up to a sixteenth past the stored-data quota (and, without PostgreSQL, past the memory bounds below), so the outcome of an upload still reaches the library of a member at their quota, and a version that does not grow the report is never refused. When a new version is refused anyway, or cannot be read yet, the library keeps listing the earlier version and the notice says the report was not updated in the shared library, and why. A report refused for its size is not read again until it changes. A report over a quota is tried again after ten minutes, or as soon as a report of that library is deleted. While a member (or their company) is at the report-count quota, the gateway does not read their new reports at all, but still updates the ones already published; a report that does not fit the data or finding quota holds up only itself, so smaller reports after it are still published (the gateway then tries at most five new reports of that member per pass until the ten minutes are over or a report is deleted). A ServiceNow upload outcome keeps the warnings of its records first (what a record's later step, such as its one-page summary, failed with), then their links and messages, up to 8,000 characters in all; records past that show their number, state and warning only, and the **Report library** shows a record's warning under the upload whenever the upload's own line is too long to say what failed.

Who can delete: the owner, unless their role is viewer, and any administrator or analyst. Deleting removes the report and its findings for every member and is not undone by the next sync. When the owner deletes it, the copy in their own Workbench is deleted too; another member's delete leaves the owner's copy in place but unpublished. A report of a member who has left the company stays in the library until an administrator or analyst deletes it.

Without PostgreSQL, the library is kept in files under `library/` in the state directory, one folder per company with hashed names. The gateway keeps what the lists need of recently used companies in memory (titles, upload outcomes and finding details, without finding text, summaries or quality notes) up to an estimated 512 MiB (about half of that in practice), and reads a company's files again when it is next needed. One company's library may take at most about 128 MiB of that estimate (about 100,000 typical findings), so four companies of that size stay in memory together, and in a company one member's reports at most about half of it (about 50,000 typical findings), so no single member can fill it for everyone; a personal library has one member, who may use all of it. A report past either bound is not published, and its owner is told why. Use PostgreSQL for companies whose library holds more than about 100,000 findings. A deleted report keeps only its id and owner, so that it is not published again.

## What is saved to a profile

Model selections and other non-secret preferences are saved on the server, so signing into the same account restores them on another browser. ServiceNow, Semgrep, Azure DevOps and GitHub settings use the account's own Threatlint configuration directory. Reports, repository history, conversations and dashboards use the account's Workbench directory. The application does not import the gateway host's desktop credentials or an earlier visitor's browser preferences.

Guided or Advanced Experience is saved separately in each profile's `ui-preferences.json`. Every role can change this personal display preference without changing company settings. Desktop keeps the same preference in its local user store across restarts and does not require sign-in; [desktop sign-in](#desktop-app-sign-in) is optional and does not move it.

Provider API keys entered for a review retain the existing Workbench behavior: they stay in memory for the browser session. They are not saved as ordinary model preferences. Legacy scanner and integration settings remain in the profile's private volume. Connections saved through **Settings > Integrations** use the gateway's encrypted personal or organization management store; organization connections and their tracked issues are shared according to role. Saved secrets are not returned by settings reads. Protect gateway state and profile-volume backups as sensitive data.

The same views remain available for reviewing code, running security agents, finding triage, importing scanner results, scanning an application, exporting reports, asking questions, working with dashboards and using Sidekick. Actions execute on the server in the account's container. Repository folders, local model URLs and application URLs refer to that container's environment. A remote web app cannot directly browse a visitor's laptop or reuse its CLI sign-ins.

The base image supplies Node.js, Python, Git, ripgrep, file inspection, the Threatlint CLI, PDF export support and Semgrep **1.186.0**. Semgrep runs in its own Python environment so scanner dependencies do not change Threatlint's runtime. Its [published release metadata](https://pypi.org/project/semgrep/1.186.0/) supports Python 3.10 or later and provides Linux wheels for Python 3.11 on amd64 and arm64; Debian Bookworm meets the wheel's glibc requirement. The image build checks `semgrep --version` and a bare `threatlint` (which builds the full parser, so every command's module must import) as its unprivileged runtime user without signing in or scanning remote code.

The image also includes pinned [Codex CLI 0.179.0](https://github.com/openai/codex), [Claude Code 2.1.330](https://code.claude.com/docs/en/setup#install-with-npm), [AWS CLI 2.42.1](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and [GitHub CLI 2.105.0](https://github.com/cli/cli/releases/tag/v2.105.0). A separate build stage verifies the npm package archives against their upstream SHA-512 integrity, verifies the GitHub binary against the release's SHA-256 checksum, and runs a checksum-pinned official AWS installer with package-signature verification enabled. The final image checks each CLI's version as the runtime user. Download/install helpers remain in the build stage. CLI binaries are root-owned on the read-only application filesystem; Claude's update paths and GitHub update notifications are disabled, and tool changes are delivered by rebuilding the image.

AWS Parameter Store setup and CLI-backed model providers still require credentials provisioned separately inside each profile. The visitor's laptop sign-ins are not available to the server. Do not bake personal tokens into the image or pass host cloud credentials to all users. Semgrep platform access and licensed engines likewise require the account's own configured token and entitlement; including the Community Edition CLI does not grant them. An image build or version check does not verify a particular account's login, service permissions or model entitlement.

Codex is the exception: each user signs Codex in from **Settings > Sign in to Codex**. The Workbench runs `codex login --device-auth` in the user's profile runtime and shows the auth.openai.com address and one-time code it prints; the user approves the code with their ChatGPT account in their own browser. The Codex sign-in is stored on the profile volume, in `.codex/auth.json`, so anyone who can read profile volumes or their backups can read it. Device code login must be turned on in the account's ChatGPT security settings, or by a workspace admin for workspace accounts. Profile networks need egress to auth.openai.com. Starting a sign-in signs out the profile's earlier Codex login, and a sign-in waits until no review, review set or agent job is running in the profile, while a Codex review is refused during a sign-in.

Most runtime authentication modes use ordinary HTTP requests and remain available, including tokens, Basic auth, OAuth, cookies and imported browser-state cookies. **Manual browser sign-in for SSO/MFA is not available in this server image**: the desktop implementation opens a headed Playwright browser, while the production install omits Playwright and provides no remote display to the visitor. Installing Chromium alone does not supply that interaction. CLI DAST workflows that start target containers require a separate isolated execution service; profile workers deliberately have no Docker socket access. These workflows are not available with the same capabilities as the desktop in the current deployment.

## Isolation and persistence

Profile workers run as uid 1000, without added Linux capabilities or elevated privileges, with a read-only application filesystem. Their home volume and temporary filesystem are writable. Each worker has its own network bridge, process environment, CLI configuration, in-memory caches, sockets and running jobs. The gateway's per-launch worker secret is delivered over stdin. Browser state is namespaced by account. Web profiles save integration credentials to their own volume and bypass the shared OS keyring.

Container isolation is required for a shared deployment. The Workbench intentionally handles source repositories, external tools and application targets; a process with a different `HOME` directory does not provide a filesystem security boundary. Restrict profile-container network egress according to the networks and destinations your deployment is allowed to assess.

Keep the gateway state directory and every named profile volume across restarts and upgrades. Do not prune these volumes as disposable containers. Repository checkouts use `/home/threatlint/tmp` in the persistent home volume, so saved sessions can reopen their repositories after a restart; `/tmp` remains disposable.

Back up the profile identity/session directory, the PostgreSQL database (when configured) and profile volumes together, stop the gateway before restoration or migration, and recreate workers from the matching image. An exclusive state lock prevents two gateways from writing the same state directory. Preserve `THREATLINT_PROFILE_NAMESPACE` when moving hosts or changing the absolute state-directory path: the namespace determines named profile-volume identities. If this setting is omitted, its default is the first 12 hexadecimal characters of SHA-256 of the resolved absolute state-directory path. Record that default before a move and explicitly configure the same value on the destination; changing it selects different, initially empty profile volumes. The example above sets a stable explicit namespace to simplify migration. Namespace values use lowercase letters, digits and hyphens, start with a letter or digit, and contain at most 40 characters.

Each namespace must belong exclusively to one gateway on a Docker host, including when gateways use different state directories. Before admitting its first profile, a gateway removes orphaned containers and networks with its exact namespace and profile-ID naming pattern; volumes and unrelated resources remain intact. Failed inventory or uncertain cleanup blocks new admission until recovery can be confirmed.
