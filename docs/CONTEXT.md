# Effect Auth

A storage-agnostic, batteries-included authentication and authorization framework on Effect: a
headless core of composable primitives, plus an optional HTTP API, a typed client, framework
bindings and protocol servers, each opt-in. There is still no configured server instance — you
assemble layers. See [ADR-0017](./adr/0017-batteries-included-auth-framework.md) for the scope
decision and [BOUNDARY.md](./BOUNDARY.md) for how this library relates to effect-jsonapi and
legation.

Every entity in this library belongs to exactly one of three categories, organised by the
**key–signature duality**: a persistent registered Credential, paired with a single-use ephemeral
Verification whose consumption proves possession or control of it; an authenticated party then
holds Auth state. See ADR-0006 for the full rationale.

## Authentication language

### User

**User**:
A person with an identity in the system, holding `email` and `emailVerified` as first-class
fields (not buried in opaque attributes). A User authenticates by presenting a Credential with a
matching Verification.
_Avoid_: Customer, member, profile.

### Credentials — _persistent registered means of authenticating_

#### Primary Credentials (sufficient alone)

**Account**:
A record linking a User to a single authentication **Provider**. Covers both the built-in
`credential` provider (where the hashed password lives on the Account) and every social/OAuth
provider. One User may have many Accounts.
_Avoid_: OAuthAccount, social account, identity, connection — these all collapse into Account.

**Passkey**:
A WebAuthn credential registered to a User — public key, counter, transports, friendly name. Its
field shape is disjoint from Account, so it lives as its own entity rather than being squeezed
into Account as another `providerId`.
_Avoid_: WebAuthnAccount, FIDOCredential when referring to the stored record.

**ApiKey**:
A bearer-style credential for programmatic clients. The hashed key value is the verifier; the
plaintext is shown once at creation. Has its own scopes/permissions.
_Avoid_: AccessToken (that's the OAuth-provider-issued token on an Account), Token.

#### Secondary Credentials (modify a primary sign-in)

**MultiFactorEnrollment**:
A User's stored TOTP/HOTP secret. **Not** an Account — 2FA is a second factor, not a primary
credential.
_Avoid_: MultiFactorAccount, OTPAccount, "TOTP credential."

**TrustedDevice**:
A device on which a User has completed 2FA, allowing the prompt to be skipped for a configured
window. A _negative_ sign-in modifier (skip a factor) — still a Credential because it's a
long-lived registered fact about the User's auth setup.
_Avoid_: putting trusted-device state in Session attributes.

### Verifications — _single-use artifacts proving possession or control_

Every Verification stores its value as a hash (ADR-0004). The plaintext is delivered once and
never persisted.

#### Issued-on-demand, user-facing

**EmailVerificationToken**: single-use token confirming control of an email address.
**PasswordResetToken**: single-use token authorising a password reset for a known User.
**MagicLink**: single-use token whose consumption creates a Session — same channel-verification
mechanism as `EmailVerificationToken`, different terminal action.
**EmailOtp**: short numeric code delivered by email for sign-in or step-up.
**PhoneOtp**: short numeric code delivered by SMS for phone verification or step-up.
**OneTimeToken**: generic single-use token for ad-hoc flows.

#### Pre-issued, user-facing

**BackupCode**:
A single recovery code, hashed at rest, one row per code. Issued in batch at 2FA enrollment;
consumed by deletion on first use. Sits in Verifications (not Factors) because each code is
single-use — the "credential" being backed up is the `MultiFactorEnrollment` it accompanies.
_Avoid_: storing codes as a JSON array on the enrollment record.

#### System-internal

**OAuthState**: single-use anti-CSRF artifact tying a callback to the redirect that initiated it.
Never seen by the user — round-tripped via redirect.
**WebAuthnChallenge**: single-use freshness proof for one WebAuthn ceremony, registration or
authentication; the other ceremony refuses it. Server-side only.

### Auth state — _record of having authenticated_

**Session**: stateful auth state — a server-stored row with active and idle expiry, identified
by a secure random id.
**JWT**: stateless auth state — issued to a holder, verified by signature against JWKS, no
server-side row.

### Feature state — _opt-in state carried in a canonical entity's `attributes`_

ADR-0015 proposed a feature-local entity per opt-in feature; the code keeps that state in the
`attributes` bag of the User or Session instead.

**Anonymous user**: a User with `attributes.isAnonymous === true` and no identifiers
(`isAnonymousUser` detects it). Conversion to a real user adds an identifier and a Credential.

**Last login method**: the last-login-method plugin (`plugins/LastLoginMethod.ts`) records the
sign-in method on the issued session's `attributes.method`; the HTTP layer can also set a
non-httpOnly `<cookie>_last_method` hint for login pages.

**Identity verification**: one check of a User's identity document by a vendor. The latest one is the
**attempt** (`attributes.identityVerification`); the one that confirmed who they are is the **approval**
(`attributes.identityVerified`), which a later attempt does not replace until it is approved too.
_Avoid_: using "verified user" for this; that is an Identifier someone proved control of.

**Ban**: see the Admin language below.

### Supporting terms

**Provider**:
The source that vouches for a Credential on an Account. The built-in `credential` provider is
email+password; social Providers are Google, GitHub, etc.

**Credential** vs **`credential`**:
_Capitalised_ is the category (any entity in the Credentials section above).
_Lowercase_ is the providerId string for the email+password Account.

## Organization language

A separate bounded context: organisations, membership, and managed identity. Out of the
authentication credential/verification typology (these entities are authorisation and
multi-tenancy concerns), but ships in the same package — see ADR-0008 for why.

### Organization entities

**Organization**:
A workspace, tenant, or team-as-a-billing-unit. The thing a Member belongs to and an owned User
belongs to. Stable id, name, slug, optional logo and metadata.
_Avoid_: Workspace, Tenant. "Team" is _not_ a synonym — a Team is a sub-grouping **within** an
Organization (see below).

**Member**:
The User-to-Organization relationship, carrying a `role: string` that names an Organization role
(below). The same User may hold Memberships in many Organizations; at most one Membership
per (User, Organization) pair.
_Avoid_: saying "the org's users" when you mean Member records — a Member is the relationship,
not a User. Also avoid "the user's org" — a User may have many Memberships.

**Invitation**:
A pending request to join an Organization, addressed to an email (`Organization.ts`'s
`Invitation`: `organizationId`, `email`, `tokenHash`, `role`, `inviterId`, `status`, `expiresAt`).
Its email link carries a secret token, stored only as its digest: presenting the token is
the proof of the address, so acceptance (and rejection) takes the token plus a signed-in User who
owns the invited email as an Identifier, verified or not, and creates the `Member` row. For an
unverified Identifier the token is the address's first proof, so it clears the account's
password, its other credentials and its other sessions, as a magic link does. A User whose
matching Identifier is already verified may answer by id alone, without the token: the
verified address is the proof. A resend mints a new token.
_Avoid_: treating the invitation id as a bearer secret — knowing it accepts nothing; the token
does, or a verified matching address, and only for a User who owns the invited email.

**Active organization**:
The Organization the user is currently working in: `session.attributes.activeOrganizationId`,
set at `createSession` or by updating the session's attributes. Not a separate entity.
`PATCH /organizations/active` sets it only to an organization the user is an active Member
of; clearing it needs no check.
_Avoid_: treating it as proof of membership — the membership can end after it is set.

**Team**:
A sub-grouping of Members **within** an Organization, supporting a single-parent tree
hierarchy (`parentTeamId?`). Bounded depth (default 8, configurable). Cycle-free by library
enforcement. See ADR-0016.
_Avoid_: using "Team" interchangeably with "Organization" — they are nested concepts, not
synonyms.

**TeamMembership**:
The Member-to-Team relationship. Joined to `Member`, not `User` directly — being on a Team
requires being a Member of the Team's Organization. Explicit per node: being on a parent Team
does _not_ implicitly add you to its sub-Teams.
_Avoid_: implying that parent-team membership cascades to children.

**Domain claim**:
An Organization's claim to an email domain (`Organization.ts`'s `OrganizationDomain`), `pending`,
`verified` or `failed`. Only a verified claim carries authority (JIT provisioning). A tenant
verifies its claim only through DNS (a TXT record with the claim's server-minted token, checked
by the app's `DomainVerifier`). **Operator attestation** is the other route: the application
operator checks ownership out of band and calls `OrganizationDomainService.attestDomain` (or the
platform-admin `POST /admin/organization-domains`), which leaves the claim verified with the
`manual` strategy and records the attester as `attestedBy`. The operator also
**releases** any Organization's claim, whatever its state, to settle a dispute
(`OrganizationDomainService.releaseDomain`, `DELETE /admin/organization-domains/:id`), after finding
it among every claim on the domain (`OrganizationDomainService.listDomainClaims`,
`GET /admin/organization-domains?filter[domain]=`). Who attested a claim is shown only to
platform admins, never to the Organization. Several
Organizations may hold pending claims on one domain; at most one claim per domain is verified.
_Avoid_: "manual verification" for anything an Organization member does — holding
`domain:manage` proves nothing about a domain.

### Role and permission terms

**Organization role**:
A role name resolved against `OrganizationConfig.roles` (a role → `"resource:action"` permission
map), optionally replaced for one organization by an `OrgRole` managed at runtime
(`upsertOrgRole` / `deleteOrgRole`). The two never merge: a tenant's `OrgRole` grants exactly
what it lists. The protected creator role (`OrganizationOwnerRole`, default `"owner"`)
always exists and can't be redefined. No one grants beyond their own permissions: a member
assigns a role (add, invite, promote) only when their own role carries every permission it carries,
and changes, deactivates, reactivates or removes a member only when it carries every permission of
that member's role (or the `previousRole` a reactivation restores). A role name nothing defines is
rejected.

**Permission**:
A resource paired with an action (`PermissionRef { resource, action }` in `Permission.ts`), with
`"*"` wildcards on the granted side (`permissionMatches`). Organization roles write it as a
`"resource:action"` string (`parsePermission` / `formatPermission`); `Rbac` takes `PermissionRef`
values; an API key stores a `{ resource: actions[] }` map.

### Principals

**System principal**:
A non-human principal: the background job, cron handler or pipeline step that acts with no
person behind it. Entity `System::"<name>"`, provided with `System.provide(name)`. Denied
everything by default; allowed exactly what an explicit `System.grant` names. Not a User and not
an ApiKey (an ApiKey resolves to an account; a system principal has none). See ADR-0019.
_Avoid_: service account, machine user, bot user, admin key.

### Ownership

**Ownership**:
An Organization can own a `User` (workspace identity, full admin rights, transitively covers
Accounts) or an `Account` (managed credential, scoped to that Account). Both are optional
(`ownedByOrganizationId?: string`) and exclusive (one owner per entity). See ADR-0010 for
precedence and cascade rules.

**Owned User**:
A User whose `ownedByOrganizationId` is set. Automatically a Member of the owning Organization;
cannot self-release by default.

**Owned Account**:
An Account whose `ownedByOrganizationId` is set. The owning Org has admin rights over that
credential but not over the User. Does not imply Membership.

## Admin language

A separate bounded context: system-wide administrative operations on Users, Sessions, and
Accounts. Lives in `src/Admin.ts` in the core package (ADR-0014 placed it in a subdirectory; see
its header). Out of the
authentication credential/verification typology — same as Organization.

**Admin**:
A user whose `attributes.role` is in `AdminConfig.adminRoles` (default `["admin"]`) or whose id is
in `AdminConfig.adminUserIds`. Every admin-gated HTTP endpoint asks the mounted `AdminService`'s
`isAdmin`, so one `AdminConfig` governs them all.

**Ban**:
`attributes.banned: true` on the User, with optional `banReason` and `banExpires` (epoch ms;
absent means permanent, a past value means the ban has lapsed). `isBanned` reads it;
`SessionService` refuses a banned user's sessions, and a ban revokes their API keys and OIDC grants.

**Impersonation**:
The state where an admin is signed in _as_ a target User for support purposes. Carried on the
session as `attributes.impersonatedBy` (the admin's userId) and `attributes.impersonationExpiresAt`,
the deadline `SessionService` enforces. An admin target is refused unless `allowImpersonatingAdmins`
is set, an impersonation cannot start another, and the session may not change the account's
credentials or identity (`Impersonation.assertNotImpersonating`).

## Out of typology

Things that look like they belong in the typology but don't. Don't add them.

- **Foundational User fields** (`name`, `image`, `createdAt`, `updatedAt`) — properties of the
  User, not entities. Email, username and phone are `Identifier`s, not User fields. Feature flags
  like "is anonymous" or "is banned" live in `attributes` (above).
- **Organization domain entities** are _authorization_ — a separate bounded context with its own
  glossary section above. They are explicitly out of the _credential/verification typology_: when
  someone asks "which of the three categories does Organization go in?" the answer is "none, it's
  a different context."
- **System infrastructure** (JWT signing keys, rate-limit storage, hasher state, OAuth provider
  client secrets).
- **RBAC data** (Role definitions, Permission grants) — also authorization.

## Flagged ambiguities

- **"Account"** previously meant only OAuth links (`OAuthAccount`). It now also holds the password
  credential. When someone says "account," confirm they mean the unified record, not just social.
- **"Credentials"** was overloaded: a `Credentials` type _and_ a `getCredentials => hash` method.
  Both are deprecated in favour of the `password` field on a credential Account.
- **"Verification"** is a category, not a single entity. better-auth has one `verification` table;
  effect-auth has one entity _per_ token-based feature. If someone says "the verification table,"
  ask which token type they mean.
- **"Factor"** covers both positive modifiers (require an additional code) and negative modifiers
  (`TrustedDevice` — skip a factor on this device). MFA literature uses the term that way.
- **"Owner"** is both a Member role string (`Member.role === "owner"`) and a verb describing the
  ownership relationship ("the org owns this user"). Confirm which sense is meant — a sole-owner
  rule violation and an ownership-release operation are very different things.
- **"Member"** is the relationship record, not the User. "Add a member" means "create a Member
  row," not "create a User." Worth pinning when discussing flows that create or destroy these.

## Example dialogue

> **Dev:** A user signs up with email and password — does that create a User and nothing else?
>
> **Domain:** It creates a User _and_ an Account with `providerId: "credential"`, with the hashed
> password on that Account. The email isn't verified yet.
>
> **Dev:** So when they later "sign in with Google," that's a second Account on the same User?
>
> **Domain:** Right — same User, a second Account with `providerId: "google"`. Linking accounts
> just means attaching another Account row to an existing User.
>
> **Dev:** And the password-reset email and the email-verification email — different stores?
>
> **Domain:** Yes — separate entities. A reset writes a `PasswordResetToken`; an email
> verification writes an `EmailVerificationToken`. Both are Verifications, both hashed at rest,
> but distinct types so a reset token can't be replayed as a magic link.
>
> **Dev:** Where does a passkey go — Account or something else?
>
> **Domain:** A `Passkey` entity of its own. It's a primary Credential, like Account — but its
> shape (public key, counter, transports) is disjoint from Account's password/OAuth shape, so
> they're siblings in the same category, not the same table.
>
> **Dev:** And backup codes for 2FA — those live with the TOTP secret?
>
> **Domain:** No. The TOTP secret is a Credential (`MultiFactorEnrollment`); the backup codes are
> Verifications. Each `BackupCode` is single-use — consuming one is a row delete. The codes
> _back up_ the TOTP credential, but they're not credentials themselves.
>
> **Dev:** If I add a user to an organisation, do I get a new User?
>
> **Domain:** No — you create a `Member` row connecting the existing User to the Organization.
> A User can hold Memberships in many Organizations.
>
> **Dev:** And if the Organization "owns" the User?
>
> **Domain:** Then `User.ownedByOrganizationId` points to that Org, and the User is automatically
> a Member of it. The Org can delete the User; the User can't unilaterally leave by default. If
> instead the Org owns only one of the User's Accounts (`Account.ownedByOrganizationId`), the Org
> can revoke that credential but can't touch the User — a managed credential on a personal User.
