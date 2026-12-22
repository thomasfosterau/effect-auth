# The OIDC provider is a full OpenID Provider

The provider began as the subset of OpenID Connect the MCP flow needs. Its gaps (a `prompt=login`
that looped, no `max_age`, no `auth_time`) went unnoticed because nothing measured it against the
specification.

We make it a general OpenID Provider, and measure it with the OpenID Foundation's certification
profiles: Basic OP, Config OP, RP-Initiated Logout OP and Back-Channel Logout OP first, then the
implicit and hybrid response types, `form_post`, Front-Channel Logout and Session Management, so that
every certification profile is within reach. This extends [ADR-0017](0017-batteries-included-auth-framework.md),
which brought back the protocol servers [ADR-0003](0003-protocol-server-plugins-out-of-scope.md) had left out.

## Consequences

- The library takes on keeping the conformance plans passing in CI as features land.
- Breaking changes to the provider's store contracts are accepted in a minor release, each with a
  migration note in its changeset.
- The defaults stay OAuth 2.1's: PKCE is required and only the code flow is on. The older flows are
  opt-in, and their documentation says what the security guidance discourages and which rely on the
  third-party cookies that browsers block or partition.

## Considered options

- **Keep to what MCP needs.** Less to maintain, but an application that is an identity provider for
  ordinary relying parties would need a second server.
- **Current flows only.** Leaves out profiles that existing relying parties still ask for.
