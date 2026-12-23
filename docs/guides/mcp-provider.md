# Acting as an OAuth provider for MCP clients

A Model Context Protocol client reaches a remote MCP server with OAuth 2.1. It reads the server's Protected Resource Metadata, finds the authorization server, identifies itself, and runs an authorization-code flow with PKCE for a token that is good at that one server. effect-auth covers both sides: `OidcProviderService` is the authorization server and `ResourceServer` guards the MCP endpoint. This guide follows [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

## 1. Configure the provider

```ts
import { Layer } from "effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import { OidcProviderService } from "@thomasfosterau/effect-auth/OidcProvider";

const oidc = OidcProviderService.layer({
  // The external base URL the auth handler is mounted at. Every advertised
  // endpoint is derived from it, and it is the `iss` of every response.
  issuer: "https://example.com/api/auth",
  loginPage: "https://example.com/login",
  consentPage: "https://example.com/consent",
  // Clients identify themselves by a metadata document (§3).
  clientIdMetadataDocuments: {},
  // The MCP servers tokens are issued for, and the scopes each defines (§4).
  resources: [{ uri: "https://example.com/mcp", scopes: ["site:read", "site:write"] }],
}).pipe(Layer.provide([oidcStores, FetchHttpClient.layer]));
```

PKCE is required of every client by default.

## 2. What the server exposes

Relative to the auth mount prefix (`/api/auth` above):

| Endpoint                                      | Purpose                                                    |
| --------------------------------------------- | ---------------------------------------------------------- |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata                                          |
| `GET /.well-known/openid-configuration`       | OIDC discovery (a superset of the above)                   |
| `GET /oauth2/authorize`                       | Authorization endpoint (`code`, PKCE `S256`)               |
| `POST /oauth2/par`                            | RFC 9126 pushed authorization requests, only with `par`    |
| `POST /oauth2/token`                          | Token endpoint, for the grants listed below                |
| `POST /oauth2/revoke`                         | RFC 7009 token revocation                                  |
| `POST /oauth2/introspect`                     | RFC 7662 introspection, for the clients in `introspection` |
| `GET /oauth2/userinfo`                        | Standard claims for an `openid` access token               |
| `GET /.well-known/jwks.json`                  | Keys that verify the `id_token`                            |
| `POST /register`                              | RFC 7591 registration, only with `dynamicRegistration`     |
| `GET`/`PUT`/`DELETE /register/:clientId`      | RFC 7592 registration management, only with the same       |

The metadata document advertises exactly what is turned on:

```json
{
  "issuer": "https://example.com/api/auth",
  "authorization_endpoint": "https://example.com/api/auth/oauth2/authorize",
  "token_endpoint": "https://example.com/api/auth/oauth2/token",
  "jwks_uri": "https://example.com/api/auth/.well-known/jwks.json",
  "scopes_supported": ["openid", "profile", "email", "offline_access", "site:read", "site:write"],
  "response_types_supported": ["code"],
  "grant_types_supported": [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
  "revocation_endpoint": "https://example.com/api/auth/oauth2/revoke",
  "revocation_endpoint_auth_methods_supported": [
    "client_secret_basic",
    "client_secret_post",
    "none"
  ],
  "code_challenge_methods_supported": ["S256"],
  "authorization_response_iss_parameter_supported": true,
  "client_id_metadata_document_supported": true
}
```

With dynamic registration on, `registration_endpoint` is listed too. `client_credentials` and token exchange are listed always and given only to a client you register for them ([§5](#tokens-for-services)). Client administration (`/oauth-clients`) is admin-gated JSON:API, not RFC 7591, so it is never advertised.

## 3. How a client identifies itself

MCP clients try three ways in order: a `client_id` they were given, a metadata document, then dynamic registration.

### Registered by you

Give a client you know a `client_id` in `trustedClients`, or register it with `registerClient` (`POST /oauth-clients`).

### Client ID Metadata Documents

The client's `client_id` is an https URL that serves its metadata ([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)), so there is nothing to register or store. `clientIdMetadataDocuments` turns it on (`{}` for the defaults), and the provider needs an `HttpClient` to fetch with. To accept only clients you know, list their hosts:

```ts
OidcProviderService.layer({
  ...config,
  clientIdMetadataDocuments: { allowedHosts: ["client.example.com"] },
});
```

A `client_id` that is a canonical https URL with a path (no credentials, fragment or dot segments) is then fetched when no registered client has it. The document must be a `200` `application/json` body of at most `maxBytes` (default 5120) whose `client_id` is exactly that URL, with `redirect_uris`, a `token_endpoint_auth_method` of `none` (the default) or `private_key_jwt`, and no `client_secret`. Its redirect URIs follow the [rules below](#redirect-uris), and it is checked like a registration, never stored, and cached for its `Cache-Control: max-age` (`no-store` and `no-cache` mean not at all), at most `maxAge` (default a day); without the header, `defaultMaxAge` (default five minutes). A refused document reads as an unknown client, the reason only in the log, and is remembered for `refusalMaxAge` (default a minute). The fetch goes through the outbound URL policy: https only, no private, loopback or link-local host, no redirects, and a time limit. Workers resolve no DNS, so a public name that points at a private address is not caught; `allowedHosts` is the defence there. Without `allowedHosts`, any host is accepted and the first document from each is logged as a warning. The discovery documents advertise `client_id_metadata_document_supported: true`.

Such a client always gets the consent page, with `metadata_document=true` and `client_host` (the host serving the document) besides the usual parameters.

### Dynamic registration (deprecated)

MCP 2026-07-28 deprecates dynamic registration (RFC 7591) and keeps it for older clients. It is off unless you set `dynamicRegistration`; `mcpProviderPreset(config)` sets it, with PKCE required and the management endpoints on. Turn it on only if you must serve clients that support nothing newer, and gate it (below).

```ts
OidcProviderService.layer({
  ...config,
  dynamicRegistration: { initialAccessToken: Redacted.make(env.MCP_REGISTRATION_TOKEN) },
});
```

An MCP client is a public client: it ships no secret, so it registers with `token_endpoint_auth_method: "none"` and authenticates at the token endpoint with its PKCE verifier instead.

```http
POST /api/auth/register
Content-Type: application/json

{
  "redirect_uris": ["http://127.0.0.1:33418/callback"],
  "token_endpoint_auth_method": "none",
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "client_name": "Example MCP Client",
  "application_type": "native",
  "scope": "openid profile email offline_access"
}
```

```http
201 Created

{
  "client_id": "6f1c…",
  "client_id_issued_at": 1756512000,
  "client_name": "Example MCP Client",
  "redirect_uris": ["http://127.0.0.1:33418/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "application_type": "native",
  "scope": "openid profile email offline_access",
  "registration_access_token": "…",
  "registration_client_uri": "https://example.com/api/auth/register/6f1c…"
}
```

Notes that matter in practice:

- **Unknown members** (`client_uri`, `logo_uri`, `contacts`, `software_id`, …) are accepted and ignored, as RFC 7591 §2 requires.
- **Omitting `token_endpoint_auth_method`** means `client_secret_basic` per the RFC, and the response then carries a one-time `client_secret` (with `client_secret_expires_at: 0` — secrets do not expire).
- The client is held to what it registered: the authorization endpoint rejects scopes outside its `scope`, and the token endpoint refuses a grant outside its `grant_types` with `unauthorized_client`.
- `registration_access_token` and `client_secret` are returned **once**. Both are stored as sha256 digests and cannot be read back.

Rejections use the RFC 7591 §3.2.2 body:

```http
400 Bad Request

{ "error": "invalid_redirect_uri", "error_description": "…" }
```

Open registration means an anonymous caller can create a `client_id`. Besides the consent page, three controls apply, and they compose:

**Initial access token** (RFC 7591 §3.1). Set `dynamicRegistration.initialAccessToken` to a `Redacted` secret and `POST /register` requires `Authorization: Bearer <token>`; a missing or wrong token is a `401` with `code: "invalid_token"`. For per-tenant tokens, pass a verifier instead:

```ts
dynamicRegistration: {
  initialAccessToken: (token) =>
    tenants.isValidRegistrationToken(token), // Effect<boolean, AuthError>
}
```

**Registration policy.** A hook over the _normalized_ metadata (every RFC default already applied), run after validation and before anything is written:

```ts
dynamicRegistration: {
  policy: (metadata) =>
    Effect.succeed(
      metadata.redirectUris.every((uri) => uri.startsWith("http://127.0.0.1"))
        ? { allow: true, skipConsent: false }
        : { allow: false, errorDescription: "Loopback redirect URIs only" },
    ),
}
```

Returning `false` (or `allow: false`) answers `400 invalid_client_metadata`, which is the only refusal RFC 7591 §3.2.2 defines. When the refusal is about the _caller_ rather than the metadata, name it explicitly: `{ allow: false, error: "access_denied" }` answers `403`. An accepting disposition may also carry `skipConsent` to waive the consent screen for a client the policy recognises as first-party.

**Rate limiting.** `POST /register` is limited per client IP through the usual `RateLimiter` service — 10 registrations per hour by default, tunable with `dynamicRegistration.rateLimit`. The limit needs a `RateLimiter` in the HTTP handler's `services`: without one, `Http.make` or `Http.makeAsync` fails at startup with `RateLimiterConfigError` (`make` throws it, `makeAsync` rejects with it) rather than serving registrations with the limit off. The limit is keyed by the client address `Http.make` or `Http.makeAsync` resolves from its `trustedProxy` (for example `ClientIP.cloudflare`), the same source every other address-keyed limit uses. With registration enabled and no `trustedProxy`, `Http.make` throws `ClientAddressConfigError` at startup and `Http.makeAsync` rejects with it, since with no proxy every registration would be refused. `mcpProviderPreset` enables registration, so it always needs a `trustedProxy`. A registration whose client address cannot be resolved is refused with `429` rather than counted under a shared bucket. `/register` is also covered by `defaultEndpointRules`, which `Http.make` applies unless it is given `ipRateLimit: false`, keyed by the same address.

### Redirect URIs

A redirect URI must be `https`, or loopback `http` on `127.0.0.1`/`[::1]`/ `localhost` (RFC 8252 §7.3) — a loopback URI is exactly what a desktop MCP client wants. A private-use scheme such as `myapp://callback` is rejected unless the deployment opts in with `dynamicRegistration.allowedRedirectUriSchemes: ["myapp"]`. Fragments are always rejected (RFC 6749 §3.1.2).

A client that declares `application_type` (OIDC Dynamic Client Registration §2), which MCP 2026-07-28 requires of one that registers, is held to that type's rule instead. A `web` client's redirect URIs must be `https` on a host other than a loopback one. A `native` client's may be loopback `http` on any port, `https` (a claimed URL), or a private-use scheme named after a domain the client controls, such as `com.example.app:/oauth2redirect` (RFC 8252 §7.1), as well as any of `allowedRedirectUriSchemes`; `javascript:`, `data:` and other single-label schemes never qualify. Any other value is `invalid_client_metadata`. A Client ID Metadata Document is held to the same rule, and the registration response echoes the type.

### The consent page

A client chooses its own `client_name`, so the name proves nothing. The provider sends `consentPage` the `redirect_uri` the code will go to, its host as `redirect_host`, `localhost_redirect=true` when that is a loopback address, and, for a dynamically registered client, `dynamic_client=true`. Show the redirect host beside the name, say when the code goes to this device, and mark a dynamically registered client as unverified, so a user can tell a client posing as a known application from the real one. When the request names a `resource`, the page gets it too: show it beside the scopes, since it is the server the token will work at. Consent is recorded per resource, so the user is asked again for another one. Serve the page with `Content-Security-Policy: frame-ancestors 'none'`, so no other site can frame it and trick a click; the decision it posts is covered by the handler's trusted-origin check. A redirect URI with a fragment is refused at registration and on update (RFC 6749 §3.1.2), and a client lists at most 32.

## 4. Authorize and token

### Resource indicators (RFC 8707)

An MCP client must send `resource`, the URI of the server it wants a token for, on the authorization and the token request, and an MCP server must accept only tokens issued for it. So list every MCP server the provider issues tokens for. Without `resources` the parameter is ignored and no token is for your MCP server:

```ts
OidcProviderService.layer({ ...config, resources: ["https://example.com/mcp"] });
```

`resource` may be sent on the authorization request, on the token request, or both; a token request may not move a code or a refresh token to another resource than it was granted for, and a resource not listed is `invalid_target`. The MCP server, running beside the provider, checks each request's token with `verifyAccessToken`, which accepts only a token for that resource (and, for a DPoP-bound token, a proof naming the request's method and URL):

```ts
const caller =
  yield *
  oidc.verifyAccessToken(accessToken, {
    resource: "https://example.com/mcp",
    method: request.method,
    url: "https://example.com/mcp",
    presentation: { scheme: "Bearer" },
  });
```

Userinfo is a resource of its own: it refuses a token restricted to another one, so a token stolen from one MCP server works nowhere else. One `resource` per request is supported.

A resource can define scopes of its own, which MCP clients ask for instead of OIDC's. List them with the resource:

```ts
OidcProviderService.layer({
  ...config,
  resources: [{ uri: "https://example.com/mcp", scopes: ["site:read", "site:write"] }],
});
```

Such a scope is granted only in a request that names its resource (`scope=site:read&resource=https://example.com/mcp`); without it, or with another resource, the answer is `invalid_scope`. A request without `openid` is plain OAuth: no ID token, userinfo refuses the token, and a refresh token comes without `offline_access` whenever the client registered the `refresh_token` grant. A client may register with a resource's scopes alone, and the discovery documents list them in `scopes_supported`. A resource scope may not also be one of `allowedScopes`; the layer build dies if it is.

### Authorize (PKCE `S256`)

The client generates a verifier, sends its `S256` challenge, and opens the URL in a browser. An unauthenticated visitor is bounced to `loginPage` with the original URL in `redirect_to`; a first-time client shows `consentPage`.

```
GET /api/auth/oauth2/authorize
  ?response_type=code
  &client_id=https%3A%2F%2Fclient.example.com%2Fmcp.json
  &resource=https%3A%2F%2Fexample.com%2Fmcp
  &redirect_uri=http://127.0.0.1:33418/callback
  &scope=site:read%20site:write
  &state=<random>
  &code_challenge=<BASE64URL(SHA256(verifier))>
  &code_challenge_method=S256
```

PKCE is not optional here: a client that omits `code_challenge` is redirected back with `error=invalid_request`, and a `code_challenge` sent with `code_challenge_method=plain` or with no method (which RFC 7636 reads as `plain`) is refused the same way. `requirePKCE` defaults to `true` for every client, preset or not; set it to `false` only for confidential clients that cannot send a challenge, and native clients still need one. A `code_verifier` sent for a code issued without a challenge is refused (`invalid_grant`), so a client cannot be downgraded to a flow without PKCE. The success case is a `302` to `http://127.0.0.1:33418/callback?code=…&state=…&iss=…`. Every authorization response, success or error, carries the issuer as `iss` (RFC 9207), and a client that talks to more than one authorization server should check it.

### Token

```http
POST /api/auth/oauth2/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=…
&redirect_uri=http://127.0.0.1:33418/callback
&code_verifier=<the verifier>
&client_id=https://client.example.com/mcp.json
&resource=https://example.com/mcp
```

```json
{
  "access_token": "…",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "…",
  "scope": "site:read site:write"
}
```

The client gets a `refresh_token` because its metadata lists the `refresh_token` grant; a request with `openid` gets one only with `offline_access`, and an `id_token` besides. Refresh tokens rotate on every use, and replaying a consumed one revokes the whole family, its access tokens included. The rotation is recorded in the `OidcTokenStore`, so the replay is caught across restarts and instances. An authorization code is single use: presenting it a second time is `invalid_grant` and revokes the tokens the first exchange issued (RFC 6749 §4.1.2). An `id_token` verifies against `/.well-known/jwks.json`.

Errors are RFC 6749 §5.2 error responses, `{ "error": "invalid_grant", "error_description": "…" }`, always `Cache-Control: no-store`: `invalid_client` is a `401` with `WWW-Authenticate`, everything else a `400`, including a request the endpoint cannot decode (`invalid_request`).

### Revocation

A client ends its tokens at sign-out with RFC 7009, authenticating as it does at the token endpoint:

```http
POST /api/auth/oauth2/revoke
Content-Type: application/x-www-form-urlencoded

token=<the refresh or access token>
&token_type_hint=refresh_token
&client_id=https://client.example.com/mcp.json
```

The answer is `200` with an empty body. Revoking either token ends its whole grant family, every access and refresh token issued from the same authorization code, and a refresh in flight is refused too. `token_type_hint` is accepted and ignored. A token the provider does not know, one already revoked, and one issued to another client all answer the same `200` and revoke nothing, so the endpoint never confirms that someone else's token exists (RFC 7009 §2.1 lets a server refuse that last case instead). Client authentication failures are the token endpoint's `invalid_client` `401`, and every answer is `Cache-Control: no-store`.

## 5. The MCP server

`@thomasfosterau/effect-auth/http` exports `ResourceServer`, the protected-resource side for an HTTP API or an MCP server:

- `metadataRoutes(config)` serves the Protected Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource/mcp` (the resource's path inserted) and at the bare `/.well-known/oauth-protected-resource`, which MCP clients try second.
- `middleware(config, { scopes })` authenticates each request to the routes it is provided to. It reads the token from `Authorization: Bearer` (or `DPoP`) only, never a query parameter, checks it for `config.resource` through the `AccessTokenVerifier`, holds it to `scopes`, and provides `CurrentAccessGrant` (`{ userId, clientId, scopes, audience, expiresAt, act }`, where `userId` and `act` are `Option`s). It provides `CurrentPrincipal` and `CurrentCredential` (`"machine"`) too, so an `Authorizer` inside the route decides for the token's holder: `User::"<user id>"`, or `OidcClient::"<client id>"` for a [client's own token](#tokens-for-services). A refusal is a `401` with `WWW-Authenticate: Bearer resource_metadata="…"` (plus `error="invalid_token"` when a token was sent), or a `403` `error="insufficient_scope", scope="…"` naming every scope needed. A verifier fault is a logged `500`, never a challenge.
- `requireScopes(config, scopes)` checks the current grant inside a route, such as before one tool runs, and `hasScopes` / `effectiveScopes` follow `scopeImplications` (`{ "site:write": ["site:read"] }`), for filtering the tool list.
- `AccessTokenVerifier.layerFromProvider` verifies with the `OidcProviderService` in the same process. A resource server in another Worker uses `AccessTokenVerifier.layerIntrospection` instead ([§6](#6-worked-example-two-workers)).

`config.resource` must be the canonical URI the provider lists in `resources`: `https`, no trailing slash, no query or fragment. The middleware dies at build otherwise.

Every answer from a route behind the middleware is `Cache-Control: no-store`, since it depends on the token.

### Verifying in another Worker: introspection (RFC 7662)

Access tokens are opaque and live in the token store, so a protected resource that cannot reach the store asks the provider. `POST /oauth2/introspect` answers a client listed in `introspection.clients` (and no other) with `{ "active": true, "sub", "client_id", "scope", "aud", "exp", "iat", "token_type", "cnf", "act" }`, or `{ "active": false }` for a token that is unknown, expired, revoked, a refresh token, or whose client or user is no longer active. The discovery documents list it as `introspection_endpoint`. Every answer is read from the store, so a token revoked at `/oauth2/revoke`, by a refresh-token replay or by a ban is inactive on the very next call: there is no cache to wait out.

`layerIntrospection` sends the extension parameters `resource`, `resource_method`, `resource_url`, `presentation_scheme` and `dpop_proof`, so the provider runs the same check `verifyAccessToken` would, DPoP proof and replay store included, and it refuses an answer for another resource. The MCP Worker holds no database credentials and no replay store of its own.

### Tokens for services

Two more grants issue access tokens without a browser. Both need a confidential client registered for the grant by name; a default client has neither, and dynamic registration and metadata documents cannot ask for them.

```ts
import * as Redacted from "effect/Redacted";
import * as Condition from "@thomasfosterau/effect-auth/Condition";
import * as Entity from "@thomasfosterau/effect-auth/Entity";
import {
  OIDC_CLIENT_ENTITY,
  OIDC_RESOURCE_ENTITY,
  OidcProviderService,
} from "@thomasfosterau/effect-auth/OidcProvider";
import * as Policy from "@thomasfosterau/effect-auth/Policy";

const oidc = OidcProviderService.layer({
  // …as in §1
  resources: [
    { uri: "https://example.com/mcp", scopes: ["site:read", "site:write"] },
    { uri: "https://api.example.com", scopes: [] },
  ],
  // A scope both services read, so neither resource's own.
  allowedScopes: ["openid", "profile", "email", "offline_access", "pages:read"],
  trustedClients: [
    {
      clientId: "nightly-job",
      clientSecret: Redacted.make(env.NIGHTLY_JOB_SECRET),
      name: "Nightly job",
      redirectUris: [],
      grantTypes: ["client_credentials"],
      scope: "pages:read",
    },
    {
      clientId: "mcp-worker",
      clientSecret: Redacted.make(env.MCP_WORKER_SECRET),
      name: "MCP Worker",
      redirectUris: [],
      grantTypes: ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
    },
  ],
  // The MCP Worker may call the API for the user whose token it was sent.
  tokenExchangePolicy: Policy.permit({
    id: "mcp-worker-calls-the-api",
    principal: Policy.eq(Entity.ref(OIDC_CLIENT_ENTITY, "mcp-worker")),
    resource: Policy.eq(Entity.ref(OIDC_RESOURCE_ENTITY, "https://api.example.com")),
    when: Condition.eq(
      Condition.attr("context", "subjectAudience"),
      Condition.lit("https://example.com/mcp"),
    ),
  }),
});
```

**`client_credentials`** is for a service acting for itself. The client sends `grant_type=client_credentials`, a `resource` and optionally a `scope`, and gets an access token alone. It has no user: its `sub` is the client's id, a resource server sees `userId` as `None`, and the scopes about a user (`openid`, `profile`, `email`, `offline_access`) are refused. Without a `scope` the token holds what the client is registered for.

**Token exchange** (RFC 8693) is for a service that must call another one for the user, or client, whose token it was sent. Forwarding that token would fail, since it names another audience.

```http
POST /api/auth/oauth2/token
Authorization: Basic <the MCP Worker's credentials>
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<the access token the MCP Worker was sent>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&resource=https://api.example.com
&scope=pages:read
```

- **Nothing is exchanged without `tokenExchangePolicy`**. It decides for the calling client (`OidcClient`) on the audience (`OidcResource`), with `subject`, `subjectClient`, `subjectAudience`, `subjectBound`, `subjectKeyProved`, `scopes` and `actor` in the context. A refusal is `invalid_target`.
- **The new token holds no scope the subject token lacks.** Asking for more is `invalid_grant`; asking for none gives those of its scopes the audience takes. So a scope both services need must be one of `allowedScopes`, not one resource's own.
- **It ends with the token it came from**: it expires no later, and is refused once that one is revoked, or its user is banned, or its client disabled.
- An `actor_token`, an access token issued to the calling client, records who is acting: introspection answers `"act": { "sub": "mcp-worker" }`, and a later exchange with another actor nests the first inside. Without one the token acts for the user with no trace of the service but its `client_id`.
- Only this provider's access tokens can be exchanged, for one audience at a time (`audience` is another name for `resource`), at most eight times over. A DPoP-bound token can be exchanged without its key, since a service that is sent one does not hold it, so a policy that permits a client trusts it with the tokens it is sent. To require the key, permit the exchange only when `subjectBound` is false or `subjectKeyProved` is true.

## 6. Worked example: two Workers

One Worker serves auth, the other the MCP endpoint, and a [service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/) `AUTH` joins them. Route `example.com/api/auth/*` to the first, and `example.com/mcp` and `example.com/.well-known/oauth-protected-resource*` to the second. Set the same `MCP_INTROSPECTION_SECRET` secret on both.

```ts
// auth/src/index.ts, at https://example.com/api/auth/*
import { env } from "cloudflare:workers";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import { ClientIP } from "@thomasfosterau/effect-auth/ClientIP";
import { OidcProviderService } from "@thomasfosterau/effect-auth/OidcProvider";
import * as Http from "@thomasfosterau/effect-auth/http";
import { authServices, oidcStores } from "./services"; // yours

const MCP_RESOURCE = "https://example.com/mcp";

const OidcLive = OidcProviderService.layer({
  issuer: "https://example.com/api/auth",
  loginPage: "https://example.com/login",
  consentPage: "https://example.com/consent",
  clientIdMetadataDocuments: {},
  resources: [{ uri: MCP_RESOURCE, scopes: ["site:read", "site:write"] }],
  // The MCP Worker's own credentials, for introspection alone.
  trustedClients: [
    {
      clientId: "mcp-worker",
      clientSecret: Redacted.make(env.MCP_INTROSPECTION_SECRET),
      name: "MCP Worker",
      redirectUris: [MCP_RESOURCE],
    },
  ],
  introspection: { clients: ["mcp-worker"] },
}).pipe(Layer.provide([oidcStores, FetchHttpClient.layer]));

const { handler } = Http.make({
  services: Layer.provideMerge(OidcLive, authServices),
  prefix: "/api/auth",
  trustedProxy: ClientIP.cloudflare,
});

export default { fetch: (request: Request) => handler(request) };
```

`authServices` is what `Http.make` always needs (sessions, sign-in, users and a `RateLimiter`; see [getting started](./getting-started.md)), and `oidcStores` the four OIDC stores ([§9](#9-storage)) with the user stores and `JwtService`.

```ts
// mcp/src/index.ts, at https://example.com/mcp and /.well-known/oauth-protected-resource*
import { env } from "cloudflare:workers";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as McpProtocol from "effect/ai/McpProtocol";
import * as McpServer from "effect/ai/McpServer";
import * as Tool from "effect/ai/Tool";
import * as Toolkit from "effect/ai/Toolkit";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpRouter from "effect/http/HttpRouter";
import * as HttpServer from "effect/http/HttpServer";
import { ResourceServer } from "@thomasfosterau/effect-auth/http";

const resource: ResourceServer.ResourceServerConfig = {
  resource: "https://example.com/mcp",
  authorizationServers: ["https://example.com/api/auth"],
  scopesSupported: ["site:read", "site:write"],
  scopeImplications: { "site:write": ["site:read"] },
};

const WhoAmI = Tool.make("whoami", {
  description: "The id of the user, or of a client acting for itself",
  success: Schema.String,
  dependencies: [ResourceServer.CurrentAccessGrant],
});
const tools = Toolkit.make(WhoAmI);
const Tools = McpServer.toolkit(tools).pipe(
  Layer.provide(
    tools.toLayer({
      whoami: () =>
        Effect.map(ResourceServer.CurrentAccessGrant, (grant) =>
          Option.getOrElse(grant.userId, () => grant.clientId),
        ),
    }),
  ),
);

const VerifierLive = ResourceServer.AccessTokenVerifier.layerIntrospection({
  endpoint: "https://example.com/api/auth/oauth2/introspect",
  clientId: "mcp-worker",
  clientSecret: Redacted.make(env.MCP_INTROSPECTION_SECRET),
}).pipe(
  Layer.provide(FetchHttpClient.layer),
  // The service binding answers in place of the network.
  Layer.provide(Layer.succeed(FetchHttpClient.Fetch, (input, init) => env.AUTH.fetch(input, init))),
);

const McpLive = McpServer.layerHttpRequestScoped({
  name: "example",
  version: "1.0.0",
  path: "/mcp",
  protocols: [McpProtocol.v2026_07_28],
  registrations: Tools,
}).pipe(Layer.provide(ResourceServer.middleware(resource, { scopes: ["site:read"] }).layer));

const { handler } = HttpRouter.toWebHandler(
  Layer.merge(McpLive, ResourceServer.metadataRoutes(resource)).pipe(
    Layer.provide([VerifierLive, HttpServer.layerServices]),
  ),
);

export default { fetch: (request: Request) => handler(request) };
```

The default IP rate limits count only the introspection calls refused for wrong client credentials, by address. An authenticated caller is never limited, nor is one over a service binding, which has no client address.

A request without a token now gets a `401` whose `WWW-Authenticate` names the metadata document, and the client takes it from there. In a single Worker, drop `introspection` and the MCP client, and use `AccessTokenVerifier.layerFromProvider`.

## 7. Clients with a key

### Signing with a key instead of a secret (`private_key_jwt`)

A confidential client can authenticate with a key pair rather than a shared secret (RFC 7523, the method RFC 9700 prefers). Provide an `OidcJwtReplayStore`, which turns the method on; `memoryOidcJwtReplayStore()` serves a single instance:

```ts
OidcProviderService.layer(config).pipe(
  Layer.provide(Layer.succeed(OidcJwtReplayStore, memoryOidcJwtReplayStore())),
);
```

The client then registers with `token_endpoint_auth_method: "private_key_jwt"` and exactly one of `jwks` (at most ten RS256, ES256 or EdDSA public keys) or `jwks_uri`. A `jwks_uri` needs an `HttpClient` where the provider's layer is built; it is fetched through the outbound client (an `https` URL on a public host, the same rule as an SSO IdP's URLs), cached, and refetched for an unknown `kid`. No secret is issued. A first-party client in `trustedClients` takes `jwks` the same way.

At the token and revocation endpoints the client sends, instead of a secret:

```http
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<a JWT signed with one of its keys>
```

The assertion's `iss` and `sub` are the `client_id`, its `aud` names the issuer or the endpoint, `exp` is at most five minutes away, and `jti` is required: each assertion is accepted once, and a replay is `invalid_client`. Discovery advertises `private_key_jwt` and `token_endpoint_auth_signing_alg_values_supported` only while the store is provided. A `private_key_jwt` client that sends a secret, or nothing, is refused; it never passes as a public client.

### Binding tokens to a key (DPoP)

The same `OidcJwtReplayStore` turns on DPoP (RFC 9449), which makes a stolen access token useless without the client's private key. A client sends a proof, a JWT signed with a key of its own and carrying that public key, in a `DPoP` header:

```http
POST /oauth2/token
DPoP: <a dpop+jwt with htm "POST", htu the token endpoint, iat, jti>
```

The token response then says `"token_type": "DPoP"`, and the access token works only with a fresh proof by the same key (`htm` `GET`, `htu` the userinfo endpoint, `ath` the token's SHA-256, base64url):

```http
GET /oauth2/userinfo
Authorization: DPoP <access token>
DPoP: <proof>
```

A bound token sent as `Bearer` is refused, and so is an unbound one sent as `DPoP`. A public client's refresh token is bound too, and is refused with another key before it is rotated, so whoever holds the token without the key cannot revoke its family; a confidential client's refresh token stays unbound, its client authentication being the binding. Proofs are signed with ES256, RS256 or EdDSA, must be at most five minutes old, and are each accepted once. A client registered with `dpop_bound_access_tokens: true` (or a trusted client with `dpopBoundAccessTokens`) is refused any token without a proof. Discovery lists `dpop_signing_alg_values_supported` only while the store is provided; without it a proof is ignored and the tokens are bearer tokens. Server-issued proof nonces (RFC 9449 §8) are not implemented.

An authorization code can be bound to the key too, so a stolen code is as useless as a stolen token: the client sends the key's SHA-256 thumbprint as `dpop_jkt` on the authorization request, or the proof itself when it [pushes the request](#pushed-authorization-requests-par). The token endpoint then refuses the code without a proof by that key, and leaves it unspent.

### Pushed authorization requests (PAR)

A client can post its authorization request to the server and send the browser with a reference to it (RFC 9126), so nothing in the URL can be read or changed on the way, and the client is authenticated before the user sees a page. Turn it on with `par`, and provide a store for the requests:

```ts
const provider = OidcProviderService.layer({
  issuer: "https://example.com/api/auth",
  loginPage: "https://example.com/login",
  par: { required: false, requestUriLifetime: "60 seconds" },
}).pipe(
  Layer.provide(Layer.succeed(OidcPushedRequestStore, memoryOidcPushedRequestStore())),
  // … the other stores
);
```

`POST /oauth2/par` takes the authorization parameters and the token endpoint's client authentication, checks both as the authorization endpoint would, and answers `201 { "request_uri", "expires_in" }`. The browser then goes to `/oauth2/authorize?client_id=…&request_uri=…`.

- The `request_uri` is used up when the user's answer is given, not when the page loads, so a reload works and a second code does not. It must be presented within `requestUriLifetime` (under 10 minutes); a user sent to sign in then has an hour to come back.
- One that is unknown, expired, used or another client's is a `400` naming `invalid_request_uri`, never a redirect. A parameter beside it that differs from what was pushed is `invalid_request`.
- `required: true` refuses every request that was not pushed.

### Claims about the user

A client reads the claims of the `profile` and `email` scopes from `/oauth2/userinfo`. The ID token carries them only when the client asks with the `claims` parameter (`claims={"id_token":{"email":null}}`), or for `response_type=id_token`, which issues no access token to read them with. Set `idTokenScopeClaims: true` for clients that expect them in every ID token.

`name` and `picture` come from the user's `name` and `image`. Map your own attributes to the other `profile` claims:

```ts
OidcProviderService.layer({
  ...config,
  profileClaims: (user) => ({
    ...(typeof user.attributes.locale === "string" && { locale: user.attributes.locale }),
  }),
});
```

### Implicit and hybrid response types

Use `code` with PKCE. OAuth 2.1 drops the types that hand a token over in the authorization response, and RFC 9700 advises against them, because a token in a URL can leak or be injected. For an existing client that can't change, two settings turn them on: the provider's, and that client's own list.

```ts
OidcProviderService.layer({
  ...config,
  legacyResponseTypes: true,
  trustedClients: [
    {
      clientId: "legacy-portal",
      clientSecret,
      name: "Portal",
      redirectUris: ["https://portal.example.com/callback"],
      responseTypes: ["code id_token"],
    },
  ],
});
```

- The types are `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`. A client asking for one its `responseTypes` doesn't list gets `unsupported_response_type`; without the list it may use `code` alone. A dynamically registered client also needs the `implicit` grant.
- The response, or the error, goes in the URL's fragment. `response_mode=query` is refused for these types.
- An ID token needs the `openid` scope and a `nonce`, and carries `at_hash` and `c_hash` for the access token and code beside it.
- No refresh token is issued at this endpoint. A client held to DPoP can't be given an access token there.

### Posting the response

`formPostResponseMode: true` accepts `response_mode=form_post` for any response type, `code` included: a page posts the response to the redirect URI, so it stays out of URLs, browser history and logs. The client must accept a cross-site `POST`, so a cookie it keeps its `state` in needs `SameSite=None; Secure`.

When the user answered your consent page, that page does the posting. The answer to `POST /oauth2/consent` then has `formPost`:

```ts
const { redirectTo, formPost } = await auth.oidc.consent({ consentCode, accept: true });
if (formPost === undefined) {
  location.assign(redirectTo);
} else {
  const form = document.createElement("form");
  form.method = "post";
  form.action = formPost.action;
  for (const [name, value] of Object.entries(formPost.fields)) {
    form.append(Object.assign(document.createElement("input"), { type: "hidden", name, value }));
  }
  document.body.append(form);
  form.submit();
}
```

### The FAPI 2.0 profile

`profile: "fapi2"` holds the whole provider to the authorization-server rules of the FAPI 2.0 Security Profile, for APIs such as banking and health records:

- `par` is on and required, whether you set it or not.
- Every client is a trusted client with `jwks`, authenticates with `private_key_jwt`, and names the issuer, as a single string, as the assertion's `aud`.
- Every token is DPoP-bound. Assertions and proofs are signed with ES256 or EdDSA; RS256 is refused.
- No implicit or hybrid response types.
- No `http` redirect URI, except a native app's loopback address.
- A code lives 60 seconds at most, which becomes the default.
- A refresh token is not rotated: it works until it expires or is revoked.

A configuration that contradicts it, or that lacks the `OidcJwtReplayStore` or `OidcPushedRequestStore` it needs, dies when the layer is built and names every contradiction. The provider supports `dpop_jkt` under the profile but does not insist on it. mTLS client authentication and mTLS-bound tokens, the profile's alternatives, are not implemented. The profile has not been run through the OpenID Foundation's FAPI conformance suite.

## 8. Managing a dynamic registration (RFC 7592)

The `registration_access_token` from the registration response authenticates three calls on `/register/:clientId`, all as `Authorization: Bearer <registration_access_token>`:

- `GET` — read the current metadata.
- `PUT` — replace it. The body is validated and policy-checked exactly as at registration. `token_endpoint_auth_method` is immutable: a public client cannot promote itself to confidential.
- `DELETE` — deregister (`204`).

A wrong token, a missing token, and an unknown `client_id` are all `401`, so the endpoint cannot be used to enumerate clients. Set `dynamicRegistration.management: false` to leave these unmounted (`404`).

Two deliberate deviations from RFC 7592 §3.1: the read response omits `client_secret` (it is stored hashed and cannot be recovered — re-register to get a new one), and `PUT` does not rotate credentials.

## 9. Storage

Neither a metadata-document client nor introspection stores anything. The provider needs an `OidcClientStore`, `OidcCodeStore`, `OidcConsentStore` and `OidcTokenStore`; the package ships only in-memory ones (`/testing`), so write yours against your database and run the [store conformance suite](./byo-stores.md) on them.

Dynamic registration writes through `OidcClientStore`. Clients created this way carry a few extra optional fields (`registrationAccessTokenHash`, `tokenEndpointAuthMethod`, `grantTypes`, `responseTypes`, `scope`, `dynamicallyRegistered`, `applicationType`, `jwks` or `jwksUri` for a `private_key_jwt` client, and `dpopBoundAccessTokens`), and a token record carries `jkt` when DPoP-bound `audience` when restricted to a resource, and `exchangedFrom` and `actor` when exchanged (a client's own token has no `userId`), and a code `resource`, `dpopJkt` when bound to a DPoP key and `requestUriHash` while a pushed request awaits consent, and `responseType` and `responseMode` while any request does, so a custom store implementation must round-trip them for RFC 7592 and the per-client grant/scope checks to work.
