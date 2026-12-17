# Acting as an OAuth provider for MCP clients

Model Context Protocol clients authenticate against a remote MCP server with plain OAuth 2.1: they discover the authorization server, **register themselves** (RFC 7591 dynamic client registration), then run an authorization-code flow with PKCE. Nobody hand-registers a `client_id` — an MCP client that cannot register itself cannot connect at all.

`effect-auth`'s OIDC provider covers that shape end to end. This guide wires it up and then walks a client through the three calls it makes.

## 1. Configure the provider

`mcpProviderPreset` returns the `OidcProviderConfig` slice MCP clients need: PKCE required of every client, dynamic registration on, and the RFC 7592 management endpoints available so a client can maintain its own registration.

```ts
import { Layer, Redacted } from "effect";
import { OidcProviderService, mcpProviderPreset } from "@thomasfosterau/effect-auth/OidcProvider";

const oidc = OidcProviderService.layer(
  mcpProviderPreset({
    // The external base URL the auth handler is mounted at. Every advertised
    // endpoint is derived from it, and it is the `iss` claim of every id_token.
    issuer: "https://mcp.example.com/api/auth",
    loginPage: "https://mcp.example.com/login",
    consentPage: "https://mcp.example.com/consent",
    dynamicRegistration: {
      // Optional guardrails — see §4.
      initialAccessToken: Redacted.make(process.env["MCP_REGISTRATION_TOKEN"]!),
    },
  }),
).pipe(Layer.provide(oidcStores));
```

Everything the preset sets is overridable; `dynamicRegistration` is merged field by field, so adding a `policy` does not drop the preset's other defaults. To enable registration without the preset, set `dynamicRegistration` on your own `OidcProviderConfig` — the field's presence is what mounts the endpoints. Leaving it out keeps `POST /register` answering `404`, which is the default.

## 2. What the server exposes

Relative to the auth mount prefix (`/api/auth` above):

| Endpoint                                      | Purpose                                                |
| --------------------------------------------- | ------------------------------------------------------ |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata — what MCP clients fetch first       |
| `GET /.well-known/openid-configuration`       | OIDC discovery (a superset of the above)               |
| `POST /register`                              | RFC 7591 dynamic client registration                   |
| `GET`/`PUT`/`DELETE /register/:clientId`      | RFC 7592 registration management                       |
| `GET /oauth2/authorize`                       | Authorization endpoint (`code`, PKCE `S256`)           |
| `POST /oauth2/token`                          | Token endpoint (`authorization_code`, `refresh_token`) |
| `POST /oauth2/revoke`                         | RFC 7009 token revocation                              |
| `GET /oauth2/userinfo`                        | Standard claims for a bearer access token              |
| `GET /.well-known/jwks.json`                  | Keys that verify the `id_token`                        |

The metadata document advertises exactly what the provider implements:

```json
{
  "issuer": "https://mcp.example.com/api/auth",
  "authorization_endpoint": "https://mcp.example.com/api/auth/oauth2/authorize",
  "token_endpoint": "https://mcp.example.com/api/auth/oauth2/token",
  "registration_endpoint": "https://mcp.example.com/api/auth/register",
  "jwks_uri": "https://mcp.example.com/api/auth/.well-known/jwks.json",
  "scopes_supported": ["openid", "profile", "email", "offline_access"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
  "revocation_endpoint": "https://mcp.example.com/api/auth/oauth2/revoke",
  "revocation_endpoint_auth_methods_supported": [
    "client_secret_basic",
    "client_secret_post",
    "none"
  ],
  "code_challenge_methods_supported": ["S256"],
  "authorization_response_iss_parameter_supported": true
}
```

`registration_endpoint` (optional in RFC 8414) is advertised only while dynamic registration is enabled, and then points at `/register`. Without it the provider has no endpoint an OAuth client can register at: client administration (`/oauth-clients`) is admin-gated JSON:API, not RFC 7591, so it is not advertised.

## 3. The client's three calls

### Register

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
  "scope": "openid profile email offline_access",
  "registration_access_token": "…",
  "registration_client_uri": "https://mcp.example.com/api/auth/register/6f1c…"
}
```

Notes that matter in practice:

- **Redirect URIs** must be `https`, or loopback `http` on `127.0.0.1`/`[::1]`/ `localhost` (RFC 8252 §7.3) — a loopback URI is exactly what a desktop MCP client wants. A private-use scheme such as `myapp://callback` is rejected unless the deployment opts in with `dynamicRegistration.allowedRedirectUriSchemes: ["myapp"]`. Fragments are always rejected (RFC 6749 §3.1.2).
- **`application_type`** (OIDC Dynamic Client Registration §2), when a client declares it, replaces that rule. A `web` client's redirect URIs must be `https` on a host other than a loopback one. A `native` client's may be loopback `http` on any port, `https` (a claimed URL), or a private-use scheme named after a domain the client controls, such as `com.example.app:/oauth2redirect` (RFC 8252 §7.1), as well as any of `allowedRedirectUriSchemes`; `javascript:`, `data:` and other single-label schemes never qualify. Any other value is `invalid_client_metadata`. A Client ID Metadata Document is held to the same rule, and the registration response echoes the type.
- **Unknown members** (`client_uri`, `logo_uri`, `contacts`, `software_id`, …) are accepted and ignored, as RFC 7591 §2 requires.
- **Omitting `token_endpoint_auth_method`** means `client_secret_basic` per the RFC, and the response then carries a one-time `client_secret` (with `client_secret_expires_at: 0` — secrets do not expire).
- The client is held to what it registered: the authorization endpoint rejects scopes outside its `scope`, and the token endpoint refuses a grant outside its `grant_types` with `unauthorized_client`.
- `registration_access_token` and `client_secret` are returned **once**. Both are stored as sha256 digests and cannot be read back.

Rejections use the RFC 7591 §3.2.2 body:

```http
400 Bad Request

{ "error": "invalid_redirect_uri", "error_description": "…" }
```

### Or skip registration: Client ID Metadata Documents

MCP 2026-07-28 prefers a client that names itself by a URL serving its metadata ([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)). Turn it on with `clientIdMetadataDocuments`, and provide an `HttpClient` to fetch with:

```ts
OidcProviderService.layer({
  ...config,
  clientIdMetadataDocuments: { allowedHosts: ["client.example.com"] },
});
```

A `client_id` that is a canonical https URL with a path (no credentials, fragment or dot segments) is then fetched when no registered client has it. The document must be a `200` `application/json` body of at most `maxBytes` (default 5120) whose `client_id` is exactly that URL, with `redirect_uris`, a `token_endpoint_auth_method` of `none` (the default) or `private_key_jwt`, and no `client_secret`. It is checked like a registration, never stored, and cached for its `Cache-Control: max-age` (`no-store` and `no-cache` mean not at all), at most `maxAge` (default a day); without the header, `defaultMaxAge` (default five minutes). A refused document reads as an unknown client, the reason only in the log, and is remembered for `refusalMaxAge` (default a minute). The fetch goes through the outbound URL policy: https only, no private, loopback or link-local host, no redirects, and a time limit. Workers resolve no DNS, so a public name that points at a private address is not caught; `allowedHosts` is the defence there. Without `allowedHosts`, any host is accepted and the first document from each is logged as a warning. The discovery documents advertise `client_id_metadata_document_supported: true`.

Such a client always gets the consent page, with `metadata_document=true` and `client_host` (the host serving the document) besides the usual parameters.

### Authorize (PKCE `S256`)

The client generates a verifier, sends its `S256` challenge, and opens the URL in a browser. An unauthenticated visitor is bounced to `loginPage` with the original URL in `redirect_to`; a first-time client shows `consentPage`.

```
GET /api/auth/oauth2/authorize
  ?response_type=code
  &client_id=6f1c…
  &redirect_uri=http://127.0.0.1:33418/callback
  &scope=openid%20profile%20email%20offline_access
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
&client_id=6f1c…
```

```json
{
  "access_token": "…",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "…",
  "id_token": "…",
  "scope": "openid profile email offline_access"
}
```

The `refresh_token` is present because the grant included `offline_access`; refresh tokens rotate on every use, and replaying a consumed one revokes the whole family, its access tokens included. The rotation is recorded in the `OidcTokenStore`, so the replay is caught across restarts and instances. An authorization code is single use: presenting it a second time is `invalid_grant` and revokes the tokens the first exchange issued (RFC 6749 §4.1.2). The `id_token` verifies against `/.well-known/jwks.json`, and the access token resolves claims at `/oauth2/userinfo`.

Errors are RFC 6749 §5.2 error responses, `{ "error": "invalid_grant", "error_description": "…" }`, always `Cache-Control: no-store`: `invalid_client` is a `401` with `WWW-Authenticate`, everything else a `400`, including a request the endpoint cannot decode (`invalid_request`).

### Revocation

A client ends its tokens at sign-out with RFC 7009, authenticating as it does at the token endpoint:

```http
POST /api/auth/oauth2/revoke
Content-Type: application/x-www-form-urlencoded

token=<the refresh or access token>
&token_type_hint=refresh_token
&client_id=6f1c…
```

The answer is `200` with an empty body. Revoking either token ends its whole grant family, every access and refresh token issued from the same authorization code, and a refresh in flight is refused too. `token_type_hint` is accepted and ignored. A token the provider does not know, one already revoked, and one issued to another client all answer the same `200` and revoke nothing, so the endpoint never confirms that someone else's token exists (RFC 7009 §2.1 lets a server refuse that last case instead). Client authentication failures are the token endpoint's `invalid_client` `401`, and every answer is `Cache-Control: no-store`.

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

A bound token sent as `Bearer` is refused, and so is an unbound one sent as `DPoP`. A public client's refresh token is bound too, and is refused with another key before it is rotated, so whoever holds the token without the key cannot revoke its family; a confidential client's refresh token stays unbound, its client authentication being the binding. Proofs are signed with ES256, RS256 or EdDSA, must be at most five minutes old, and are each accepted once. A client registered with `dpop_bound_access_tokens: true` (or a trusted client with `dpopBoundAccessTokens`) is refused any token without a proof. Discovery lists `dpop_signing_alg_values_supported` only while the store is provided; without it a proof is ignored and the tokens are bearer tokens. The `dpop_jkt` authorization parameter and server-issued proof nonces (RFC 9449 §10 and §8) are not implemented.

### Restricting a token to one resource (RFC 8707)

An MCP client names the server it wants a token for with `resource` (the MCP authorization spec requires it). List the protected resources the provider issues tokens for, and each token asked for one is restricted to it:

```ts
OidcProviderService.layer({ ...config, resources: ["https://mcp.example.com/mcp"] });
```

`resource` may be sent on the authorization request, on the token request, or both; a token request may not move a code or a refresh token to another resource than it was granted for, and a resource not listed is `invalid_target`. The MCP server, running beside the provider, checks each request's token with `verifyAccessToken`, which accepts only a token for that resource (and, for a DPoP-bound token, a proof naming the request's method and URL):

```ts
const caller =
  yield *
  oidc.verifyAccessToken(accessToken, {
    resource: "https://mcp.example.com/mcp",
    method: request.method,
    url: "https://mcp.example.com/mcp",
    presentation: { scheme: "Bearer" },
  });
```

Userinfo is a resource of its own: it refuses a token restricted to another one, so a token stolen from one MCP server works nowhere else. Without `resources` the parameter is ignored, as before, and tokens are for userinfo alone. One `resource` per request is supported; there is no introspection endpoint (RFC 7662) for a resource server elsewhere.

A resource can define scopes of its own, which MCP clients ask for instead of OIDC's. List them with the resource:

```ts
OidcProviderService.layer({
  ...config,
  resources: [{ uri: "https://mcp.example.com/mcp", scopes: ["site:read", "site:write"] }],
});
```

Such a scope is granted only in a request that names its resource (`scope=site:read&resource=https://mcp.example.com/mcp`); without it, or with another resource, the answer is `invalid_scope`. A request without `openid` is plain OAuth: no ID token, userinfo refuses the token, and a refresh token comes without `offline_access` whenever the client registered the `refresh_token` grant. A client may register with a resource's scopes alone, and the discovery documents list them in `scopes_supported`. A resource scope may not also be one of `allowedScopes`; the layer build dies if it is.

### The resource server: metadata, bearer check and challenges

`@thomasfosterau/effect-auth/http` exports `ResourceServer`, the protected-resource side for an HTTP API or an MCP server:

- `metadataRoutes(config)` serves the Protected Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource/mcp` (the resource's path inserted) and at the bare `/.well-known/oauth-protected-resource`, which MCP clients try second.
- `middleware(config, { scopes })` authenticates each request to the routes it is provided to. It reads the token from `Authorization: Bearer` (or `DPoP`) only, never a query parameter, checks it for `config.resource` through the `AccessTokenVerifier`, holds it to `scopes`, and provides `CurrentAccessGrant` (`{ userId, clientId, scopes, audience, expiresAt }`). A refusal is a `401` with `WWW-Authenticate: Bearer resource_metadata="…"` (plus `error="invalid_token"` when a token was sent), or a `403` `error="insufficient_scope", scope="…"` naming every scope needed. A verifier fault is a logged `500`, never a challenge.
- `requireScopes(config, scopes)` checks the current grant inside a route, such as before one tool runs, and `hasScopes` / `effectiveScopes` follow `scopeImplications` (`{ "site:write": ["site:read"] }`), for filtering the tool list.
- `AccessTokenVerifier.layerFromProvider` verifies with the `OidcProviderService` in the same process. A resource server in another Worker uses `AccessTokenVerifier.layerIntrospection` instead (below).

`config.resource` must be the canonical URI the provider lists in `resources`: `https`, no trailing slash, no query or fragment. The middleware dies at build otherwise.

In front of `McpServer.layerHttpRequestScoped` from `effect/ai`:

```ts
import { Layer } from "effect";
import { McpServer, McpProtocol } from "effect/ai";
import { ResourceServer } from "@thomasfosterau/effect-auth/http";

const resource: ResourceServer.ResourceServerConfig = {
  resource: "https://example.com/mcp",
  authorizationServers: ["https://example.com/api/auth"],
  scopesSupported: ["site:read", "site:write"],
  scopeImplications: { "site:write": ["site:read"] },
};

const Mcp = McpServer.layerHttpRequestScoped({
  name: "example",
  version: "1.0.0",
  path: "/mcp",
  protocols: [McpProtocol.v2026_07_28],
  registrations: Tools, // your toolkit; a tool reads CurrentAccessGrant or calls requireScopes
}).pipe(Layer.provide(ResourceServer.middleware(resource, { scopes: ["site:read"] }).layer));

export const App = Layer.mergeAll(Mcp, ResourceServer.metadataRoutes(resource)).pipe(
  Layer.provide(ResourceServer.AccessTokenVerifier.layerFromProvider),
);
```

Every answer from a route behind the middleware is `Cache-Control: no-store`, since it depends on the token.

### A resource server in another Worker: introspection (RFC 7662)

Access tokens are opaque and live in the token store, so a protected resource that cannot reach the store asks the provider. List the resource server's client in `introspection` and give it a secret, as a trusted client:

```ts
OidcProviderService.layer({
  // ...
  resources: ["https://example.com/mcp"],
  trustedClients: [
    {
      clientId: "mcp-worker",
      clientSecret: Redacted.make(env.MCP_INTROSPECTION_SECRET),
      name: "MCP Worker",
      redirectUris: ["https://example.com/mcp"],
    },
  ],
  introspection: { clients: ["mcp-worker"] },
});
```

`POST /oauth2/introspect` then answers that client (and no other) with `{ "active": true, "sub", "client_id", "scope", "aud", "exp", "iat", "token_type", "cnf" }`, or `{ "active": false }` for a token that is unknown, expired, revoked, a refresh token, or whose client or user is no longer active. The discovery documents list it as `introspection_endpoint`. Every answer is read from the store, so a token revoked at `/oauth2/revoke`, by a refresh-token replay or by a ban is inactive on the very next call: there is no cache to wait out.

The resource server's side is one layer, over an `HttpClient` whose `fetch` is the service binding:

```ts
const verifier = ResourceServer.AccessTokenVerifier.layerIntrospection({
  endpoint: "https://example.com/api/auth/oauth2/introspect",
  clientId: "mcp-worker",
  clientSecret: Redacted.make(env.MCP_INTROSPECTION_SECRET),
}).pipe(
  Layer.provide(FetchHttpClient.layer),
  Layer.provide(Layer.succeed(FetchHttpClient.Fetch, (input, init) => env.AUTH.fetch(input, init))),
);
```

It sends the extension parameters `resource`, `resource_method`, `resource_url`, `presentation_scheme` and `dpop_proof`, so the provider runs the same check `verifyAccessToken` would, DPoP proof and replay store included, and it refuses an answer for another resource. The MCP Worker holds no database credentials and no replay store of its own.

## 4. Guardrails

Open registration means an anonymous caller can create a `client_id`. Three independent controls apply, and they compose:

**The consent page.** A registered client chooses its own `client_name`, so the name proves nothing. The provider sends `consentPage` the `redirect_uri` the code will go to, its host as `redirect_host`, `localhost_redirect=true` when that is a loopback address, and, for a dynamically registered client, `dynamic_client=true`. Show the redirect host beside the name, say when the code goes to this device, and mark a dynamically registered client as unverified, so a user can tell a client posing as a known application from the real one. Serve the page with `Content-Security-Policy: frame-ancestors 'none'`, so no other site can frame it and trick a click; the decision it posts is covered by the handler's trusted-origin check. A redirect URI with a fragment is refused at registration and on update (RFC 6749 §3.1.2), and a client lists at most 32.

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

**Rate limiting.** `POST /register` is limited per client IP through the usual `RateLimiter` service — 10 registrations per hour by default, tunable with `dynamicRegistration.rateLimit`. The limit needs a `RateLimiter` in the HTTP handler's `services`: without one, `Http.make` or `Http.makeAsync` fails at startup with `RateLimiterConfigError` (`make` throws it, `makeAsync` rejects with it) rather than serving registrations with the limit off. The limit is keyed by the client address `Http.make` or `Http.makeAsync` resolves from its `trustedProxy` (for example `ClientIP.cloudflare`), the same source every other address-keyed limit uses. With registration enabled and no `trustedProxy`, `Http.make` throws `ClientAddressConfigError` at startup and `Http.makeAsync` rejects with it, since with no proxy every registration would be refused. The preset enables registration, so an MCP provider always needs a `trustedProxy`. A registration whose client address cannot be resolved is refused with `429` rather than counted under a shared bucket. `/register` is also covered by `defaultEndpointRules`, which `Http.make` applies unless it is given `ipRateLimit: false`, keyed by the same address.

## 5. Managing a registration (RFC 7592)

The `registration_access_token` from step 3 authenticates three calls on `/register/:clientId`, all as `Authorization: Bearer <registration_access_token>`:

- `GET` — read the current metadata.
- `PUT` — replace it. The body is validated and policy-checked exactly as at registration. `token_endpoint_auth_method` is immutable: a public client cannot promote itself to confidential.
- `DELETE` — deregister (`204`).

A wrong token, a missing token, and an unknown `client_id` are all `401`, so the endpoint cannot be used to enumerate clients. Set `dynamicRegistration.management: false` to leave these unmounted (`404`).

Two deliberate deviations from RFC 7592 §3.1: the read response omits `client_secret` (it is stored hashed and cannot be recovered — re-register to get a new one), and `PUT` does not rotate credentials.

## 6. Storage

Dynamic registration writes through the existing `OidcClientStore` — no new store. Clients created this way carry a few extra optional fields (`registrationAccessTokenHash`, `tokenEndpointAuthMethod`, `grantTypes`, `responseTypes`, `scope`, `dynamicallyRegistered`, `jwks` or `jwksUri` for a `private_key_jwt` client, and `dpopBoundAccessTokens`), and a token record carries `jkt` when DPoP-bound and `audience` when restricted to a resource, and a code `resource`, so a custom store implementation must round-trip them for RFC 7592 and the per-client grant/scope checks to work.
