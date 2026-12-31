/**
 * The protected-resource side of OAuth for an HTTP API or MCP server: RFC 9728
 * metadata, the bearer check, and the `401` / `403` challenges that point a
 * client at the authorization server.
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import * as DateTime from "effect/DateTime";
import * as Redacted from "effect/Redacted";
import {
  HttpClient,
  HttpClientRequest,
  HttpClientResponse,
  HttpRouter,
  HttpServerRequest,
  HttpServerResponse,
} from "effect/http";
import { AuthError } from "../Errors.ts";
import * as Authorizer from "../Authorizer.ts";
import {
  accessTokenPrincipal,
  type OidcAccessTokenInfo,
  OidcProviderService,
  type OidcResourceRequest,
} from "../OidcProvider.ts";
import { withNoStore } from "./CacheControl.ts";
import { OidcIntrospectionView } from "./HttpApiSchema.ts";

/** Where this resource server is and who issues its tokens. */
export interface ResourceServerConfig {
  /**
   * The resource's canonical URI (RFC 8707, MCP): `https`, no fragment and no
   * trailing slash, exactly as the authorization server lists it in its
   * `resources`. Tokens are accepted only when issued for it.
   */
  readonly resource: string;
  /** The issuers of the authorization servers that issue its tokens. */
  readonly authorizationServers: ReadonlyArray<string>;
  /** The scopes it understands, advertised as `scopes_supported`. */
  readonly scopesSupported?: ReadonlyArray<string>;
  /** A human-readable name, advertised as `resource_name`. */
  readonly resourceName?: string;
  /** Developer documentation, advertised as `resource_documentation`. */
  readonly resourceDocumentation?: string;
  /** Refuse a token that is not DPoP-bound (RFC 9449). Default `false`. */
  readonly requireDpop?: boolean;
  /**
   * Scopes that grant others: `{ "site:write": ["site:read"] }` lets a token
   * holding `site:write` pass a check for `site:read`. Followed transitively.
   */
  readonly scopeImplications?: Readonly<Record<string, ReadonlyArray<string>>>;
}

/** A resource server configuration that refers to an unusable resource URI. */
export class ResourceServerConfigError extends Schema.TaggedError<
  ResourceServerConfigError,
  { readonly brand: unique symbol }
>()("ResourceServerConfigError", { message: Schema.String }) {}

/** A request the resource refuses, with the challenge that tells the client why. */
export class ResourceServerChallenge extends Schema.TaggedError<
  ResourceServerChallenge,
  { readonly brand: unique symbol }
>()("ResourceServerChallenge", {
  /** `unauthorized`: no token; `invalid_token`: a token it refused; `insufficient_scope`: too few scopes. */
  reason: Schema.Literals(["unauthorized", "invalid_token", "insufficient_scope"]),
  /** For `insufficient_scope`, every scope the request needs. */
  scopes: Schema.Array(Schema.String),
  message: Schema.String,
}) {}

/** A token the verifier refused: expired, revoked, for another resource, or badly presented. */
export class InvalidAccessToken extends Schema.TaggedError<
  InvalidAccessToken,
  { readonly brand: unique symbol }
>()("InvalidAccessToken", { message: Schema.String }) {}

/**
 * Checks an access token for this resource. {@link AccessTokenVerifier.layerFromProvider}
 * asks an `OidcProviderService` in the same process; a resource server in
 * another Worker provides its own (for example over a service binding).
 */
export class AccessTokenVerifier extends Context.Service<
  AccessTokenVerifier,
  {
    readonly verify: (
      accessToken: string,
      request: OidcResourceRequest,
    ) => Effect.Effect<OidcAccessTokenInfo, InvalidAccessToken | AuthError>;
  }
>()("@effect-auth/http/AccessTokenVerifier") {
  /** Verify with the `OidcProviderService` in context. */
  static readonly layerFromProvider = Layer.effect(
    AccessTokenVerifier,
    Effect.gen(function* () {
      const provider = yield* OidcProviderService;

      return {
        verify: (accessToken, request) =>
          provider
            .verifyAccessToken(accessToken, request)
            .pipe(
              Effect.catchTag("OidcProviderError", (error) =>
                Effect.fail(new InvalidAccessToken({ message: error.message })),
              ),
            ),
      };
    }),
  );

  /**
   * Verify by RFC 7662 introspection at the authorization server, with the
   * `HttpClient` in context (over a service binding, its `fetch`). Every call
   * asks the server, so a revoked token is refused at once. The client must be
   * one the provider's `introspection.clients` lists; it authenticates with
   * `client_secret_post`. The server runs the resource's own check, DPoP
   * proof included, and the answer must name the resource. A refusal is
   * {@link InvalidAccessToken}; anything else, the server's `invalid_client`
   * included, is an `AuthError`.
   */
  static readonly layerIntrospection = (options: IntrospectionOptions) =>
    Layer.effect(
      AccessTokenVerifier,
      Effect.map(HttpClient.HttpClient, (client) => ({
        verify: (accessToken: string, request: OidcResourceRequest) =>
          introspect(client, options, accessToken, request),
      })),
    );
}

/** Where and as whom {@link AccessTokenVerifier.layerIntrospection} introspects. */
export interface IntrospectionOptions {
  /** The authorization server's introspection endpoint (`<issuer>/oauth2/introspect`). */
  readonly endpoint: string;
  readonly clientId: string;
  readonly clientSecret: Redacted.Redacted;
}

const introspectionFault = (cause: unknown) =>
  new AuthError({ message: "Token introspection failed", cause });

const introspect = (
  client: HttpClient.HttpClient,
  options: IntrospectionOptions,
  accessToken: string,
  request: OidcResourceRequest,
): Effect.Effect<OidcAccessTokenInfo, InvalidAccessToken | AuthError> =>
  Effect.gen(function* () {
    const presentation = request.presentation ?? { scheme: "Bearer" };
    const answer = yield* HttpClientRequest.post(options.endpoint).pipe(
      HttpClientRequest.acceptJson,
      HttpClientRequest.bodyUrlParams({
        token: accessToken,
        token_type_hint: "access_token",
        client_id: options.clientId,
        client_secret: Redacted.value(options.clientSecret),
        resource: request.resource,
        resource_method: request.method,
        resource_url: request.url,
        presentation_scheme: presentation.scheme,
        ...(presentation.dpopProof !== undefined && { dpop_proof: presentation.dpopProof }),
      }),
      client.execute,
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.flatMap(HttpClientResponse.schemaBodyJson(OidcIntrospectionView)),
      Effect.mapError(introspectionFault),
    );
    const { sub, client_id: clientId, aud, exp } = answer;
    if (
      !answer.active ||
      sub === undefined ||
      clientId === undefined ||
      exp === undefined ||
      aud !== request.resource
    ) {
      return yield* new InvalidAccessToken({ message: "Invalid or expired access token" });
    }

    return {
      userId: answer.principal_type === "client" ? Option.none() : Option.some(sub),
      clientId,
      scopes: (answer.scope ?? "").split(" ").filter(String.isNonEmpty),
      audience: aud,
      expiresAt: DateTime.makeUnsafe(exp * 1000),
      act: Option.fromUndefinedOr(answer.act),
    };
  });

/** The access grant of the request being served, provided by {@link middleware}. */
export class CurrentAccessGrant extends Context.Service<CurrentAccessGrant, OidcAccessTokenInfo>()(
  "@effect-auth/http/CurrentAccessGrant",
) {}

const WELL_KNOWN = "/.well-known/oauth-protected-resource";

/** Fail with {@link ResourceServerConfigError} unless `resource` is a canonical `https` URI. */
export const validateConfig = (
  config: ResourceServerConfig,
): Effect.Effect<URL, ResourceServerConfigError> =>
  Effect.gen(function* () {
    const url = yield* Effect.try({
      try: () => new URL(config.resource),
      catch: () => new ResourceServerConfigError({ message: "resource is not an absolute URI" }),
    });
    const canonical = url.pathname === "/" ? url.origin : url.origin + url.pathname;
    if (
      url.protocol !== "https:" ||
      url.hash !== "" ||
      url.search !== "" ||
      String.endsWith("/")(config.resource) ||
      config.resource !== canonical
    ) {
      return yield* new ResourceServerConfigError({
        message: `resource must be a canonical https URI (${canonical})`,
      });
    }
    if (!Array.isReadonlyArrayNonEmpty(config.authorizationServers)) {
      return yield* new ResourceServerConfigError({
        message: "authorizationServers must name at least one issuer",
      });
    }

    return url;
  });

/** The path a client fetches the metadata from: RFC 9728 §3.1, the resource's path inserted. */
export const metadataPath = (resource: string): `/${string}` => {
  const path = new URL(resource).pathname;
  return path === "/" ? WELL_KNOWN : `${WELL_KNOWN}${path}`;
};

/** The absolute URL of the metadata, as `resource_metadata` names it in a challenge. */
export const metadataUrl = (resource: string): string =>
  new URL(resource).origin + metadataPath(resource);

/** The Protected Resource Metadata document (RFC 9728 §2). */
export const metadataDocument = (config: ResourceServerConfig) => ({
  resource: config.resource,
  authorization_servers: config.authorizationServers,
  bearer_methods_supported: ["header"],
  ...(config.scopesSupported !== undefined && { scopes_supported: config.scopesSupported }),
  ...(config.resourceName !== undefined && { resource_name: config.resourceName }),
  ...(config.resourceDocumentation !== undefined && {
    resource_documentation: config.resourceDocumentation,
  }),
  ...(config.requireDpop === true && { dpop_bound_access_tokens_required: true }),
});

/**
 * Serves the metadata at its path-inserted URL and, for a resource with a
 * path, at the bare `/.well-known/oauth-protected-resource` too, which MCP
 * clients try second. Dies with {@link ResourceServerConfigError} on a bad config.
 */
export const metadataRoutes = (config: ResourceServerConfig) => {
  const respond = Effect.as(
    validateConfig(config).pipe(Effect.orDie),
    HttpServerResponse.jsonUnsafe(metadataDocument(config), {
      headers: { "cache-control": "public, max-age=3600" },
    }),
  );
  const path = metadataPath(config.resource);
  const bare = path === WELL_KNOWN ? Layer.empty : HttpRouter.add("GET", WELL_KNOWN, respond);
  return Layer.merge(HttpRouter.add("GET", path, respond), bare);
};

/**
 * Every scope `granted` gives, following `implications` transitively.
 */
export const effectiveScopes = (
  granted: ReadonlyArray<string>,
  implications: Readonly<Record<string, ReadonlyArray<string>>> = {},
): ReadonlyArray<string> => {
  const seen: Array<string> = [];
  const visit = (scope: string): void => {
    if (seen.includes(scope)) return;
    seen.push(scope);
    Array.forEach(implications[scope] ?? [], visit);
  };
  Array.forEach(granted, visit);
  return seen;
};

/** Whether `granted` (through `implications`) covers every scope in `needed`. */
export const hasScopes = (
  granted: ReadonlyArray<string>,
  needed: ReadonlyArray<string>,
  implications?: Readonly<Record<string, ReadonlyArray<string>>>,
): boolean => {
  const held = effectiveScopes(granted, implications);
  return Array.every(needed, (scope) => held.includes(scope));
};

const quote = (value: string) => `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;

/** The `WWW-Authenticate` value for a challenge (RFC 6750 §3, RFC 9728 §5.1). */
export const challengeHeader = (
  config: ResourceServerConfig,
  challenge: ResourceServerChallenge,
): string => {
  const params = [`resource_metadata=${quote(metadataUrl(config.resource))}`];
  if (challenge.reason !== "unauthorized") {
    params.push(`error=${quote(challenge.reason)}`);
    params.push(`error_description=${quote(challenge.message)}`);
  }
  if (Array.isReadonlyArrayNonEmpty(challenge.scopes)) {
    params.push(`scope=${quote(Array.join(challenge.scopes, " "))}`);
  }
  const scheme = config.requireDpop === true ? "DPoP" : "Bearer";
  return `${scheme} ${Array.join(params, ", ")}`;
};

/** The `401` or `403` answering a challenge, `no-store`. */
export const challengeResponse = (
  config: ResourceServerConfig,
  challenge: ResourceServerChallenge,
): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.empty({
    status: challenge.reason === "insufficient_scope" ? 403 : 401,
    headers: {
      "www-authenticate": challengeHeader(config, challenge),
      "cache-control": "no-store",
    },
  });

/**
 * The URL a DPoP proof must name: the resource's origin and the request's path.
 * Joined as text, since resolving a path that starts `//` would take its host
 * from the request, and accept a proof made for that host.
 */
const requestUrl = (resource: string, path: string): string =>
  new URL(resource).origin + (String.startsWith("/")(path) ? path : `/${path}`);

const challenge = (
  reason: ResourceServerChallenge["reason"],
  message: string,
  scopes: ReadonlyArray<string> = [],
) => new ResourceServerChallenge({ reason, message, scopes });

/** The token and how it is presented, from the `Authorization` header alone. */
const presentedToken = (request: HttpServerRequest.HttpServerRequest) => {
  const header = request.headers["authorization"] ?? "";
  const space = header.indexOf(" ");
  const scheme = space === -1 ? header : header.slice(0, space);
  const token = space === -1 ? "" : header.slice(space + 1);
  const kind = String.toLowerCase(scheme);
  if (token === "" || (kind !== "bearer" && kind !== "dpop")) return Option.none();
  const dpopProof = request.headers["dpop"];
  return Option.some({
    token,
    presentation:
      kind === "dpop"
        ? { scheme: "DPoP" as const, ...(dpopProof !== undefined && { dpopProof }) }
        : { scheme: "Bearer" as const },
  });
};

/**
 * Authenticate a request for this resource: the token is read from the
 * `Authorization` header only (never a query parameter or body), checked by
 * the {@link AccessTokenVerifier} for `config.resource`, and held to every
 * scope in `scopes`. Fails with a {@link ResourceServerChallenge} to answer
 * with {@link challengeResponse}; an `AuthError` is a fault, not a refusal.
 */
export const authenticate = (
  config: ResourceServerConfig,
  request: HttpServerRequest.HttpServerRequest,
  scopes: ReadonlyArray<string> = [],
): Effect.Effect<OidcAccessTokenInfo, ResourceServerChallenge | AuthError, AccessTokenVerifier> =>
  Effect.gen(function* () {
    const presented = presentedToken(request);
    if (Option.isNone(presented)) {
      return yield* challenge("unauthorized", "Authentication required", scopes);
    }
    const { token, presentation } = presented.value;
    if (config.requireDpop === true && presentation.scheme !== "DPoP") {
      return yield* challenge("invalid_token", "The access token must be DPoP-bound");
    }
    const verifier = yield* AccessTokenVerifier;
    const grant = yield* verifier
      .verify(token, {
        resource: config.resource,
        method: request.method,
        url: requestUrl(config.resource, request.url),
        presentation,
      })
      .pipe(
        Effect.catchTag("InvalidAccessToken", (error) =>
          Effect.fail(challenge("invalid_token", error.message)),
        ),
      );
    if (!hasScopes(grant.scopes, scopes, config.scopeImplications)) {
      return yield* challenge("insufficient_scope", "The access token lacks a scope", scopes);
    }

    return grant;
  });

/**
 * Hold the current grant to `scopes` inside a route behind {@link middleware},
 * such as before running one MCP tool.
 */
export const requireScopes = (
  config: ResourceServerConfig,
  scopes: ReadonlyArray<string>,
): Effect.Effect<OidcAccessTokenInfo, ResourceServerChallenge, CurrentAccessGrant> =>
  CurrentAccessGrant.pipe(
    Effect.filterOrFail(
      (grant) => hasScopes(grant.scopes, scopes, config.scopeImplications),
      () => challenge("insufficient_scope", "The access token lacks a scope", scopes),
    ),
  );

/**
 * Router middleware for the routes it is provided to: authenticates each
 * request with {@link authenticate}, answers a refusal with its challenge and
 * provides {@link CurrentAccessGrant} to the route, with the token's principal
 * (`accessTokenPrincipal`) as `CurrentPrincipal` and `"machine"` as
 * `CurrentCredential`, so the route can ask an `Authorizer`. Every answer is
 * `no-store`, since it depends on the token.
 */
export const middleware = (
  config: ResourceServerConfig,
  options: { readonly scopes?: ReadonlyArray<string> } = {},
) =>
  HttpRouter.middleware<{
    provides: CurrentAccessGrant | Authorizer.CurrentPrincipal | Authorizer.CurrentCredential;
  }>()(
    Effect.gen(function* () {
      yield* validateConfig(config).pipe(Effect.orDie);
      const verifier = yield* AccessTokenVerifier;

      return (httpEffect) =>
        Effect.gen(function* () {
          const request = yield* HttpServerRequest.HttpServerRequest;
          const outcome = yield* authenticate(config, request, options.scopes).pipe(
            Effect.provideService(AccessTokenVerifier, verifier),
            Effect.map((grant) => ({ grant })),
            Effect.catchTags({
              ResourceServerChallenge: (refusal) =>
                Effect.succeed({ response: challengeResponse(config, refusal) }),
              AuthError: (error) =>
                Effect.logError("Access token verification failed").pipe(
                  Effect.annotateLogs({ cause: error.message }),
                  Effect.as({
                    response: HttpServerResponse.empty({
                      status: 500,
                      headers: { "cache-control": "no-store" },
                    }),
                  }),
                ),
            }),
          );
          if ("response" in outcome) return outcome.response;
          return yield* httpEffect.pipe(
            Effect.provideService(CurrentAccessGrant, outcome.grant),
            Authorizer.CurrentPrincipal.provide(accessTokenPrincipal(outcome.grant)),
            Authorizer.CurrentCredential.provide("machine"),
            Effect.map(withNoStore),
          );
        });
    }),
  );
