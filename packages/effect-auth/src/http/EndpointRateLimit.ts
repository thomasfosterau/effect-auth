/**
 * The per-endpoint IP rate limit `Http.make` applies: its rules, matched by
 * the route the router matched, and the answers it gives.
 *
 * @internal
 */
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import type { AuthError, RateLimitError } from "../Errors.ts";
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http";
import { ClientIP, DEFAULT_IPV6_RATE_LIMIT_PREFIX, rateLimitAddressKey } from "../ClientIP.ts";
import { RateLimiter } from "../RateLimit.ts";

/**
 * The refusal message when a request reaches a rate-limited endpoint with no
 * client address. The limiter cannot key such a request, so it is refused
 * rather than skipped or counted under a bucket that other callers share.
 */
export const NO_CLIENT_ADDRESS = "Client address unavailable; this request cannot be rate limited";

/** The refusal message when a rate-limited request finds no `RateLimiter` in scope. */
export const NO_RATE_LIMITER = "No RateLimiter in services; this request cannot be rate limited";

/**
 * A single per-endpoint IP rate-limit rule.
 *
 * `path` names an endpoint by its path template, as the OpenAPI document
 * writes it (`"/sessions"`, `"/sso/saml/acs/{providerId}"`; the router's
 * `:providerId` form is accepted too), or is a `RegExp` tested against that
 * template. The rule is checked once the router has matched the request to an
 * endpoint, against the endpoint it matched, never against the raw request
 * path: the router is case-insensitive and ignores trailing and duplicate
 * slashes and percent-encoding, so `/Sessions/`, `//sessions` and
 * `/%73essions` all reach `POST /sessions` and all count under its rule.
 * Paths are relative to the mount `prefix`, as the endpoints are.
 *
 * `methods` limits the rule to specific HTTP methods (default: all methods).
 *
 * Each rule counts in one bucket per client address, whatever endpoint matched
 * it: a regex rule shares its bucket across every endpoint it matches, so a
 * caller cannot reset its count by varying the path.
 */
export interface EndpointRateLimitRule {
  readonly path: string | RegExp;
  /** HTTP methods this rule applies to (uppercase). Default: all. */
  readonly methods?: ReadonlyArray<string>;
  readonly maxRequests: number;
  /** The fixed window `maxRequests` counts in (a number is milliseconds). */
  readonly window: Duration.Input;
  /** How long a caller past the limit is refused (a number is milliseconds). */
  readonly blockDuration?: Duration.Input;
  /**
   * What counts towards `maxRequests`. `"requests"` (default): every request,
   * before the endpoint runs, and one with no client address is refused.
   * `"refusals"`: only the requests the endpoint answers `401`, so a caller
   * that authenticates is never limited, and one with no client address (over
   * a Cloudflare service binding, say) is served uncounted. Concurrent guesses
   * can pass before the first is counted, so use it only where callers hold a
   * high-entropy secret, never a password or a code.
   */
  readonly counts?: "requests" | "refusals";
}

/**
 * IP rate-limiting configuration for the HTTP layer.
 *
 * When `rules` is omitted, {@link defaultEndpointRules} is used — sane
 * defaults for all sensitive auth endpoints.
 */
export interface HttpIPRateLimitConfig {
  /**
   * Declarative rule set. First matching rule (in order) wins.
   * Omit to use the built-in defaults for all sensitive endpoints.
   */
  readonly rules?: ReadonlyArray<EndpointRateLimitRule>;
  /**
   * What a rate-limit store error does to the request.
   * `"fail-closed"` (default): the request is refused with a logged `500`, so
   * a limiter outage, or one an attacker can induce, never removes the limits.
   * `"fail-open"`: the error is logged and the request proceeds unlimited
   * (availability over abuse protection), as `AccountLockoutPlugin`'s option.
   */
  readonly onStoreError?: "fail-closed" | "fail-open";
  /**
   * How many leading bits of an IPv6 address make one client: every address
   * in that prefix counts in one bucket, so a customer's /64 cannot mint a
   * fresh budget per address. An integer from 1 to 128; `128` keys each
   * address on its own. IPv4 addresses are keyed as they are. Default `64`.
   * Any other value makes `make` throw `RateLimiterConfigError`.
   */
  readonly ipv6PrefixLength?: number;
}

const MINUTE_MS = 60 * 1000;

const HOUR_MS = 60 * MINUTE_MS;

/** A `POST` rule for `path`: `maxRequests` per `window`, then a `blockDuration` block. */
const postRule = (
  path: string,
  maxRequests: number,
  window: Duration.Input,
  blockDuration: Duration.Input,
): EndpointRateLimitRule => ({ path, methods: ["POST"], maxRequests, window, blockDuration });

/**
 * Sane default IP rate-limit rules applied to sensitive auth endpoints: every
 * unauthenticated endpoint that sends a message, writes a row, makes an
 * outbound call or verifies a secret, and the authenticated ones that hash a
 * password or check a second factor. `Http.make` applies them unless
 * it is given `ipRateLimit: false` or rules of its own.
 *
 * | Endpoint(s)                                                    | Limit   | Window | Block  |
 * |----------------------------------------------------------------|---------|--------|--------|
 * | `POST /sessions` (every sign-in method)                        | 10 req  | 15 min | 30 min |
 * | `POST /users` (sign-up)                                        | 5 req   | 1 hr   | 24 hr  |
 * | `POST /otp-challenges` (email / SMS code, link)                | 5 req   | 10 min | 30 min |
 * | `POST /password-resets`                                        | 5 req   | 1 hr   | 2 hr   |
 * | `POST /email-verifications`                                    | 5 req   | 1 hr   | 2 hr   |
 * | `POST /password-resets/redemptions`                            | 10 req  | 15 min | 30 min |
 * | `POST /email-verifications/redemptions`                        | 10 req  | 15 min | 30 min |
 * | `POST /email-changes/redemptions`                              | 10 req  | 15 min | 30 min |
 * | `POST /account-deletions/redemptions`                          | 10 req  | 15 min | 30 min |
 * | `POST /second-factor-challenges/verifications`                 | 10 req  | 5 min  | 30 min |
 * | `PATCH /users/me/password` (change password)                   | 10 req  | 15 min | 30 min |
 * | `POST /email-changes` (re-authenticates with the password)     | 10 req  | 15 min | 30 min |
 * | `POST /reauthentications` (password or code)                   | 10 req  | 15 min | 30 min |
 * | `POST`, `PATCH`, `DELETE /multi-factor-enrollments[/current]`  | 10 req  | 15 min | 30 min |
 * | `POST /backup-code-sets` (regenerate backup codes)             | 10 req  | 15 min | 30 min |
 * | `POST /google-one-tap-nonces`                                  | 20 req  | 10 min | 30 min |
 * | `POST /passkey-sign-ins`                                       | 20 req  | 10 min | 30 min |
 * | `POST /fedcm-sign-ins`                                         | 20 req  | 10 min | 30 min |
 * | `POST /digital-credential-requests`                            | 20 req  | 10 min | 30 min |
 * | `POST /device-bound-sessions[/refresh]`                        | 300 req | 1 min  | 1 min  |
 * | `POST /device/code`                                            | 10 req  | 10 min | 30 min |
 * | `POST /device/token` (polling)                                 | 300 req | 15 min | 15 min |
 * | `POST /device-authorizations/lookups`                          | 20 req  | 10 min | 30 min |
 * | `POST /device-authorizations/decisions` (approve, deny)        | 20 req  | 10 min | 30 min |
 * | `POST /sso-authorizations` (SSO sign-in)                       | 20 req  | 10 min | 30 min |
 * | `POST /sso/callback`, `POST /sso/saml/acs/{providerId}`        | 20 req  | 10 min | 30 min |
 * | `GET`, `POST /sso/saml/slo/{providerId}`                       | 60 req  | 1 min  | 1 min  |
 * | `POST /sso/oidc/backchannel-logout/{providerId}`               | 600 req | 1 min  | 5 min  |
 * | `GET`, `POST /oauth2/authorize`                                | 120 req | 1 min  | 1 min  |
 * | `GET`, `POST /oauth2/end-session`                              | 60 req  | 1 min  | 1 min  |
 * | `POST /oauth2/end-session/confirm`                             | 60 req  | 1 min  | 1 min  |
 * | `/fedcm/{accounts,client-metadata,assertion,disconnect}`       | 120 req | 1 min  | 1 min  |
 * | `POST /oauth2/token`                                           | 60 req  | 1 min  | 5 min  |
 * | `POST /oauth2/par`                                             | 60 req  | 1 min  | 5 min  |
 * | `POST /oauth2/revoke`                                          | 60 req  | 1 min  | 5 min  |
 * | `POST /oauth2/introspect` (only calls refused with `401`)      | 60 req  | 1 min  | 5 min  |
 * | `POST /register` (dynamic client registration)                 | 10 req  | 1 hr   | 1 hr   |
 * | `GET`, `PUT`, `DELETE /register/{clientId}` (RFC 7592)         | 20 req  | 10 min | 30 min |
 * | `GET`, `POST /oauth2/userinfo`                                 | 60 req  | 1 min  | 5 min  |
 * | `GET /api-keys/current` (API-key resolution)                   | 300 req | 1 min  | 5 min  |
 * | every `/scim/v2/…` route (SCIM provisioning)                   | 600 req | 1 min  | 5 min  |
 * | every `/ssf/…` route (Shared Signals)                          | 600 req | 1 min  | 5 min  |
 *
 * Endpoints named on one row share one bucket.
 */
export const defaultEndpointRules: ReadonlyArray<EndpointRateLimitRule> = [
  postRule("/sessions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/users", 5, HOUR_MS, 24 * HOUR_MS),
  postRule("/otp-challenges", 5, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/password-resets", 5, HOUR_MS, 2 * HOUR_MS),
  postRule("/email-verifications", 5, HOUR_MS, 2 * HOUR_MS),
  postRule("/password-resets/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/email-verifications/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/email-changes/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/account-deletions/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/second-factor-challenges/verifications", 10, 5 * MINUTE_MS, 30 * MINUTE_MS),
  // The authenticated endpoints that hash a password or check a second factor.
  {
    path: "/users/me/password",
    methods: ["PATCH"],
    maxRequests: 10,
    window: 15 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  {
    path: /^\/multi-factor-enrollments(\/current)?$/,
    methods: ["POST", "PATCH", "DELETE"],
    maxRequests: 10,
    window: 15 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  postRule("/backup-code-sets", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/email-changes", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/reauthentications", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  // Unauthenticated endpoints that write a store row or call out.
  postRule("/google-one-tap-nonces", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/passkey-sign-ins", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/fedcm-sign-ins", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/digital-credential-requests", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  // Verifies a signature. Every bound browser refreshes in two requests, many
  // behind one address; a 429 leaves the browser's binding in place.
  {
    path: /^\/device-bound-sessions(\/refresh)?$/,
    methods: ["POST"],
    maxRequests: 300,
    window: MINUTE_MS,
    blockDuration: MINUTE_MS,
  },
  postRule("/device/code", 10, 10 * MINUTE_MS, 30 * MINUTE_MS),
  // A device polls every few seconds until the user decides.
  postRule("/device/token", 300, 15 * MINUTE_MS, 15 * MINUTE_MS),
  postRule("/device-authorizations/lookups", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/device-authorizations/decisions", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/sso-authorizations", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  {
    path: /^\/sso\/(callback|saml\/acs\/\{providerId\})$/,
    methods: ["POST"],
    maxRequests: 20,
    window: 10 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  {
    path: "/sso/saml/slo/{providerId}",
    methods: ["GET", "POST"],
    maxRequests: 60,
    window: MINUTE_MS,
    blockDuration: MINUTE_MS,
  },
  // One identity provider's address logs every one of its users out.
  postRule("/sso/oidc/backchannel-logout/{providerId}", 600, MINUTE_MS, 5 * MINUTE_MS),
  // Writes a row for a request that asks for a new sign-in.
  {
    path: "/oauth2/authorize",
    methods: ["GET", "POST"],
    maxRequests: 120,
    window: MINUTE_MS,
    blockDuration: MINUTE_MS,
  },
  // Verifies the signature of a hint anyone may send.
  {
    path: "/oauth2/end-session",
    methods: ["GET", "POST"],
    maxRequests: 60,
    window: MINUTE_MS,
    blockDuration: MINUTE_MS,
  },
  postRule("/oauth2/end-session/confirm", 60, MINUTE_MS, MINUTE_MS),
  // Reads a session, writes a consent, or looks a client up by an id anyone may send.
  {
    path: /^\/fedcm\/(accounts|client-metadata|assertion|disconnect)$/,
    methods: ["GET", "POST"],
    maxRequests: 120,
    window: MINUTE_MS,
    blockDuration: MINUTE_MS,
  },
  postRule("/oauth2/token", 60, MINUTE_MS, 5 * MINUTE_MS),
  // RFC 9126 verifies the client's secret and writes a row on each call.
  postRule("/oauth2/par", 60, MINUTE_MS, 5 * MINUTE_MS),
  // RFC 7009 revocation verifies the client's secret on each call.
  postRule("/oauth2/revoke", 60, MINUTE_MS, 5 * MINUTE_MS),
  // RFC 7662 introspection runs once per request a protected resource answers,
  // often over a service binding, so only wrong client credentials count.
  { ...postRule("/oauth2/introspect", 60, MINUTE_MS, 5 * MINUTE_MS), counts: "refusals" },
  // RFC 7591 dynamic client registration is open to anonymous callers.
  postRule("/register", 10, HOUR_MS, HOUR_MS),
  // RFC 7592 management verifies the registration access token on each call.
  {
    path: /^\/register\/\{clientId\}$/,
    methods: ["GET", "PUT", "DELETE"],
    maxRequests: 20,
    window: 10 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  // Verifies an access token; a relying party calls it once per sign-in.
  {
    path: "/oauth2/userinfo",
    methods: ["GET", "POST"],
    maxRequests: 60,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
  // Verifies a secret on every call; a machine caller resolves its key per
  // request, so the window is short and generous. Like every rule it counts
  // each request before the handler runs, refused and resolved alike, and a
  // request it refuses never reaches the key (no use spent).
  {
    path: "/api-keys/current",
    methods: ["GET"],
    maxRequests: 300,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
  // Every SCIM route verifies the connection's token. An IdP's sync arrives
  // in bursts from a few addresses, so the window is short and generous.
  {
    path: /^\/scim\/v2\//,
    maxRequests: 600,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
  // Shared Signals: every route verifies a receiver's token or a SET's
  // signature. A transmitter sends its events in bursts from a few addresses.
  {
    path: /^\/ssf\//,
    maxRequests: 600,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
];

/**
 * A path template as the OpenAPI document writes it: the router's `:name`
 * parameters (with any regex constraint or `?`) become `{name}`.
 */
export const openApiTemplate = (path: string): string =>
  path.replaceAll(/:(\w+)(?:\([^)]*\))?\??/g, "{$1}");

const matchesEndpointRule = (
  rule: EndpointRateLimitRule,
  template: string,
  method: string,
): boolean => {
  if (rule.methods !== undefined && !rule.methods.includes(method)) return false;
  return Predicate.isString(rule.path)
    ? openApiTemplate(rule.path) === template
    : rule.path.test(template);
};

/**
 * The rate-limit bucket a rule counts in: its path. A pattern rule keeps one
 * bucket for every endpoint it matches, so varying the path (an id in it, say)
 * never earns a caller a fresh bucket.
 */
const ruleKey = (rule: EndpointRateLimitRule): string =>
  Predicate.isString(rule.path) ? openApiTemplate(rule.path) : `pattern:${rule.path.source}`;

const findEndpointRule = (
  rules: ReadonlyArray<EndpointRateLimitRule>,
  template: string,
  method: string,
): Option.Option<EndpointRateLimitRule> =>
  Array.findFirst(rules, (rule) => matchesEndpointRule(rule, template, method));

/** The 429 a request to a limited endpoint gets when no `RateLimiter` is in scope. */
const noRateLimiterResponse = (): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
  Effect.logError(
    "[effect-auth] ipRateLimit is configured with no RateLimiter in services; the request is refused",
  ).pipe(Effect.as(HttpServerResponse.jsonUnsafe({ message: NO_RATE_LIMITER }, { status: 429 })));

type Refusal = Option.Option<HttpServerResponse.HttpServerResponse>;

/** One limiter call's outcome as the answer it forces, or `None` to go on. */
const refusalOf =
  (failOpen: boolean) =>
  (call: Effect.Effect<unknown, RateLimitError | AuthError>): Effect.Effect<Refusal> =>
    call.pipe(
      Effect.as(Option.none()),
      Effect.catchTags({
        RateLimitError: (error) => Effect.succeedSome(tooManyRequests(error.retryAfter)),
        AuthError: (error) =>
          Effect.as(
            limiterStoreFault(error, failOpen),
            failOpen ? Option.none() : Option.some(limiterStoreFaultResponse()),
          ),
      }),
    );

/**
 * Serve `endpoint` under `rule` for the caller's address. The startup check
 * refuses the limit without a `RateLimiter`, so that refusal is a backstop:
 * the limit never runs as a silent no-op. With no address there is no key: the
 * request is refused rather than counted under a bucket that other callers
 * share, unless the rule counts only refusals.
 */
const serveLimited = <E, R>(
  rule: EndpointRateLimitRule,
  failOpen: boolean,
  ipv6PrefixLength: number,
  endpoint: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>,
) =>
  Effect.gen(function* () {
    const limiter = yield* Effect.serviceOption(RateLimiter);
    if (Option.isNone(limiter)) return yield* noRateLimiterResponse();
    const refusalsOnly = rule.counts === "refusals";
    const clientIp = yield* Effect.serviceOption(ClientIP);
    const ip = Option.flatMap(clientIp, (resolved) => resolved.ip);
    if (Option.isNone(ip)) {
      return refusalsOnly
        ? yield* endpoint
        : HttpServerResponse.jsonUnsafe({ message: NO_CLIENT_ADDRESS }, { status: 429 });
    }
    const key = `ip:${ruleKey(rule)}:${rateLimitAddressKey(ip.value, ipv6PrefixLength)}`;
    const config = {
      maxRequests: rule.maxRequests,
      window: rule.window,
      ...(rule.blockDuration !== undefined && { blockDuration: rule.blockDuration }),
    };
    const count = limiter.value.consumeToken(key, config);
    // A persistence limiter answers `false` for a spent window; counting once
    // more there opens the block.
    const peek = Effect.flatMap(limiter.value.checkLimit(key, config), (allowed) =>
      allowed ? Effect.void : count,
    );
    const refused = yield* refusalOf(failOpen)(refusalsOnly ? peek : count);
    if (Option.isSome(refused)) return refused.value;
    const answer = yield* endpoint;
    // The endpoint's own `401` stands, whatever the count comes to.
    if (refusalsOnly && answer.status === 401) yield* refusalOf(failOpen)(count);

    return answer;
  });

/**
 * Log a rate-limit store error: the request is refused, or under
 * `onStoreError: "fail-open"` served without its limit, never silently.
 */
const limiterStoreFault = (error: AuthError, failOpen: boolean): Effect.Effect<void> =>
  failOpen
    ? Effect.logWarning(
        "[effect-auth] rate-limit store error; serving the request unlimited (onStoreError: fail-open)",
        error,
      )
    : Effect.logError("[effect-auth] rate-limit store error; the request is refused", error);

/** The answer to a request whose limit could not be counted: a generic `500`. */
const limiterStoreFaultResponse = (): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe({ message: "Internal server error" }, { status: 500 });

/**
 * The per-endpoint IP limit, as router middleware on every auth route. It runs
 * once the router has matched the request, before the endpoint decodes the
 * request or runs any auth logic, and finds its rule by the matched endpoint's
 * path template and method, so no spelling of the path escapes it.
 */
export const endpointRateLimit = (
  rules: ReadonlyArray<EndpointRateLimitRule>,
  failOpen: boolean,
  ipv6PrefixLength: number,
) =>
  HttpRouter.middleware((effect) =>
    Effect.gen(function* () {
      const { route } = yield* HttpRouter.RouteContext;
      const request = yield* HttpServerRequest.HttpServerRequest;
      const method = route.method === "*" ? request.method.toUpperCase() : route.method;
      const rule = findEndpointRule(rules, openApiTemplate(route.path), method);
      return yield* Option.isNone(rule)
        ? effect
        : serveLimited(rule.value, failOpen, ipv6PrefixLength, effect);
    }),
  ).layer;

/** The IPv6 prefix `ipRateLimit` groups a client by: its own, else /64. */
export const ipv6PrefixLength = (ipRateLimit?: HttpIPRateLimitConfig | false): number =>
  (ipRateLimit === false ? undefined : ipRateLimit?.ipv6PrefixLength) ??
  DEFAULT_IPV6_RATE_LIMIT_PREFIX;

/** The rules `ipRateLimit` puts in force: none for `false`, else its own or the defaults. */
export const endpointRules = (
  ipRateLimit?: HttpIPRateLimitConfig | false,
): ReadonlyArray<EndpointRateLimitRule> =>
  ipRateLimit === false ? [] : (ipRateLimit?.rules ?? defaultEndpointRules);

/**
 * The 429 the IP rate limit answers with. `Retry-After` (and the body's
 * `retryAfter`) are whole seconds, rounded up so a client that waits that
 * long is not refused again.
 */
const tooManyRequests = (retryAfter?: Duration.Duration): HttpServerResponse.HttpServerResponse => {
  if (retryAfter === undefined) {
    return HttpServerResponse.jsonUnsafe({ message: "Too many requests" }, { status: 429 });
  }
  const seconds = Math.ceil(Duration.toSeconds(retryAfter));
  return HttpServerResponse.jsonUnsafe(
    { message: "Too many requests", retryAfter: seconds },
    { status: 429, headers: { "retry-after": String(seconds) } },
  );
};
