/**
 * Session resolution at an application's own edge: whether a request carries a
 * credential ({@link detectCredential}), fail-closed or fail-open resolution
 * ({@link resolve}, {@link resolveFailOpen}), and the one {@link AuthOutcome}
 * the resolver records as a metric and span attribute. The predicates take
 * plain headers or a cookie jar.
 *
 * @module session-resolution
 */
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as HashMap from "effect/HashMap";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import { identity } from "effect/Function";
import type { CredentialClass } from "./Authorizer.ts";
import * as Observability from "./Observability.ts";
import * as SessionCookies from "./SessionCookies.ts";
import type * as Types from "./Types.ts";
import { sessionCredentialClass } from "./Types.ts";

/**
 * The four outcomes of a resolution attempt. Re-exported from `Observability`,
 * where it sits beside its counter; this is the name to import.
 *
 * @since 0.1.0
 * @category models
 */
export type AuthOutcome = Observability.AuthOutcome;

/**
 * How a caller got in. Re-exported from `Authorizer`, where `CurrentCredential`
 * carries it.
 *
 * @since 0.1.0
 * @category models
 */
export type { CredentialClass };

// ---------------------------------------------------------------------------
// Credential sources
// ---------------------------------------------------------------------------

/**
 * The minimum an input has to offer for the credential predicates to read it:
 * a header lookup and a cookie lookup, both case-insensitive on the header
 * side and both allowed to return nothing.
 *
 * Build one with {@link fromHeaders}, {@link fromCookies} or
 * {@link fromRequest} rather than by hand.
 *
 * @since 0.1.0
 * @category models
 */
export interface CredentialSource {
  readonly header: (name: string) => string | null | undefined;
  readonly cookie: (name: string) => string | null | undefined;
}

/** Parse a `Cookie` header into a lookup. Returns `undefined` for absent names. */
const parseCookieHeader = (raw: string | null | undefined): HashMap.HashMap<string, string> =>
  raw === null || raw === undefined || raw === ""
    ? HashMap.empty()
    : Arr.reduce(raw.split(";"), HashMap.empty<string, string>(), (out, pair) => {
        const eq = pair.indexOf("=");
        if (eq === -1) return out;
        const name = pair.slice(0, eq).trim();
        if (name === "") return out;
        // Only the first occurrence wins, matching how servers read cookie jars.
        return HashMap.has(out, name) ? out : HashMap.set(out, name, pair.slice(eq + 1).trim());
      });

type HeaderRecord = Record<string, string | ReadonlyArray<string> | undefined>;

// A Web `Headers` (native or polyfilled) has a `get` method; a plain header
// record has no `get` key (it is not an HTTP header name).
const isWebHeaders = (headers: Headers | HeaderRecord): headers is Headers =>
  P.hasProperty(headers, "get");

const headerGetter = (
  headers: Headers | HeaderRecord,
): ((name: string) => string | null | undefined) => {
  if (isWebHeaders(headers)) return (name) => headers.get(name);
  return (name) => {
    const value = headers[name.toLowerCase()];
    return P.isString(value) || P.isUndefined(value) ? value : value[0];
  };
};

/**
 * A {@link CredentialSource} over request headers — a Web `Headers`, or a plain
 * record as a Node-style `IncomingMessage.headers` gives you.
 *
 * Cookies are read by parsing the `Cookie` header, so this covers a raw
 * Cloudflare `Request` with nothing else to hand.
 *
 * @since 0.1.0
 * @category constructors
 */
export const fromHeaders = (
  headers: Headers | Record<string, string | ReadonlyArray<string> | undefined>,
): CredentialSource => {
  const get = headerGetter(headers);
  let cookies: HashMap.HashMap<string, string> | undefined;
  return {
    header: get,
    cookie: (name) => {
      cookies ??= parseCookieHeader(get("cookie"));
      return Option.getOrUndefined(HashMap.get(cookies, name));
    },
  };
};

/**
 * A {@link CredentialSource} over a cookie jar with a `get(name)` method — the
 * shape SvelteKit's `event.cookies` and most framework jars have.
 *
 * Pass `headers` too when the request may carry a bearer token or API key, so
 * the machine-credential spellings are visible to the predicates as well.
 *
 * @since 0.1.0
 * @category constructors
 */
export const fromCookies = (
  cookies: { readonly get: (name: string) => string | null | undefined },
  headers?: Headers | Record<string, string | ReadonlyArray<string> | undefined>,
): CredentialSource => {
  const fromHeadersSource = headers === undefined ? undefined : fromHeaders(headers);
  return {
    header: (name) => fromHeadersSource?.header(name),
    cookie: (name) => cookies.get(name),
  };
};

/**
 * A {@link CredentialSource} over a Web `Request`.
 *
 * @since 0.1.0
 * @category constructors
 */
export const fromRequest = (request: { readonly headers: Headers }): CredentialSource =>
  fromHeaders(request.headers);

// ---------------------------------------------------------------------------
// Credential presence
// ---------------------------------------------------------------------------

/**
 * Configuration for the credential predicates: cookie naming (shared with the
 * middleware, see `SessionCookies`) plus the header spellings a machine
 * caller uses.
 *
 * @since 0.1.0
 * @category models
 */
export interface CredentialConfig extends SessionCookies.SessionCookieNaming {
  /**
   * Header names carrying a machine API key. Default `["x-api-key"]`.
   *
   * Pass the same value to the credential gate and to whatever reads the key,
   * so "what the gate forwards" and "what the plugin reads" cannot drift.
   */
  readonly apiKeyHeaders?: ReadonlyArray<string>;
}

const DEFAULT_API_KEY_HEADERS: ReadonlyArray<string> = ["x-api-key"];

/**
 * What kind of credential a request carries.
 *
 * @since 0.1.0
 * @category models
 */
export type CredentialKind =
  /** The session cookie. */
  | "session-cookie"
  /** The signed session-data cache cookie. */
  | "session-cache-cookie"
  /** `Authorization: Bearer <token>`, `Token <token>` or `DPoP <token>`. */
  | "bearer"
  /** A machine API key header. */
  | "api-key";

/**
 * What {@link detectCredential} found.
 *
 * @since 0.1.0
 * @category models
 */
export interface CredentialPresence {
  /** Any credential at all. When `false`, resolution provably cannot succeed. */
  readonly present: boolean;
  /** Every kind found, in the order listed on {@link CredentialKind}. */
  readonly kinds: ReadonlyArray<CredentialKind>;
  /** A browser-borne session credential is present (a session or cache cookie). */
  readonly hasSessionCookie: boolean;
  /**
   * An API key is present: a machine credential.
   *
   * A relay must not hand `Set-Cookie` to a caller that has one (or a bearer
   * token, `hasBearer`): it would plant session state in whatever cookie
   * jar its HTTP client happens to keep, for no benefit — the key, not a
   * session, is its credential. Every other caller may receive it, one with no
   * cookie yet included — see `Http.RemoteSession.relayResponse`.
   */
  readonly hasApiKey: boolean;
  /**
   * A bearer/token `Authorization` header is present: a machine credential,
   * which withholds `Set-Cookie` from a relay as `hasApiKey` does.
   */
  readonly hasBearer: boolean;
}

const bearerToken = (source: CredentialSource): string | undefined => {
  const auth = source.header("authorization");
  if (auth === null || auth === undefined || auth === "") return undefined;
  const space = auth.indexOf(" ");
  if (space === -1) return undefined;
  const scheme = auth.slice(0, space);
  const value = auth.slice(space + 1).trim();
  // Matches the middleware's own read: `Bearer`, `Token` and `DPoP` (a
  // DPoP-bound session, RFC 9449 §7.1) all carry a session token.
  return (scheme === "Bearer" || scheme === "Token" || scheme === "DPoP") && value !== ""
    ? value
    : undefined;
};

/**
 * Read the API key off a request, using the same header list the gate uses.
 *
 * @since 0.1.0
 * @category accessors
 */
export const extractApiKey = (
  source: CredentialSource,
  config?: CredentialConfig,
): string | undefined =>
  Option.getOrUndefined(
    Arr.findFirst(config?.apiKeyHeaders ?? DEFAULT_API_KEY_HEADERS, (header) => {
      const value = source.header(header);
      return value !== null && value !== undefined && value !== ""
        ? Option.some(value)
        : Option.none();
    }),
  );

/**
 * Read the session token off a request — the `Authorization: Bearer/Token`
 * header first, then the session cookie, exactly as the middleware does.
 *
 * @since 0.1.0
 * @category accessors
 */
export const extractSessionToken = (
  source: CredentialSource,
  config?: CredentialConfig,
): string | undefined => {
  const bearer = bearerToken(source);
  if (bearer !== undefined) return bearer;
  const cookie = source.cookie(SessionCookies.cookieNames(config).session);
  return cookie === null || cookie === "" ? undefined : (cookie ?? undefined);
};

const nonEmpty = (value: string | null | undefined): boolean =>
  value !== null && value !== undefined && value !== "";

/**
 * Classify the credentials a request carries, with no Effect runtime and no
 * restated cookie name.
 *
 * @example The cookieless fast path, at a raw Worker `Request`
 * ```ts
 * import assert from "node:assert/strict"
 * import { SessionCookies, SessionResolution } from "@thomasfosterau/effect-auth"
 *
 * // The cookie the browser sends, named the way the app configures it.
 * const names = SessionCookies.cookieNames({ name: "app_session" })
 * const request = new Request("https://app.example.com/", {
 *   headers: { cookie: `${names.session}=session-token` },
 * })
 *
 * const credential = SessionResolution.detectCredential(
 *   SessionResolution.fromRequest(request),
 *   { name: "app_session" },
 * )
 * // `credential.present === false` → skip the binding call entirely.
 * assert.equal(credential.present, true)
 *
 * const anonymous = SessionResolution.detectCredential(
 *   SessionResolution.fromRequest(new Request("https://app.example.com/")),
 *   { name: "app_session" },
 * )
 * assert.equal(anonymous.present, false)
 * ```
 *
 * @since 0.1.0
 * @category accessors
 */
export const detectCredential = (
  source: CredentialSource,
  config?: CredentialConfig,
): CredentialPresence => {
  const names = SessionCookies.cookieNames(config);

  const hasCookie = nonEmpty(source.cookie(names.session));
  const hasCacheCookie = nonEmpty(source.cookie(names.data));
  const hasBearer = bearerToken(source) !== undefined;
  const hasApiKey = extractApiKey(source, config) !== undefined;

  const kinds: Array<CredentialKind> = [];
  if (hasCookie) kinds.push("session-cookie");
  if (hasCacheCookie) kinds.push("session-cache-cookie");
  if (hasBearer) kinds.push("bearer");
  if (hasApiKey) kinds.push("api-key");

  return {
    present: Arr.isReadonlyArrayNonEmpty(kinds),
    kinds,
    hasSessionCookie: hasCookie || hasCacheCookie,
    hasApiKey,
    hasBearer,
  };
};

/**
 * The credential class of a resolved caller, for `CurrentCredential`.
 *
 * An API key is a `"machine"` credential. A session has the class it was
 * issued with ({@link Types.sessionCredentialClass}), whichever header or
 * cookie carried its token: a browser session sent as `Authorization:
 * Bearer` stays `"interactive"`, and a machine-issued session (the device
 * grant) is `"machine"` even in a cookie. Without the session, a bearer token
 * reads as `"machine"`, the class that grants less.
 *
 * A credential class changes *who* the request is, never *what* it may do —
 * the policy kernel reads it to enforce rules like "an API key may act as this
 * user, but may not mint another API key".
 *
 * @since 0.1.0
 * @category accessors
 */
export const credentialClassOf = (
  presence: CredentialPresence,
  session?: Types.Session,
): CredentialClass => {
  if (presence.hasApiKey) return "machine";
  if (session !== undefined) return sessionCredentialClass(session);
  return presence.hasBearer ? "machine" : "interactive";
};

/**
 * Whether the request carries any credential — the cookieless fast-path
 * predicate, in one call.
 *
 * `false` means resolution provably cannot succeed, so it can be skipped
 * outright. Pass the result (or the richer {@link CredentialPresence}) to
 * {@link resolve} so the skip is reported as `skipped` rather than folded into
 * `anonymous`.
 *
 * @since 0.1.0
 * @category accessors
 */
export const hasSessionCredential = (
  source: CredentialSource,
  config?: CredentialConfig,
): boolean => detectCredential(source, config).present;

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

/**
 * A resolution attempt's result: the session, and what happened getting it.
 *
 * @since 0.1.0
 * @category models
 */
export interface SessionResolutionResult {
  readonly session: Option.Option<Types.SessionWithUser>;
  readonly outcome: AuthOutcome;
}

/** Options shared by {@link resolve} and {@link resolveFailOpen}. */
export interface ResolveOptions<E, R> {
  /**
   * What {@link detectCredential} found, or a plain boolean when the caller
   * decided presence some other way. When there is no credential, `resolve` is
   * never run and the outcome is `skipped`.
   */
  readonly credential: CredentialPresence | boolean;
  /**
   * The actual resolution — a service-binding call, a store read, whatever the
   * edge does. Returns `Option.none()` for "ran, nobody was signed in".
   */
  readonly resolve: Effect.Effect<Option.Option<Types.SessionWithUser>, E, R>;
}

const isPresent = (credential: CredentialPresence | boolean): boolean =>
  P.isBoolean(credential) ? credential : credential.present;

const report = (outcome: AuthOutcome): Effect.Effect<void> =>
  Effect.andThen(
    Observability.recordSessionResolution(outcome),
    Effect.annotateCurrentSpan("auth.outcome", outcome),
  );

/**
 * Resolve the session at an app edge, **failing closed**: a fault stays in the
 * error channel and is the caller's to handle.
 *
 * Skips resolution entirely when no credential is present, and reports the
 * outcome (`skipped` / `resolved` / `anonymous`, or `degraded` before
 * re-raising) as a metric and a span attribute.
 *
 * Fail closed is the right direction whenever anonymous is **not** the
 * lower-privilege outcome for your app — see {@link resolveFailOpen} for the
 * precondition that makes the other direction safe.
 *
 * @since 0.1.0
 * @category resolution
 */
export const resolve = <E, R>(
  options: ResolveOptions<E, R>,
): Effect.Effect<SessionResolutionResult, E, R> =>
  Effect.map(
    resolveWith({
      credential: options.credential,
      resolve: options.resolve,
      session: identity,
      empty: Option.none(),
    }),
    ({ value, outcome }) => ({ session: value, outcome }),
  );

/** Options for {@link resolveFailOpen}. */
export interface ResolveFailOpenOptions<E, R> extends ResolveOptions<E, R> {
  /**
   * Called with the cause whenever resolution faults and the request is
   * degraded to anonymous.
   *
   * Mandatory by design. Fail-open's failure mode is that it is *quiet*: an
   * unreachable session service looks exactly like a site where nobody is
   * signed in, and stays that way until someone notices the sign-in rate. This
   * callback is where that becomes loud — log it, count it, page on it. There
   * is deliberately no overload that omits it.
   */
  readonly onDegraded: (cause: Cause.Cause<E>) => Effect.Effect<void>;
}

/**
 * Resolve the session at an app edge, **failing open**: a fault — including
 * the session service being unreachable — degrades the request to anonymous
 * instead of failing it, and reports `degraded`.
 *
 * ### When this is the right direction
 *
 * Only when anonymous is the **lower-privilege** outcome for your app: reads
 * are public, and every write is separately gated server-side on the resolved
 * viewer. Then a session-service fault costs signed-in users their
 * personalisation and nothing else.
 *
 * It is the **wrong** direction whenever anonymous is privileged — an app with
 * a public-by-default read path it gates *down* for some viewers, or one where
 * a missing session means "internal caller" rather than "nobody". There,
 * degrading to anonymous escalates. Use {@link resolve} and fail closed.
 *
 * The check is worth making explicitly rather than inheriting: with a store
 * behind a database, failing closed turns *any* store fault into a site-wide
 * 500, including on routes that never touch auth. Neither direction is free.
 * See `docs/ARCHITECTURE.md`, "Fail-open vs fail-closed session resolution".
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import * as Option from "effect/Option"
 * import { SessionCookies, SessionResolution } from "@thomasfosterau/effect-auth"
 * import { type SessionWithUser } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * const now = DateTime.nowUnsafe()
 * const signedIn: SessionWithUser = {
 *   session: {
 *     id: "session-token-hash",
 *     userId: "u-1",
 *     expiresAt: DateTime.add(now, { days: 1 }),
 *     createdAt: now,
 *     lastActivityAt: now,
 *     attributes: {},
 *   },
 *   user: { id: "u-1", createdAt: now, updatedAt: now, attributes: {} },
 * }
 *
 * // The incoming request, carrying the session cookie.
 * const names = SessionCookies.cookieNames({ name: "app_session" })
 * const request = new Request("https://app.example.com/", {
 *   headers: { cookie: `${names.session}=session-token` },
 * })
 *
 * const credential = SessionResolution.detectCredential(
 *   SessionResolution.fromRequest(request),
 *   { name: "app_session" },
 * )
 *
 * // The app's remote session lookup (for example, a call to an auth service).
 * // It answers "nobody signed in" as Option.none(), and never fails here.
 * const remote = {
 *   resolve: (_request: Request) => Effect.succeed(Option.some(signedIn)),
 * }
 *
 * const program = Effect.gen(function* () {
 *   const { session, outcome } = yield* SessionResolution.resolveFailOpen({
 *     credential,
 *     resolve: remote.resolve(request),
 *     onDegraded: (cause) => Effect.logError("session resolution degraded to anonymous", cause),
 *   })
 *   return { session, outcome }
 * })
 *
 * const { session } = await Effect.runPromise(program)
 * assert.ok(Option.isSome(session))
 * assert.equal(session.value.user.id, "u-1")
 * ```
 *
 * @since 0.1.0
 * @category resolution
 */
export const resolveFailOpen = <E, R>(
  options: ResolveFailOpenOptions<E, R>,
): Effect.Effect<SessionResolutionResult, never, R> =>
  Effect.map(
    resolveWithFailOpen({
      credential: options.credential,
      resolve: options.resolve,
      session: identity,
      empty: Option.none(),
      onDegraded: options.onDegraded,
    }),
    ({ value, outcome }) => ({ session: value, outcome }),
  );

// ---------------------------------------------------------------------------
// Carrying a payload alongside the session
// ---------------------------------------------------------------------------

/**
 * Options for {@link resolveWith} — {@link ResolveOptions} generalised over
 * what the resolution returns.
 *
 * @since 0.1.0
 * @category models
 */
export interface ResolveWithOptions<A, E, R> {
  /** As {@link ResolveOptions.credential}. */
  readonly credential: CredentialPresence | boolean;
  /** The resolution, returning whatever the transport carries. */
  readonly resolve: Effect.Effect<A, E, R>;
  /** Where the session lives inside that payload. */
  readonly session: (value: A) => Option.Option<Types.SessionWithUser>;
  /**
   * Whether the payload names a caller, for the outcome (`resolved` or
   * `anonymous`). Defaults to "`session` found one". A payload that carries a
   * principal without a session (an API key's user) says so here.
   */
  readonly resolved?: (value: A) => boolean;
  /** The payload to report when resolution is skipped or degrades. */
  readonly empty: A;
}

/** The outcome of a resolution that ran: `resolved` when the payload names a caller. */
const outcomeOf = <A, E, R>(options: ResolveWithOptions<A, E, R>, value: A): AuthOutcome =>
  (options.resolved ?? ((v: A) => Option.isSome(options.session(v))))(value)
    ? "resolved"
    : "anonymous";

/** Options for {@link resolveWithFailOpen}. */
export interface ResolveWithFailOpenOptions<A, E, R> extends ResolveWithOptions<A, E, R> {
  /** As {@link ResolveFailOpenOptions.onDegraded}. Mandatory, for the same reason. */
  readonly onDegraded: (cause: Cause.Cause<E>) => Effect.Effect<void>;
}

/** A resolution attempt over an arbitrary payload. */
export interface ResolveWithResult<A> {
  readonly value: A;
  readonly outcome: AuthOutcome;
}

/**
 * {@link resolve}, generalised over a transport that carries more than the
 * session.
 *
 * A remote resolver returns `Set-Cookie` headers to replay alongside the
 * session (see `Http.RemoteSession`); composing it with {@link resolve} would
 * mean either dropping them or calling the transport twice. This keeps the
 * outcome derivation in one place while letting the payload through.
 *
 * @since 0.1.0
 * @category resolution
 */
export const resolveWith = <A, E, R>(
  options: ResolveWithOptions<A, E, R>,
): Effect.Effect<ResolveWithResult<A>, E, R> =>
  Effect.gen(function* () {
    if (!isPresent(options.credential)) {
      yield* report("skipped");
      return { value: options.empty, outcome: "skipped" as const };
    }
    const value = yield* options.resolve.pipe(Effect.tapCause(() => report("degraded")));
    const outcome = outcomeOf(options, value);
    yield* report(outcome);
    return { value, outcome };
  }).pipe(Effect.withSpan(Observability.spanNames.resolveSession));

/**
 * {@link resolveFailOpen}, generalised over a transport that carries more than
 * the session. On a degrade the payload is `options.empty`.
 *
 * @since 0.1.0
 * @category resolution
 */
export const resolveWithFailOpen = <A, E, R>(
  options: ResolveWithFailOpenOptions<A, E, R>,
): Effect.Effect<ResolveWithResult<A>, never, R> =>
  Effect.gen(function* () {
    if (!isPresent(options.credential)) {
      yield* report("skipped");
      return { value: options.empty, outcome: "skipped" as const };
    }
    return yield* options.resolve.pipe(
      Effect.flatMap((value) => {
        const outcome = outcomeOf(options, value);
        return Effect.as(report(outcome), { value, outcome });
      }),
      // Catches defects as well as failures: an unreachable binding often
      // arrives as a thrown `TypeError`, and degrading only on typed failures
      // would 500 on exactly the fault this exists for.
      Effect.catchCause((cause) =>
        Effect.as(Effect.andThen(report("degraded"), options.onDegraded(cause)), {
          value: options.empty,
          outcome: "degraded" as const,
        }),
      ),
    );
  }).pipe(Effect.withSpan(Observability.spanNames.resolveSession));
