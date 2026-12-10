/**
 * The CSRF gate `Http.make` runs before a request is decoded: Fetch Metadata
 * (`Sec-Fetch-Site`) first, then `Origin`, then `Referer`, as the OWASP CSRF
 * cheat sheet orders them.
 *
 * @internal
 */
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Cookies from "effect/http/Cookies";

/**
 * Why the gate refused a request, for the log. Never sent to the caller.
 *
 * @internal
 */
export type CsrfRefusal =
  | "sec-fetch-site-none"
  | "sec-fetch-site-same-site"
  | "sec-fetch-site-cross-site"
  | "sec-fetch-site-unknown"
  | "origin-untrusted"
  | "referer-untrusted"
  | "no-origin-signal";

/**
 * What the gate needs besides the request.
 *
 * @internal
 */
export interface CsrfContext {
  readonly trustedOrigins: ReadonlyArray<string>;
  /** The cookies that carry a session (the session cookie and its device list). */
  readonly sessionCookieNames: ReadonlyArray<string>;
}

const isSafeMethod = (method: string): boolean => {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD" || upper === "OPTIONS";
};

/** `origin` is the request's own, or one the application trusts. */
const isTrustedOrigin = (request: Request, origin: string, context: CsrfContext): boolean =>
  origin === new URL(request.url).origin || context.trustedOrigins.includes(origin);

const carriesSessionCookie = (request: Request, context: CsrfContext): boolean => {
  const header = request.headers.get("cookie");
  if (header === null) return false;
  const cookies = Cookies.parseHeader(header);
  return context.sessionCookieNames.some((name) => Object.hasOwn(cookies, name));
};

/**
 * The `Origin`, then `Referer`, check. A request with neither passes here;
 * {@link fetchMetadataRefusal} decides what that means for a cookie request.
 */
const originRefusal = (request: Request, context: CsrfContext): Option.Option<CsrfRefusal> => {
  const origin = request.headers.get("origin");
  // An opaque "null" origin (sandboxed iframe, some redirects) is trusted only
  // when listed.
  if (origin !== null) {
    return isTrustedOrigin(request, origin, context)
      ? Option.none()
      : Option.some("origin-untrusted");
  }
  const referer = request.headers.get("referer");
  if (referer === null) return Option.none();
  const trusted = Result.getOrElse(
    Result.try(() => isTrustedOrigin(request, new URL(referer).origin, context)),
    // A malformed Referer is refused.
    () => false,
  );
  return trusted ? Option.none() : Option.some("referer-untrusted");
};

/**
 * The check before Fetch Metadata: `Origin`, then `Referer`, and a request
 * with neither passes. `"report"` mode still enforces it.
 *
 * @internal
 */
export const legacyRefusal = (request: Request, context: CsrfContext): Option.Option<CsrfRefusal> =>
  isSafeMethod(request.method) ? Option.none() : originRefusal(request, context);

/** The verdict a present `Sec-Fetch-Site` gives on its own. */
const siteRefusal = (site: string, originTrusted: boolean): Option.Option<CsrfRefusal> =>
  Match.value(site).pipe(
    Match.when("same-origin", () => Option.none()),
    Match.when("same-site", () =>
      originTrusted ? Option.none() : Option.some("sec-fetch-site-same-site" as const),
    ),
    Match.when("cross-site", () =>
      originTrusted ? Option.none() : Option.some("sec-fetch-site-cross-site" as const),
    ),
    Match.when("none", () => Option.some("sec-fetch-site-none" as const)),
    Match.orElse(() => Option.some("sec-fetch-site-unknown" as const)),
  );

/** Without `Sec-Fetch-Site`: `Origin`, `Referer`, and no signal at all on a cookie request. */
const withoutFetchMetadata = (
  request: Request,
  context: CsrfContext,
): Option.Option<CsrfRefusal> => {
  const refusal = originRefusal(request, context);
  if (Option.isSome(refusal)) return refusal;
  return request.headers.get("origin") === null &&
    request.headers.get("referer") === null &&
    carriesSessionCookie(request, context)
    ? Option.some("no-origin-signal")
    : Option.none();
};

/**
 * The whole gate. A read (`GET`, `HEAD`, `OPTIONS`) mints nothing and passes.
 * Otherwise a browser's `Sec-Fetch-Site` decides: `same-origin` passes,
 * `same-site` and `cross-site` pass only with an `Origin` the application
 * trusts, and `none` (a navigation the user started) or an unknown value is
 * refused. Without it (an older browser, a non-browser caller) `Origin` and
 * then `Referer` decide, and a request with none of the three is refused when
 * it carries a session cookie: a bearer or API-key caller sends none.
 *
 * @internal
 */
export const fetchMetadataRefusal = (
  request: Request,
  context: CsrfContext,
): Option.Option<CsrfRefusal> => {
  if (isSafeMethod(request.method)) return Option.none();
  const site = request.headers.get("sec-fetch-site");
  if (site === null) return withoutFetchMetadata(request, context);
  const origin = request.headers.get("origin");
  return siteRefusal(site, origin !== null && isTrustedOrigin(request, origin, context));
};
