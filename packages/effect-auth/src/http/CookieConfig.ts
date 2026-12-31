/**
 * Cookie configuration of the HTTP tier: the settings, their resolved form as a service, and every cookie name and attribute set derived from it.
 *
 * @internal
 */
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as String from "effect/String";
import { HttpEffect, HttpServerRequest, HttpServerResponse } from "effect/http";
import * as SessionCookies from "../SessionCookies.ts";
import { withNoStore } from "./CacheControl.ts";
import { lifetimeOrThrow } from "../Lifetime.ts";
import {
  resolveSessionCache,
  type ResolvedSessionCache,
  type SessionCacheConfig,
} from "../SessionCookieCache.ts";

/**
 * Response header name used by bearer mode to deliver the raw session token.
 *
 * When `bearerMode` is enabled, every session-issuing response carries this
 * header so native/mobile/CLI clients can store the token and present it as
 * `Authorization: Bearer <token>` on subsequent requests.
 */
export const BEARER_TOKEN_HEADER = "set-auth-token" as const;

/**
 * Session cookie settings for the HTTP API.
 */
export interface CookieConfig {
  /** Cookie name. Default `conduit_session`. */
  readonly name?: string;
  /** Mark the cookie `Secure`. Default `true` (set `false` for local http). */
  readonly secure?: boolean;
  /** Cookie path. Default `/`. */
  readonly path?: string;
  /**
   * Apply the `__Host-` cookie name prefix for added security. When active the
   * browser enforces that the cookie is `Secure`, has no `Domain` attribute,
   * and has `Path=/`. Defaults to `true` when `secure` is `true` and `path`
   * is `/` (or not set). Set to `false` to opt out.
   *
   * Note: enabling this when `path` is not `/` forces the cookie path to `/`
   * so the prefix constraint is satisfied.
   */
  readonly hostPrefix?: boolean;
  /**
   * Signed session-data cookie cache. When enabled, a short-lived HMAC-signed
   * copy of the session + user is stored in a `${name}_data` cookie so
   * authenticated requests can be served without a session-store read (up to
   * `maxAge`). See {@link SessionCacheConfig}.
   */
  readonly cache?: SessionCacheConfig;
  /**
   * Record the sign-in method in a NON-httpOnly `${name}_last_method` cookie
   * whenever a sign-in endpoint issues a session, so login pages can
   * highlight the user's previous method (`"email-password"`,
   * `"magic-link"`, `"sso"`, ...). Pass `true` for a 30-day cookie or an
   * object to tune the lifetime (`{ maxAge: "7 days" }`; a number is
   * milliseconds). Pair with `LastLoginMethodPlugin` to
   * also record the method into `session.attributes.method` server-side.
   */
  readonly lastLoginMethod?: boolean | { readonly maxAge?: Duration.Input };
  /**
   * Issue the raw session token in a `set-auth-token` response header on
   * every session-issuing endpoint (sign-in, sign-up, magic-link verify,
   * OTP verify, OAuth callback, …) in addition to the normal `Set-Cookie`.
   *
   * Whatever the mode, no response body carries the token: every session
   * resource is named by its stored id, the token's digest.
   *
   * - `false` (default): sessions are issued only via httpOnly cookies.
   *   The httpOnly flag prevents client-side JavaScript from reading the
   *   token — the strongest option for browser clients.
   *
   * - `true` / `"always"`: every session-issuing response also carries
   *   `set-auth-token: <raw-token>`. The client **must** store this token
   *   in secure platform storage (iOS Keychain,
   *   Android EncryptedSharedPreferences, OS credential store) and present
   *   it as `Authorization: Bearer <token>` on subsequent requests.
   *   ⚠ The token is exposed outside the httpOnly boundary — suitable for
   *   native mobile/desktop/CLI clients where httpOnly cookies are
   *   unavailable. Do not use for browser clients without understanding the
   *   XSS exposure.
   *
   * - `"opt-in"`: same as `"always"`, but only when the incoming request
   *   includes an `x-use-bearer: 1` header. A single server can serve both
   *   browser (cookie) and native (bearer) clients without a separate
   *   deployment.
   *
   * CSRF note: bearer-token clients that omit the `Origin` or `Referer`
   * header bypass the CSRF origin check and are implicitly allowed. This is
   * safe because bearer tokens are not vulnerable to CSRF — a cross-site
   * request cannot attach a custom `Authorization` header.
   *
   * CORS note: if you serve browser-based native clients (e.g. Electron or
   * Capacitor) across origins, add `Access-Control-Expose-Headers:
   * set-auth-token` in your CORS middleware so JavaScript can read the
   * header from cross-origin responses.
   */
  readonly bearerMode?: boolean | "always" | "opt-in";
  /**
   * The header names `GET /api-keys/current` reads a machine API key from, the
   * first non-empty one winning. Default `["x-api-key"]`. A key is never read
   * from the URL or the query. This is `SessionResolution.CredentialConfig`'s
   * `apiKeyHeaders`: pass the same value to `RemoteSession.make`'s
   * `credentials` so the edge and the auth service agree on where the key is.
   */
  readonly apiKeyHeaders?: ReadonlyArray<string>;
}

/** Multiple concurrent accounts per client (device-scoped session list). */
export interface MultiSessionConfig {
  /** Maximum concurrent sessions retained per device. Default 5. */
  readonly maximumSessions?: number;
}

/**
 * A {@link CookieConfig} with every default applied, as the handlers use it.
 *
 * @internal
 */
export interface ResolvedCookieConfig {
  readonly name: string;
  readonly secure: boolean;
  readonly path: string;
  readonly cache: Option.Option<ResolvedSessionCache>;
  /** The device session list's cap, `None` without multi-session. */
  readonly multiSession: Option.Option<{ readonly maximumSessions: number }>;
  /** The last-login-method hint's lifetime, `None` when the hint is off. */
  readonly lastLoginMethod: Option.Option<{ readonly maxAge: number }>;
  readonly bearerMode: "always" | "opt-in" | false;
  readonly apiKeyHeaders?: ReadonlyArray<string>;
}

/**
 * Apply the defaults to a {@link CookieConfig} (and the multi-session settings).
 *
 * @internal
 */
export const resolveCookieConfig = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
): ResolvedCookieConfig => {
  // Name/path/secure derivation lives in `SessionCookies` so an app edge can
  // run the SAME derivation to learn which cookie to look for, without
  // restating the `__Host-` rule. There is deliberately only one copy.
  const naming = SessionCookies.resolveNaming(config);
  const bm = config?.bearerMode;
  return {
    name: naming.name,
    secure: naming.secure,
    path: naming.path,
    cache: resolveSessionCache(config?.cache),
    multiSession:
      multiSession === undefined
        ? Option.none()
        : Option.some({ maximumSessions: multiSession.maximumSessions ?? 5 }),
    lastLoginMethod:
      config?.lastLoginMethod === undefined || config.lastLoginMethod === false
        ? Option.none()
        : Option.some({
            maxAge: lifetimeOrThrow(
              "CookieConfig.lastLoginMethod.maxAge",
              "30 days",
              config.lastLoginMethod === true ? undefined : config.lastLoginMethod.maxAge,
            ),
          }),
    bearerMode: bm === true || bm === "always" ? "always" : bm === "opt-in" ? "opt-in" : false,
    ...(config?.apiKeyHeaders !== undefined && { apiKeyHeaders: config.apiKeyHeaders }),
  };
};

/**
 * The resolved cookie settings every group layer and cookie writer shares.
 * `groupLayers` and `Http.make` provide it; an app that mounts a group layer
 * by hand provides `HttpCookieConfig.layer(cookie, multiSession)` once, with
 * the settings it gives its session middleware.
 *
 * @since 0.21.0
 * @category services
 */
export class HttpCookieConfig extends Context.Service<HttpCookieConfig, ResolvedCookieConfig>()(
  "@effect-auth/http/HttpCookieConfig",
) {
  static readonly layer = (
    config?: CookieConfig,
    multiSession?: MultiSessionConfig,
  ): Layer.Layer<HttpCookieConfig> =>
    Layer.succeed(HttpCookieConfig, resolveCookieConfig(config, multiSession));
}

/** Name of the non-httpOnly last-login-method hint cookie. */
export const lastMethodCookieName = (cfg: ResolvedCookieConfig): string =>
  `${cfg.name}_last_method`;

/** Options for the last-login-method hint cookie: readable by page scripts. */
export const lastMethodCookieOptions = (cfg: ResolvedCookieConfig, maxAge: number) =>
  ({
    httpOnly: false,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    maxAge: Math.floor(maxAge / 1000),
  }) as const;

/** Name of the device session-list cookie. */
export const multiCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_multi`;

/** The cookies that carry a session: the CSRF gate refuses them without an origin signal. */
export const sessionCookieNames = (cfg: ResolvedCookieConfig): ReadonlyArray<string> => [
  cfg.name,
  multiCookieName(cfg),
];

/**
 * Parse the device session-id list from the request: its distinct ids, at
 * most `maximumSessions` of them (the newest, which the writer appends last),
 * so a forged cookie cannot make one request validate more.
 */
export const readDeviceSessionIds = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): string[] => {
  const raw = request.cookies[multiCookieName(cfg)];
  if (Option.isNone(cfg.multiSession) || raw === undefined || raw === "") return [];
  // "." separates ids: safe inside a cookie value (session ids are hex /
  // base64url) and, unlike ",", it doesn't confuse Set-Cookie parsing.
  return Array.takeRight(
    Array.dedupe(raw.split(".").filter(String.isNonEmpty)),
    cfg.multiSession.value.maximumSessions,
  );
};

/**
 * Name of the companion session-data cache cookie (`<name>_data`).
 *
 * @internal
 */
export const dataCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_data`;

export const dataCookieOptions = (cfg: ResolvedCookieConfig, cache: ResolvedSessionCache) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    maxAge: Math.floor(cache.maxAge / 1000),
  }) as const;

export const sessionCookieOptions = (cfg: ResolvedCookieConfig, expiresAt: DateTime.Utc) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    expires: DateTime.toDateUtc(expiresAt),
  }) as const;

/** Options for a browser-session cookie (cleared on browser close, no Max-Age/Expires). */
export const sessionOnlyCookieOptions = (cfg: ResolvedCookieConfig) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
  }) as const;

/**
 * Name of the cookie that stands for the browser's state at the OIDC provider
 * (Session Management §3.2, `<name>_browser_state`).
 */
export const browserStateCookieName = (cfg: ResolvedCookieConfig): string =>
  `${cfg.name}_browser_state`;

/**
 * Options for the browser-state cookie: the `check_session_iframe`'s script
 * reads it, inside another site's page, so it is neither `HttpOnly` nor
 * `SameSite`. It proves nothing; its value only changes when the session does.
 */
export const browserStateCookieOptions = (cfg: ResolvedCookieConfig) =>
  ({
    httpOnly: false,
    sameSite: "none",
    secure: true,
    path: cfg.path,
    maxAge: 365 * 24 * 60 * 60,
  }) as const;

/** The channels whose one-time codes can be bound to their requester. */
type OtpAttemptChannel = "email" | "phone";

/**
 * The cookie holding the attempt id a bound one-time code redeems beside
 * (`EmailOtpConfig.requesterBinding`, `PhoneOtpConfig.requesterBinding`):
 * one per channel, so an email code and an SMS code in flight keep theirs.
 */
const otpAttemptCookieName = (cfg: ResolvedCookieConfig, channel: OtpAttemptChannel): string =>
  `${cfg.name}_otp_${channel}`;

/**
 * Keep a bound code's attempt id in its `HttpOnly` cookie, for the browser
 * session: the attempt id alone redeems nothing, so it needs no expiry of its
 * own, and the code's record expires it.
 */
export const setOtpAttemptCookie = (
  cfg: ResolvedCookieConfig,
  channel: OtpAttemptChannel,
  attemptId: Option.Option<string>,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Option.match(attemptId, {
    onNone: () => Effect.void,
    onSome: (id) =>
      setResponseCookie(otpAttemptCookieName(cfg, channel), id, {
        httpOnly: true,
        sameSite: "lax",
        secure: cfg.secure,
        path: cfg.path,
      }),
  });

/** The attempt id the request carries for `channel`'s code, if any. */
export const readOtpAttempt = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  channel: OtpAttemptChannel,
): { readonly attemptId?: string } => {
  const value = request.cookies[otpAttemptCookieName(cfg, channel)];
  return value === undefined || value === "" ? {} : { attemptId: value };
};

export const clearCookieOptions = (cfg: ResolvedCookieConfig) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    maxAge: 0,
  }) as const;

/**
 * Read the raw session token from a request's `Authorization: Bearer` (or `Token`, or `DPoP`) header or session cookie.
 *
 * @internal
 */
export const sessionIdFromRequest = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Option.Option<string> => {
  const auth = request.headers["authorization"];
  if (auth) {
    const [scheme, value] = auth.split(" ");
    if ((scheme === "Token" || scheme === "Bearer" || scheme === "DPoP") && value) {
      return Option.some(value);
    }
  }
  return Option.fromUndefinedOr(request.cookies[cfg.name]);
};

/**
 * Set a cookie on the response a JSON:API handler is about to send, so the
 * handler can still answer with its typed document. The response is marked
 * `no-store` with it, so a shared cache never replays the cookie.
 */
export const setResponseCookie = (
  name: string,
  value: string,
  options: Parameters<typeof HttpServerResponse.setCookie>[3],
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((_request, response) =>
    HttpServerResponse.setCookie(response, name, value, options).pipe(
      Effect.map(withNoStore),
      Effect.orDie,
    ),
  );

/**
 * Clear the signed session-data cookie on the response: after an email change
 * or a deletion, a cached snapshot would describe a user who no longer exists
 * as it says.
 */
export const clearDataCookie = (cfg: ResolvedCookieConfig) =>
  Option.isNone(cfg.cache)
    ? Effect.void
    : setResponseCookie(dataCookieName(cfg), "", clearCookieOptions(cfg));

/** Set `name: value` on whatever response the handler ends up sending, error or not. */
export const setResponseHeader = (
  name: string,
  value: string,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((_request, response) =>
    Effect.succeed(HttpServerResponse.setHeader(response, name, value)),
  );

/** The bound cookie a device-bound session needs beside the session cookie. */
export const boundCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_dbsc`;
