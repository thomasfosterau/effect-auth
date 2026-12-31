/**
 * Core types for the Effect Auth library.
 *
 * The central domain records (`User`, `Session`, `SessionWithUser`) are
 * defined as `Schema` structs so a single definition provides the TypeScript
 * type, runtime validation, and JSON serialization used by stores and the
 * HTTP protocol layer. Configuration shapes remain plain interfaces.
 */
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import type * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import type * as Errors from "./Errors.ts";

/**
 * Any JSON value: `null`, a number, a boolean, a string, a readonly array of
 * JSON values or a {@link JsonObject}. The value type of every attribute,
 * metadata and claims bag the library stores or sends, since each one is
 * persisted and transmitted as JSON. Effect's `Schema.Json`, so the same
 * name validates one.
 */
export const Json: Schema.Codec<Json> = Schema.Json;
export type Json = null | number | boolean | string | ReadonlyArray<Json> | JsonObject;

/**
 * A readonly string-keyed record of {@link Json} values: an attribute,
 * metadata or claims bag. Effect's `Schema.JsonObject`. `Date`s, `undefined`
 * values, class instances and functions are not JSON; convert them first
 * (an ISO string or epoch milliseconds for a `Date`, an omitted key for
 * `undefined`).
 */
export const JsonObject: Schema.Codec<JsonObject> = Schema.JsonObject;
// A type literal rather than `Schema.JsonObject` itself: that interface shares
// its name with a value, which type-aware lint reads as a class instance.
export type JsonObject = { readonly [key: string]: Json };

/**
 * Arbitrary attribute bag for custom fields on users and sessions.
 * Core fields (email, name, ...) are first-class; anything app-specific
 * lives here, as JSON ({@link JsonObject}).
 */
export const Attributes = JsonObject;
export type Attributes = JsonObject;

/**
 * Represents a user in the authentication system.
 *
 * The `User` record is **surrogate-keyed**: it carries no natural key. Login
 * handles (email, username, phone) are first-class `Identifier` records (see
 * `Identifier.ts`) with global uniqueness on `(type, value)` — a user may
 * hold several, or none at all (passkey-only, anonymous, agent users).
 * Optional profile fields (`name`, `image`) and `createdAt`/`updatedAt`
 * timestamps are first-class; app-specific fields go in `attributes`.
 */
export const User = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.String),
  image: Schema.optional(Schema.String),
  createdAt: Schema.DateTimeUtc,
  updatedAt: Schema.DateTimeUtc,
  attributes: Attributes,
});
export type User = typeof User.Type;

/**
 * Represents an active session. Its `id` is the stored id: the SHA-256 digest
 * of the session token (`hashToken`), never the token itself, so a session
 * record is safe to log, serialize into a page or send to a browser. The raw
 * token exists only in the {@link IssuedSession} a sign-in returns, and in
 * the credential the client presents.
 */
export const Session = Schema.Struct({
  id: Schema.String,
  userId: Schema.String,
  expiresAt: Schema.DateTimeUtc,
  createdAt: Schema.DateTimeUtc,
  lastActivityAt: Schema.DateTimeUtc,
  attributes: Attributes,
});
export type Session = typeof Session.Type;

/**
 * Whether a session is an admin impersonation, one
 * `AdminService.impersonateUser` issued: it carries
 * `attributes.impersonatedBy`. The user did not earn it, so
 * `AccountLockoutPlugin` leaves the user's lockout standing when one is
 * issued.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { isImpersonationSession } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * const session = {
 *   id: "digest",
 *   userId: "u-1",
 *   expiresAt: DateTime.nowUnsafe(),
 *   createdAt: DateTime.nowUnsafe(),
 *   lastActivityAt: DateTime.nowUnsafe(),
 *   attributes: { impersonatedBy: "admin-1" },
 * }
 * assert.equal(isImpersonationSession(session), true)
 * assert.equal(isImpersonationSession({ ...session, attributes: {} }), false)
 * ```
 */
export const isImpersonationSession = (session: Session): boolean =>
  Predicate.isString(session.attributes["impersonatedBy"]);

/**
 * The session attribute recording how the session was issued: `"machine"`
 * for a session a device or other non-interactive grant issued. Absent means
 * `"interactive"`, which every sign-in issues. Written once by the issuing
 * flow; `SessionService.setSessionAttributes` never changes it.
 */
export const CREDENTIAL_CLASS_ATTRIBUTE = "credentialClass";

/**
 * The session attribute recording where the session was issued from: the
 * browser and OS family, a keyed digest of the coarse network and the
 * country, each when known (`ClientContext`). Never a raw address or a full
 * user agent.
 */
export const CLIENT_CONTEXT_ATTRIBUTE = "clientContext";

/**
 * The session attribute recording when its holder last proved who they are,
 * in epoch milliseconds: written by `ReauthenticationService.reauthenticate`.
 * Absent means the session's creation, a sign-in (`Reauthentication`).
 */
export const AUTHENTICATED_AT_ATTRIBUTE = "authenticatedAt";

/**
 * The session attribute listing how its holder last proved who they are
 * (`Reauthentication.AuthenticationMethod`s), written by the sign-in that
 * issued it and by each re-authentication.
 */
export const AUTHENTICATION_METHODS_ATTRIBUTE = "authenticationMethods";

/** The session attribute a device grant's client and scopes are recorded under. */
export const DEVICE_GRANT_ATTRIBUTE = "deviceGrant";

/**
 * The session attribute holding the public JWK a device-bound session's
 * credential is bound to (Device Bound Session Credentials).
 */
export const DEVICE_BOUND_KEY_ATTRIBUTE = "deviceBoundKey";

/** The session attribute naming the administrator an impersonation acts for. */
export const IMPERSONATED_BY_ATTRIBUTE = "impersonatedBy";

/** The session attribute holding an impersonation's hard deadline (epoch ms). */
export const IMPERSONATION_EXPIRES_AT_ATTRIBUTE = "impersonationExpiresAt";

/**
 * The session attribute holding the stored id of the administrator's own
 * session an impersonation was started from. The impersonation ends with it.
 */
export const IMPERSONATOR_SESSION_ATTRIBUTE = "impersonatorSessionId";

/**
 * The session attribute holding the RFC 7638 SHA-256 thumbprint (base64url)
 * of the key the session is bound to (RFC 9449 DPoP). `SessionService`
 * stamps it when the issuing request carried a DPoP proof
 * (`SessionBinding.PresentedDpopKey`), and then validates the session only
 * for a request whose proof is by that key.
 */
export const DPOP_JKT_ATTRIBUTE = "dpopJkt";

/**
 * The session attributes fixed when the session is issued, which
 * `SessionService.setSessionAttributes` keeps whatever it is given: the
 * credential class, the device grant, the impersonation marks, the last
 * proof of identity (`Reauthentication`), where it was issued from
 * (`ClientContext`) and the DPoP key binding.
 */
export const SESSION_ISSUANCE_ATTRIBUTES: ReadonlyArray<string> = [
  AUTHENTICATED_AT_ATTRIBUTE,
  AUTHENTICATION_METHODS_ATTRIBUTE,
  CLIENT_CONTEXT_ATTRIBUTE,
  CREDENTIAL_CLASS_ATTRIBUTE,
  DEVICE_BOUND_KEY_ATTRIBUTE,
  DEVICE_GRANT_ATTRIBUTE,
  DPOP_JKT_ATTRIBUTE,
  IMPERSONATED_BY_ATTRIBUTE,
  IMPERSONATION_EXPIRES_AT_ATTRIBUTE,
  IMPERSONATOR_SESSION_ATTRIBUTE,
];

/**
 * The credential class a session was issued with: `"machine"` when its
 * issuing flow recorded it (the device grant), else `"interactive"`. It
 * comes from the session, never from how a request carried the token: a
 * browser session's token sent as `Authorization: Bearer` stays interactive,
 * and a machine-issued session never becomes interactive.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { sessionCredentialClass } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * const session = {
 *   id: "digest",
 *   userId: "u-1",
 *   expiresAt: DateTime.nowUnsafe(),
 *   createdAt: DateTime.nowUnsafe(),
 *   lastActivityAt: DateTime.nowUnsafe(),
 *   attributes: {},
 * }
 * assert.equal(sessionCredentialClass(session), "interactive")
 * assert.equal(
 *   sessionCredentialClass({ ...session, attributes: { credentialClass: "machine" } }),
 *   "machine",
 * )
 * ```
 */
export const sessionCredentialClass = (session: Session): "interactive" | "machine" =>
  session.attributes[CREDENTIAL_CLASS_ATTRIBUTE] === "machine" ? "machine" : "interactive";

/**
 * When and how a session's holder last proved who they are.
 *
 * @since 0.13.0
 * @category models
 */
export interface SessionAuthentication {
  /** The last proof (epoch milliseconds); the session's creation when it records none. */
  readonly at: number;
  /** The methods of that proof; empty when the session records none. */
  readonly methods: ReadonlyArray<string>;
}

/**
 * The session's last proof of identity: {@link AUTHENTICATED_AT_ATTRIBUTE}
 * (epoch milliseconds), else its creation (a session from before the
 * attribute existed was issued by a sign-in), and
 * {@link AUTHENTICATION_METHODS_ATTRIBUTE}.
 *
 * @since 0.13.0
 * @category getters
 */
export const sessionAuthentication = (session: Session): SessionAuthentication => {
  const at = session.attributes[AUTHENTICATED_AT_ATTRIBUTE];
  const methods = session.attributes[AUTHENTICATION_METHODS_ATTRIBUTE];
  return {
    at:
      Predicate.isNumber(at) && Number.isFinite(at)
        ? at
        : DateTime.toEpochMillis(session.createdAt),
    methods: Array.isArray(methods) ? methods.filter(Predicate.isString) : [],
  };
};

/**
 * {@link sessionAuthentication} when the proof is the holder's own, else
 * `None`: a machine session (a device grant's) and an impersonation were not
 * earned by the account holder in front of this device, so they carry no
 * proof a policy may read.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Option } from "effect"
 * import { holderAuthentication } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * const at = DateTime.makeUnsafe(0)
 * const session = {
 *   id: "digest",
 *   userId: "u-1",
 *   expiresAt: at,
 *   createdAt: at,
 *   lastActivityAt: at,
 *   attributes: { authenticationMethods: ["passkey"] },
 * }
 * assert.deepEqual(holderAuthentication(session), Option.some({ at: 0, methods: ["passkey"] }))
 * assert.equal(
 *   Option.isNone(holderAuthentication({ ...session, attributes: { impersonatedBy: "admin-1" } })),
 *   true,
 * )
 * ```
 *
 * @since 0.13.0
 * @category getters
 */
export const holderAuthentication = (session: Session): Option.Option<SessionAuthentication> =>
  sessionCredentialClass(session) === "interactive" && !isImpersonationSession(session)
    ? Option.some(sessionAuthentication(session))
    : Option.none();

/**
 * Represents a session with its associated user.
 */
export const SessionWithUser = Schema.Struct({
  session: Session,
  user: User,
});
export type SessionWithUser = typeof SessionWithUser.Type;

/**
 * What `SessionService.validateSession` answers: the session and its user and,
 * when the backend replaced the credential while reading it, the replacement
 * in `reissued` (a session service over a sealed cookie whose access token it
 * refreshed). The core's own service never reissues. The HTTP tier writes
 * `reissued.token` where the presented token came from (the session cookie,
 * the multi-session list, the `set-auth-token` header) and never into a body;
 * a caller outside it that reads `reissued` must hand the new token to the
 * client, or the next request presents one the backend already spent.
 */
export type ValidatedSession = SessionWithUser & {
  readonly reissued?: IssuedSession | undefined;
};

/**
 * A session just issued: the stored record (its `id` the digest the store keys
 * it by) and the raw bearer `token` the client presents. `SessionService`'s
 * `createSession` returns it, and every sign-in result carries both fields.
 * The token is a credential: the HTTP tier puts it only in the httpOnly
 * session cookie and, in bearer mode, the `set-auth-token` header, never in a
 * response body.
 */
export const IssuedSession = Schema.Struct({
  session: Session,
  token: Schema.String,
});
export type IssuedSession = typeof IssuedSession.Type;

/**
 * Configuration for session management.
 *
 * ### Dual-role field semantics
 *
 * The two core periods each serve a dual purpose — mirroring the Lucia v3
 * session model:
 *
 * | Field          | Role 1 — initial state      | Role 2 — ongoing renewal         |
 * |----------------|-----------------------------|----------------------------------|
 * | `activePeriod` | Caps the initial `expiresAt` (`min(now + idlePeriod, now + activePeriod)`) | **Absolute max lifetime** — sessions are rejected once `now − createdAt > activePeriod`, regardless of recent activity. |
 * | `idlePeriod`   | Idle timeout — sessions are rejected when `now − lastActivityAt > idlePeriod` | **Renewal window** — on each valid request, `expiresAt` is extended to `min(now + idlePeriod, createdAt + activePeriod)`. |
 *
 * **Worked example** (`activePeriod = 30 d`, `idlePeriod = 14 d`):
 * - Day 0: session created, `expiresAt = Day 14`.
 * - Day 1: user is active → `expiresAt` extended to `Day 15`.
 * - Day 29 (last activity): `expiresAt` capped to `Day 30` (absolute max).
 * - Day 31: session rejected by `activePeriod` check even if the user visits daily.
 * - No activity for 14 d: session rejected by `idlePeriod` (idle timeout) first.
 *
 * ### Write-throttle (`updateAge`)
 *
 * `validateSession` checks expiry and the idle timeout on every call, but
 * writes the refreshed `expiresAt` and `lastActivityAt` to the store at most
 * once per `updateAge` window. The default is half the idle period, capped
 * at one day: with `idlePeriod = 14 d` an active session is written once a
 * day, with `idlePeriod = 1 h` once every 30 minutes.
 *
 * Because the stored `lastActivityAt` lags by up to `updateAge`, the idle
 * timeout counts from the last *write*: a session can be refused after
 * `idlePeriod − updateAge` of real inactivity, never later than `idlePeriod`.
 * An app that shows "last active" sees it move once per window.
 *
 * Set `updateAge: 0` to write on every request.
 */
export interface SessionConfig {
  readonly sessionExpiresIn: {
    /**
     * The **absolute maximum lifetime** (and the cap on the initial
     * `expiresAt`, which is `now + idlePeriod` when that is sooner) — sessions whose `now − createdAt > activePeriod` are always
     * rejected. A number is milliseconds.
     */
    readonly activePeriod: Duration.Input;
    /**
     * Idle timeout — sessions whose `now − lastActivityAt > idlePeriod` are
     * rejected. Also the **renewal window**: on each valid request `expiresAt`
     * is extended by `idlePeriod` (capped at `createdAt + activePeriod`). A
     * number is milliseconds.
     */
    readonly idlePeriod: Duration.Input;
    /**
     * Minimum age of a session's `lastActivityAt` before
     * `validateSession` writes a refreshed record to the store. When the
     * session was updated more recently than `updateAge` ago, the store write
     * is skipped (saving one DB write per request for active users).
     *
     * Expiry and idle-timeout checks still run on every call — only the
     * refresh *write* is throttled.
     *
     * Must be shorter than `idlePeriod`; the layer refuses one that is not.
     * Default `min(idlePeriod / 2, 1 day)`. `0` writes on every request.
     */
    readonly updateAge?: Duration.Input;
  };
  /**
   * Cap each user's concurrent sessions (SP 800-53 AC-10). Unset (the
   * default), a user may hold any number. Set, the `SessionStore` must
   * implement `createWithinLimit`, or the layer dies.
   */
  readonly maxSessionsPerUser?: SessionLimitConfig;
}

/**
 * {@link SessionConfig.maxSessionsPerUser}: how many sessions of one kind a
 * user may hold at once, and what a sign-in past it does.
 *
 * Sessions fall into three pools: interactive (every sign-in), machine (a
 * device grant's) and impersonation (an administrator's). The interactive
 * pool is always capped; the other two are exempt unless set to `"capped"`,
 * when each is capped at `max` on its own.
 */
export interface SessionLimitConfig {
  /** The most live sessions a user may hold in a capped pool; a positive integer. */
  readonly max: number;
  /**
   * `"evictOldest"` (the default) signs out the user's oldest sessions in the
   * pool to make room, firing `afterSessionEvicted` for each; `"refuse"` fails
   * the sign-in with `SessionLimitError` and changes nothing.
   */
  readonly policy?: "evictOldest" | "refuse";
  /** Device-grant sessions: `"exempt"` (the default) or `"capped"`. */
  readonly machine?: "exempt" | "capped";
  /** Impersonation sessions: `"exempt"` (the default) or `"capped"`. */
  readonly impersonation?: "exempt" | "capped";
}

/**
 * Represents credentials for authentication
 */
export interface Credentials {
  readonly userId: string;
  readonly password: string;
}

/**
 * Represents a hashed password with salt
 */
export interface HashedPassword {
  readonly hash: string;
  readonly algorithm: string;
}

/**
 * Permission check result
 */
export interface Permission {
  readonly resource: string;
  readonly action: string;
  readonly granted: boolean;
}

/**
 * The wrong codes counted against one (address, purpose) pair of a one-time
 * code flow (email OTP, phone OTP): the failure budget that survives resends.
 * A store keeps it apart from the code's record, so replacing,
 * expiring or deleting the code leaves it as it was; only a successful
 * verification clears it.
 */
export interface OtpFailures {
  /** Wrong codes since the last successful verification. */
  readonly count: number;
  /** When the latest one was counted, in epoch milliseconds. */
  readonly lastFailureAt: DateTime.Utc;
}

/**
 * The failure-budget methods of `EmailOtpStore` and `PhoneOtpStore`,
 * over the store's purposes `P`: `getFailures` reads a pair's
 * {@link OtpFailures} (`Option.none()` when it has none), `recordFailure` counts one
 * wrong code at `at` and returns the budget after it, and
 * `clearFailures` forgets it.
 */
export interface OtpFailureBudget<P> {
  readonly getFailures: (
    address: string,
    purpose: P,
  ) => Effect.Effect<Option.Option<OtpFailures>, Errors.AuthError>;
  readonly recordFailure: (
    address: string,
    purpose: P,
    at: DateTime.Utc,
  ) => Effect.Effect<OtpFailures, Errors.AuthError>;
  readonly clearFailures: (address: string, purpose: P) => Effect.Effect<void, Errors.AuthError>;
}

/**
 * @deprecated Ignored since sends stopped backing off: wrong one-time codes
 * draw from the `Hooks` base's per-address token bucket instead
 * (`AuthenticationThrottleConfig.oneTimeCode`).
 *
 * How a one-time code flow (`EmailOtpConfig.backoff`, `PhoneOtpConfig.backoff`)
 * delayed sends to an (address, purpose) pair that kept receiving wrong codes.
 * Once the pair's wrong codes reach `freeFailures`, a send is refused
 * with `ResendTooSoonError` until `baseDelay * 2 ** (count - freeFailures)`,
 * capped at `maxDelay`, has passed since the latest wrong code. A successful
 * verification resets the count. There is no lockout: a send succeeds again
 * once the delay has passed, so an attacker can slow the owner down but never
 * lock them out.
 */
export interface OtpBackoffConfig {
  /** Wrong codes allowed before sends are delayed. Default `5`. */
  readonly freeFailures?: number;
  /** The first delay, doubled for each further wrong code. Default `"1 minute"`. */
  readonly baseDelay?: Duration.Input;
  /** The longest delay. Default `"1 day"`. */
  readonly maxDelay?: Duration.Input;
}

/**
 * The per-recipient send cap: at most `max` messages to one address or
 * phone number for one purpose within `window`, counted through the
 * `RateLimitStore`. A send past it fails with `RateLimitError` (`429` over
 * HTTP). It counts every request that reaches it, whether or not the address
 * has an account, so a capped request reveals nothing about which addresses
 * are registered. The services that take it (`recipientSendLimit`) default to
 * 5 sends per hour; `false` turns it off.
 */
export interface RecipientSendLimit {
  /** The sends one recipient may get for one purpose in a window. */
  readonly max: number;
  /** The window from the first send counted in it (a number is milliseconds). */
  readonly window: Duration.Input;
}
