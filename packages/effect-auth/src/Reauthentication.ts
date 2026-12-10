/**
 * Step-up: how and when a session last proved who holds it, and the guard
 * that sends a stale one back to prove it again before a sensitive change
 * (ADR-0027). A session records the proof under two issuance attributes,
 * which `SessionService.setSessionAttributes` never changes; only a sign-in
 * and `ReauthenticationService.reauthenticate` write them.
 *
 * @since 0.13.0
 * @module reauthentication
 */
import * as Arr from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Errors from "./Errors.ts";
import { sessionInContext } from "./SessionContext.ts";
import type * as Types from "./Types.ts";
import {
  AUTHENTICATED_AT_ATTRIBUTE,
  AUTHENTICATION_METHODS_ATTRIBUTE,
  isImpersonationSession,
  sessionCredentialClass,
} from "./Types.ts";
import type { SignInMethod } from "./email/EmailPassword.ts";

export { AUTHENTICATED_AT_ATTRIBUTE, AUTHENTICATION_METHODS_ATTRIBUTE };

/**
 * A way a session's holder proved who they are, as a session records it
 * (an `amr`-style list). A password sign-in, by email or by username, and a
 * password re-authentication are all `"password"`; a second factor is one of
 * {@link SECOND_FACTOR_METHODS}.
 *
 * @since 0.13.0
 * @category models
 */
export type ProofMethod =
  | Exclude<SignInMethod, "email-password" | "username">
  | "password"
  | "totp"
  | "backup-code"
  | "otp-second-factor";

/**
 * The {@link ProofMethod}s that are a second factor.
 *
 * @since 0.13.0
 * @category constants
 */
export const SECOND_FACTOR_METHODS: ReadonlyArray<ProofMethod> = [
  "totp",
  "backup-code",
  "otp-second-factor",
];

/**
 * The {@link ProofMethod} a sign-in with `method` records.
 *
 * @since 0.13.0
 * @category constructors
 */
export const authenticationMethodOf = (method: SignInMethod): ProofMethod =>
  method === "email-password" || method === "username" ? "password" : method;

/**
 * When and how a session's holder last proved who they are.
 *
 * @since 0.13.0
 * @category models
 */
export interface Authentication {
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
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Reauthentication } from "@thomasfosterau/effect-auth"
 *
 * const now = new Date(1_000)
 * const session = {
 *   id: "digest",
 *   userId: "u-1",
 *   expiresAt: now,
 *   createdAt: new Date(0),
 *   lastActivityAt: now,
 *   attributes: { authenticatedAt: 500, authenticationMethods: ["password"] },
 * }
 * const proof = Reauthentication.authenticationOf(session)
 * assert.equal(proof.at, 500)
 * assert.deepEqual(proof.methods, ["password"])
 * ```
 *
 * @since 0.13.0
 * @category getters
 */
export const authenticationOf = (session: Types.Session): Authentication => {
  const at = session.attributes[AUTHENTICATED_AT_ATTRIBUTE];
  const methods = session.attributes[AUTHENTICATION_METHODS_ATTRIBUTE];
  return {
    at: P.isNumber(at) && Number.isFinite(at) ? at : session.createdAt.getTime(),
    methods: Arr.isArray(methods) ? methods.filter(P.isString) : [],
  };
};

/**
 * The attributes a session issued by a proof with `methods` carries:
 * `attributes` with {@link AUTHENTICATION_METHODS_ATTRIBUTE} set, and
 * {@link AUTHENTICATED_AT_ATTRIBUTE} when `at` is given (a sign-in leaves it
 * out: the session's creation is the time).
 *
 * @since 0.13.0
 * @category constructors
 */
export const stampAuthentication = (
  attributes: Types.Attributes,
  methods: ReadonlyArray<ProofMethod>,
  at?: number,
): Types.Attributes => ({
  ...attributes,
  [AUTHENTICATION_METHODS_ATTRIBUTE]: Arr.dedupe(methods),
  ...(at !== undefined && { [AUTHENTICATED_AT_ATTRIBUTE]: at }),
});

/**
 * How recent a session's proof must be, and what it must include.
 *
 * @since 0.13.0
 * @category models
 */
export interface RecentOptions {
  /** Milliseconds since the last proof. Default {@link ReauthenticationMaxAge}. */
  readonly maxAge?: number;
  /** Require a second factor ({@link SECOND_FACTOR_METHODS}) among the methods. */
  readonly secondFactor?: boolean;
  /**
   * Require one of these methods among the proof's, for a change that wants
   * a bound authenticator (`["password", "passkey"]`) rather than a code
   * sent to an inbox.
   */
  readonly methods?: ReadonlyArray<ProofMethod>;
}

/**
 * The default for how recent a proof must be: five minutes. Provide another
 * value to change it for every guard in its scope.
 *
 * @since 0.13.0
 * @category services
 */
export const ReauthenticationMaxAge: Context.Reference<number> = Context.Reference<number>(
  "@effect-auth/Reauthentication/MaxAge",
  { defaultValue: () => 5 * 60 * 1000 },
);

/**
 * Whether `session`'s last proof satisfies `options` at `now`. A machine
 * session (a device grant's) and an impersonation never do: neither was
 * earned by the account holder in front of this device.
 *
 * @since 0.13.0
 * @category predicates
 */
export const isRecent = (
  session: Types.Session,
  now: number,
  options: RecentOptions & { readonly maxAge: number },
): boolean => {
  if (sessionCredentialClass(session) !== "interactive") return false;
  if (isImpersonationSession(session)) return false;
  const { at, methods } = authenticationOf(session);
  if (now - at > options.maxAge) return false;
  const proved = (wanted: ReadonlyArray<string>) => methods.some((m) => wanted.includes(m));
  if (options.secondFactor === true && !proved(SECOND_FACTOR_METHODS)) return false;
  return options.methods === undefined || proved(options.methods);
};

/**
 * Fail with `ReauthenticationRequiredError` (`REAUTHENTICATION_REQUIRED`,
 * `403` over HTTP) unless `session` proved its holder recently enough.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Exit } from "effect"
 * import { Reauthentication } from "@thomasfosterau/effect-auth"
 *
 * const old = new Date(0)
 * const session = {
 *   id: "digest",
 *   userId: "u-1",
 *   expiresAt: old,
 *   createdAt: old,
 *   lastActivityAt: old,
 *   attributes: {},
 * }
 * const exit = await Effect.runPromiseExit(Reauthentication.requireRecent(session))
 * assert.equal(Exit.isFailure(exit), true)
 * ```
 *
 * @since 0.13.0
 * @category guards
 */
export const requireRecent = (
  session: Types.Session,
  options?: RecentOptions,
  message = "Confirm it's you to continue",
): Effect.Effect<void, Errors.ReauthenticationRequiredError> =>
  Effect.gen(function* () {
    const maxAge = options?.maxAge ?? (yield* ReauthenticationMaxAge);
    const now = yield* Clock.currentTimeMillis;
    if (!isRecent(session, now, { ...options, maxAge })) {
      return yield* new Errors.ReauthenticationRequiredError({ message });
    }
    return yield* Effect.void;
  });

/**
 * {@link requireRecent} on the interactive session in context
 * (`CurrentSession`, else `MaybeCurrentSession`). With none (a background job,
 * a server-side call) it succeeds, as `Impersonation.guardCurrentSession`
 * does; a machine session is left to the HTTP tier, which admits one only
 * where its grant's scopes allow. The services that change a credential or
 * the account's identity call it first.
 *
 * @since 0.13.0
 * @category guards
 */
export const guardRecentSession = (
  message?: string,
): Effect.Effect<void, Errors.ReauthenticationRequiredError> =>
  Effect.flatMap(
    sessionInContext,
    Option.match({
      onNone: () => Effect.void,
      onSome: (session) =>
        sessionCredentialClass(session) === "machine"
          ? Effect.void
          : requireRecent(session, undefined, message),
    }),
  );
