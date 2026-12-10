/**
 * General single-use tokens: 32 random bytes, stored as SHA-256 digests,
 * expiring on a TTL and spent by the first {@link OneTimeTokenService.verify}
 * that finds them, expired or not. For confirmation links, invitations and any
 * one-shot secret.
 *
 * @module one-time-token
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest, SecureRandom } from "effect/crypto";
import * as Errors from "./Errors.ts";
import {
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SecondFactorCheck,
  type SessionOrChallenge,
} from "./email/EmailPassword.ts";
import { Hooks, type HookError } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { tokenHasher } from "./TokenHash.ts";
import { SessionService } from "./SessionService.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { lifetime } from "./Lifetime.ts";

// ---------------------------------------------------------------------------
// Store record
// ---------------------------------------------------------------------------

/**
 * A persisted one-time-token record.
 * The `token` field holds the SHA-256 hex digest — the raw token is never
 * stored.
 */
export interface OneTimeTokenRecord {
  readonly token: string;
  readonly subject: string;
  readonly metadata?: Types.JsonObject;
  readonly createdAt: number;
  readonly expiresAt: number;
}

// ---------------------------------------------------------------------------
// Store shape + Context tag
// ---------------------------------------------------------------------------

/**
 * Bring-your-own store for one-time tokens.
 *
 * Provide via `Layer.succeed(OneTimeTokenStore)(impl)`.
 */
export class OneTimeTokenStore extends Context.Service<
  OneTimeTokenStore,
  {
    readonly create: (
      record: OneTimeTokenRecord,
    ) => Effect.Effect<OneTimeTokenRecord, Errors.AuthError>;
    readonly get: (
      token: string,
    ) => Effect.Effect<Option.Option<OneTimeTokenRecord>, Errors.AuthError>;
    /**
     * Atomically take the record for `token`: delete it and return it, or
     * return `None` when there is none. Of two concurrent callers
     * passing the same token, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (
      token: string,
    ) => Effect.Effect<Option.Option<OneTimeTokenRecord>, Errors.AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/OneTimeTokenStore") {}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/** Configuration for {@link OneTimeTokenService}. */
export interface OneTimeTokenConfig {
  /** Default TTL in milliseconds for generated tokens. Defaults to 15 minutes. */
  readonly expiresIn?: number;
}

// ---------------------------------------------------------------------------
// Service types
// ---------------------------------------------------------------------------

/** Per-token options for {@link OneTimeTokenService.generate}. */
export interface OneTimeTokenGenerateOptions {
  /** Per-token TTL override in milliseconds. Falls back to `OneTimeTokenConfig.expiresIn`. */
  readonly expiresIn?: number;
  /** Arbitrary metadata stored alongside the token (e.g. purpose, redirect URL, scopes). */
  readonly metadata?: Types.JsonObject;
}

/** The subject and metadata a verified one-time token was issued for. */
export interface OneTimeTokenVerifyResult {
  readonly subject: string;
  readonly metadata?: Types.JsonObject;
}

// ---------------------------------------------------------------------------
// Service class + Layer
// ---------------------------------------------------------------------------

/**
 * Single-use, expiring tokens bound to a subject (confirmation links, invite tokens, any one-shot secret), stored as SHA-256 digests and consumed by the first `verify` that finds them, even an expired one.
 *
 * Requires `OneTimeTokenStore`.
 */
export class OneTimeTokenService extends Context.Service<
  OneTimeTokenService,
  {
    /**
     * Generate a cryptographically random single-use token for `subject`.
     *
     * Returns the raw (unhashed) token. Deliver it to the end user via email,
     * SMS, URL, QR code, or any out-of-band channel — only its SHA-256 digest
     * is persisted.
     */
    readonly generate: (
      subject: string,
      options?: OneTimeTokenGenerateOptions,
    ) => Effect.Effect<string, Errors.AuthError>;

    /**
     * Verify and consume a raw token. On success returns `{ subject, metadata }`.
     *
     * The token is deleted from the store on the first lookup (single-use
     * guarantee). Anti-enumeration: invalid, already-used, and expired tokens
     * all surface the same `OneTimeTokenError` with a generic message.
     */
    readonly verify: (
      token: string,
    ) => Effect.Effect<OneTimeTokenVerifyResult, Errors.OneTimeTokenError | Errors.AuthError>;
  }
>()("@effect-auth/OneTimeTokenService") {
  /**
   * Construct a Layer providing this service.
   *
   * @param config - Optional configuration (default TTL, etc.)
   */
  static readonly layer = (config?: OneTimeTokenConfig) =>
    Layer.effect(OneTimeTokenService, make(config ?? {})).pipe(Layer.provide(PlatformCrypto.layer));
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

// The second-factor check each service resolved where its layer was built, so
// `redeemOneTimeTokenForSession` honours a gate given to the layer with
// `Layer.provide`, which the calling fiber's context does not carry.
const secondFactorChecks = new WeakMap<typeof OneTimeTokenService.Service, SecondFactorCheck>();

export const make = (
  config: OneTimeTokenConfig,
): Effect.Effect<
  typeof OneTimeTokenService.Service,
  never,
  OneTimeTokenStore | SecureRandom.SecureRandom | Digest.Digest
> =>
  Effect.gen(function* () {
    const defaultExpiresIn = yield* lifetime(
      "OneTimeTokenConfig.expiresIn",
      15 * 60 * 1000,
      config.expiresIn,
    );
    const store = yield* OneTimeTokenStore;
    const hashToken = yield* tokenHasher;
    const crypto = yield* SecureRandom.SecureRandom;

    const checkSecondFactor = yield* resolveSecondFactorCheck;

    const generateRawToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    const service: typeof OneTimeTokenService.Service = {
      generate: Effect.fn("OneTimeTokenService.generate")(
        (subject: string, options?: OneTimeTokenGenerateOptions) =>
          Effect.gen(function* () {
            const rawToken = yield* generateRawToken();
            const expiresIn = yield* lifetime(
              "OneTimeTokenGenerateOptions.expiresIn",
              defaultExpiresIn,
              options?.expiresIn,
            );
            const now = yield* Clock.currentTimeMillis;
            const record: OneTimeTokenRecord = {
              token: yield* hashToken(rawToken),
              subject,
              ...definedKeys({ metadata: options?.metadata }),
              createdAt: now,
              expiresAt: now + expiresIn,
            };
            yield* store.create(record);
            return rawToken;
          }),
      ),

      verify: Effect.fn("OneTimeTokenService.verify")(function* (rawToken: string) {
        if (!rawToken) {
          return yield* new Errors.OneTimeTokenError({ message: "Invalid or expired token" });
        }

        // Spend the token atomically before anything else, the expiry
        // check included, so "found but expired" and "not found" take the
        // same path, and of concurrent redemptions only one gets the record.
        const foundRecord = yield* store.consume(yield* hashToken(rawToken));
        if (Option.isNone(foundRecord)) {
          return yield* new Errors.OneTimeTokenError({ message: "Invalid or expired token" });
        }
        const record = foundRecord.value;

        if ((yield* Clock.currentTimeMillis) > record.expiresAt) {
          return yield* new Errors.OneTimeTokenError({ message: "Invalid or expired token" });
        }

        return {
          subject: record.subject,
          ...definedKeys({ metadata: record.metadata }),
        } satisfies OneTimeTokenVerifyResult;
      }),
    };
    secondFactorChecks.set(service, checkSecondFactor);
    return service;
  });

// ---------------------------------------------------------------------------
// Optional: token → session exchange helper
// ---------------------------------------------------------------------------

/**
 * Verify a one-time token and immediately create a session for its subject.
 *
 * This helper covers the common pattern where the token's `subject` is a user
 * ID and you want to sign the user in after a successful verification (e.g.
 * passwordless sign-in, email-confirmed account activation).
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Option, Result } from "effect"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import {
 *   OneTimeTokenService,
 *   OneTimeTokenStore,
 *   redeemOneTimeTokenForSession,
 *   type OneTimeTokenRecord,
 * } from "@thomasfosterau/effect-auth/OneTimeToken"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import { SessionStore } from "@thomasfosterau/effect-auth/SessionStore"
 * import { UserStore } from "@thomasfosterau/effect-auth/UserStore"
 * import { type Session, type User } from "@thomasfosterau/effect-auth/Types"
 *
 * // In-memory stores. A real app backs these with its database.
 * const tokens = new Map<string, OneTimeTokenRecord>()
 * const sessions = new Map<string, Session>()
 * const users = new Map<string, User>()
 * const stores = Layer.mergeAll(
 *   Layer.succeed(OneTimeTokenStore, {
 *     create: (record) => Effect.sync(() => (tokens.set(record.token, record), record)),
 *     get: (token) => Effect.sync(() => Option.fromUndefinedOr(tokens.get(token))),
 *     // Atomic get-and-delete: one synchronous step here, `DELETE … RETURNING` in SQL.
 *     consume: (token) =>
 *       Effect.sync(() => {
 *         const record = Option.fromUndefinedOr(tokens.get(token))
 *         tokens.delete(token)
 *         return record
 *       }),
 *     delete: (token) => Effect.sync(() => void tokens.delete(token)),
 *   }),
 *   Layer.succeed(SessionStore, {
 *     create: (session) => Effect.sync(() => (sessions.set(session.id, session), session)),
 *     get: (id) => Effect.sync(() => Option.fromUndefinedOr(sessions.get(id))),
 *     update: (session) =>
 *       Effect.sync(() => (sessions.has(session.id) && sessions.set(session.id, session), session)),
 *     touch: (id, touch) =>
 *       Effect.sync(() => {
 *         const session = sessions.get(id)
 *         if (session === undefined || session.expiresAt < touch.lastActivityAt) return Option.none()
 *         const touched = { ...session, ...touch }
 *         sessions.set(id, touched)
 *         return Option.some(touched)
 *       }),
 *     delete: (id) => Effect.sync(() => void sessions.delete(id)),
 *     deleteByUserId: (userId) =>
 *       Effect.sync(() => {
 *         for (const [id, session] of sessions) if (session.userId === userId) sessions.delete(id)
 *       }),
 *     listByUserId: (userId) =>
 *       Effect.sync(() => [...sessions.values()].filter((s) => s.userId === userId)),
 *   }),
 *   Layer.succeed(UserStore, { get: (id) => Effect.sync(() => Option.fromUndefinedOr(users.get(id))) }),
 * )
 * const services = Layer.mergeAll(
 *   OneTimeTokenService.layer(),
 *   SessionService.layer({ sessionExpiresIn: { activePeriod: 7 * 86_400_000, idlePeriod: 86_400_000 } }),
 * ).pipe(Layer.provideMerge(Layer.mergeAll(stores, Hooks.Default)))
 *
 * // Redeem a token from a sign-in link: the session cookie is set on the response.
 * // A user enrolled in a second factor gets `secondFactor` (a challenge) instead.
 * const redeem = (rawToken: string, response: Headers) =>
 *   Effect.gen(function* () {
 *     const { token, subject } = yield* redeemOneTimeTokenForSession(rawToken)
 *     if (token !== undefined) {
 *       response.append("set-cookie", `session=${token}; Path=/; HttpOnly; Secure`)
 *     }
 *     return subject
 *   })
 *
 * const program = Effect.gen(function* () {
 *   const now = new Date()
 *   users.set("u-1", { id: "u-1", name: "Ada", createdAt: now, updatedAt: now, attributes: {} })
 *
 *   // The link emailed to the user carries the raw token; the store keeps only its hash.
 *   const tokenService = yield* OneTimeTokenService
 *   const rawToken = yield* tokenService.generate("u-1")
 *
 *   const response = new Headers()
 *   assert.equal(yield* redeem(rawToken, response), "u-1")
 *   assert.match(response.get("set-cookie") ?? "", /^session=/)
 *
 *   // Single use: the same link cannot be redeemed twice.
 *   const again = yield* Effect.result(redeem(rawToken, new Headers()))
 *   assert.ok(Result.isFailure(again))
 * }).pipe(Effect.provide(services))
 *
 * await Effect.runPromise(program)
 * ```
 *
 * The subject must still name a user in `UserStore`: a token whose user has
 * been deleted is consumed and refused with the same `OneTimeTokenError` as an
 * unknown token, so no session is minted for a deleted account.
 *
 * Like every sign-in, it consults the `SecondFactorGate` (method
 * `"one-time-token"`): a user it requires a second factor of gets the
 * challenge as `secondFactor`, and no session. The gate counts whether it was
 * provided to `OneTimeTokenService.layer` or is in the calling context.
 *
 * Requires `OneTimeTokenService`, `OneTimeTokenStore`, `SessionService` and
 * `UserStore` in the Effect context.
 */
export const redeemOneTimeTokenForSession = (
  rawToken: string,
  options?: { readonly sessionAttributes?: Types.Attributes },
): Effect.Effect<
  { readonly subject: string; readonly metadata?: Types.JsonObject } & SessionOrChallenge,
  Errors.OneTimeTokenError | Errors.AuthError | HookError,
  OneTimeTokenService | OneTimeTokenStore | SessionService | UserStore | Hooks
> =>
  Effect.gen(function* () {
    const service = yield* OneTimeTokenService;
    const sessionService = yield* SessionService;
    const checkSecondFactor = secondFactorChecks.get(service) ?? (yield* resolveSecondFactorCheck);
    const userStore = yield* UserStore;
    const result = yield* service.verify(rawToken);
    // Fail closed: a token outliving its user (deleted, or never one) mints no session.
    const foundUser = yield* userStore.get(result.subject);
    if (Option.isNone(foundUser)) {
      return yield* new Errors.OneTimeTokenError({ message: "Invalid or expired token" });
    }
    const user = foundUser.value;
    const issued = yield* sessionOrChallenge(
      sessionService,
      checkSecondFactor,
      user,
      "one-time-token",
      options?.sessionAttributes,
    );
    return { ...result, ...issued };
  });
