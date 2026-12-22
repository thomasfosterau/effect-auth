/**
 * OTP second factor: after the first factor, `begin` sends a code through
 * `sendOtp` and returns a pending challenge, which `verify` redeems with the
 * code for a session. Use `OtpSecondFactorGateLayer` instead of TOTP's gate, or
 * beside `TrustedDevice.gate`.
 *
 * @module otp-second-factor
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest, Mac, SecureRandom } from "effect/crypto";
import * as Errors from "../Errors.ts";
import { generateOtp } from "../email/EmailOtp.ts";
import { SecondFactorGate, type SecondFactorChallenge } from "../email/EmailPassword.ts";
import { Hooks, notifyAfter, reportAuthenticationFailure, type HookError } from "../Hooks.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import * as RootSecret from "../RootSecret.ts";
import { SessionService } from "../SessionService.ts";
import {
  atStoredDigest,
  constantTimeHashEqual,
  lookupByToken,
  tokenDigests,
  tokenHasher,
  type TokenDigests,
} from "../TokenHash.ts";
import { TrustedDeviceService } from "../TrustedDevice.ts";
import * as TrustedDevice from "../TrustedDevice.ts";
import type * as Types from "../Types.ts";
import { randomBase64UrlToken } from "../RandomToken.ts";
import { lifetime } from "../Lifetime.ts";
import { stampAuthentication } from "../Reauthentication.ts";
import { ssoSessionLinks } from "../SsoSessionLinks.ts";

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

/**
 * Failure of the OTP second factor: an expired, unknown or exhausted challenge, a wrong code, or a failed send.
 */
export class OtpSecondFactorError extends Schema.TaggedError<
  OtpSecondFactorError,
  { readonly brand: unique symbol }
>()("OtpSecondFactorError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

// ---------------------------------------------------------------------------
// Record + Store
// ---------------------------------------------------------------------------

/**
 * Pending OTP second-factor challenge. A new record is created by `begin` and
 * consumed (deleted) by a successful `verify`. Only the hash of the OTP is
 * stored; the plaintext is delivered out-of-band to the user.
 */
export interface OtpSecondFactorRecord {
  /** The digest of the challenge token returned to the client; the store key. */
  readonly pendingToken: string;
  readonly userId: string;
  /** The peppered digest of the plaintext OTP (HMAC-SHA256 under the root secret). */
  readonly otpHash: string;
  readonly attempts: number;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/** The store {@link OtpSecondFactorService} keeps pending OTP challenges in (codes hashed). */
export class OtpSecondFactorStore extends Context.Service<
  OtpSecondFactorStore,
  {
    readonly create: (
      record: OtpSecondFactorRecord,
    ) => Effect.Effect<OtpSecondFactorRecord, Errors.AuthError>;
    readonly get: (
      pendingToken: string,
    ) => Effect.Effect<Option.Option<OtpSecondFactorRecord>, Errors.AuthError>;
    readonly update: (
      record: OtpSecondFactorRecord,
    ) => Effect.Effect<OtpSecondFactorRecord, Errors.AuthError>;
    /**
     * Count one attempt against the challenge, atomically, and return the new
     * `attempts`, or `None` when there is no such challenge. The
     * service counts before it compares, so two calls must never return the
     * same number: a get followed by an `update` would let a burst of
     * concurrent guesses all be compared under `maxAttempts`.
     */
    readonly incrementAttempts: (
      pendingToken: string,
    ) => Effect.Effect<Option.Option<number>, Errors.AuthError>;
    readonly delete: (pendingToken: string) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Spend the challenge: delete it and return it, as one atomic step, or
     * `None` when there is none. Of concurrent calls with one token, at
     * most one receives it (`DELETE … RETURNING` on SQL).
     */
    readonly consume: (
      pendingToken: string,
    ) => Effect.Effect<Option.Option<OtpSecondFactorRecord>, Errors.AuthError>;
  }
>()("@effect-auth/OtpSecondFactorStore") {}

// ---------------------------------------------------------------------------
// Config + Service
// ---------------------------------------------------------------------------

/**
 * Configuration for {@link OtpSecondFactorService}.
 */
export interface OtpSecondFactorConfig {
  /** OTP digit length. Default: 6. */
  readonly otpLength?: number;
  /** Challenge lifetime (a number is milliseconds). Default `"5 minutes"`. */
  readonly expiresIn?: Duration.Input;
  /** Max verification attempts before the challenge is invalidated. Default: 3. */
  readonly maxAttempts?: number;
  /**
   * Send the OTP to the user. Receives the full `User` record so the
   * implementation can route by email (`user.email`), phone number
   * (`user.attributes.phoneNumber`), etc. Plug your `EmailOtpService.send` or
   * `PhoneOtpService.send` call here.
   */
  readonly sendOtp: (user: Types.User, otp: string) => Effect.Effect<void, Errors.AuthError>;
}

/** Options for {@link OtpSecondFactorService.verify}: attributes for the session it issues. */
export interface OtpSecondFactorVerifyOptions {
  readonly sessionAttributes?: Types.Attributes;
}

/** The user id and session issued when the OTP second factor succeeds. */
export interface OtpSecondFactorVerifyResult {
  readonly userId: string;
  readonly session: Types.Session;
  /** The raw session token, the credential the client presents; `session.id` is its digest. */
  readonly token: string;
}

/** `store` keyed by the digest of each pending token, never the raw token. */
const hashedStore = (
  store: typeof OtpSecondFactorStore.Service,
  hash: (token: string) => Effect.Effect<string>,
  digests: TokenDigests,
): typeof OtpSecondFactorStore.Service => ({
  create: (record) =>
    Effect.flatMap(hash(record.pendingToken), (pendingToken) =>
      store.create({ ...record, pendingToken }),
    ),
  get: lookupByToken(digests, store.get),
  update: (record) =>
    atStoredDigest(digests, store.get, (pendingToken) => store.update({ ...record, pendingToken }))(
      record.pendingToken,
    ),
  incrementAttempts: lookupByToken(digests, store.incrementAttempts),
  delete: (token) => atStoredDigest(digests, store.get, store.delete)(token),
  consume: lookupByToken(digests, store.consume),
});

/**
 * An email or SMS one-time code as the second factor: issues a challenge after the password step and completes sign-in when the code matches.
 *
 * Requires `OtpSecondFactorStore`, `SessionService` and `Hooks`.
 */
export class OtpSecondFactorService extends Context.Service<
  OtpSecondFactorService,
  {
    /**
     * Begin a second-factor OTP challenge. Generates an OTP, stores it
     * (hashed), sends it via `sendOtp`, and returns a `SecondFactorChallenge`
     * with the pending token for the client to submit alongside the OTP.
     */
    readonly begin: (
      user: Types.User,
    ) => Effect.Effect<SecondFactorChallenge, OtpSecondFactorError | Errors.AuthError>;

    /**
     * Verify the OTP for a pending challenge. On success: consumes the
     * challenge (one-time use) and creates a session.
     */
    readonly verify: (
      pendingToken: string,
      otp: string,
      options?: OtpSecondFactorVerifyOptions,
    ) => Effect.Effect<
      OtpSecondFactorVerifyResult,
      OtpSecondFactorError | Errors.AuthError | HookError
    >;
  }
>()("@effect-auth/OtpSecondFactorService") {
  static readonly layer = (config: OtpSecondFactorConfig) =>
    Layer.effect(OtpSecondFactorService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

const invalidOtp = () =>
  Effect.fail(new OtpSecondFactorError({ message: "Invalid or expired OTP" }));

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

export const make = (
  config: OtpSecondFactorConfig,
): Effect.Effect<
  typeof OtpSecondFactorService.Service,
  never,
  | OtpSecondFactorStore
  | SessionService
  | Hooks
  | SecureRandom.SecureRandom
  | Digest.Digest
  | Mac.Mac
  | RootSecret.RootSecret
> =>
  Effect.gen(function* () {
    const otpLength = config.otpLength ?? 6;
    const expiresIn = yield* lifetime(
      "OtpSecondFactorConfig.expiresIn",
      "5 minutes",
      config.expiresIn,
    );
    const maxAttempts = config.maxAttempts ?? 3;

    const digestToken = yield* tokenHasher;
    const store = hashedStore(yield* OtpSecondFactorStore, digestToken, yield* tokenDigests);
    const hashOtp = yield* RootSecret.pepperHasher;
    const otpMatches = yield* RootSecret.pepperMatcher;
    const sessionManager = yield* SessionService;
    const hooks = yield* Hooks;
    const reportFailure = reportAuthenticationFailure(hooks);
    const ssoLinks = yield* ssoSessionLinks();
    const crypto = yield* SecureRandom.SecureRandom;

    const generatePendingToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    return {
      begin: Effect.fn("OtpSecondFactorService.begin")(function* (user: Types.User) {
        const otp = yield* generateOtp(crypto, otpLength);
        const pendingToken = yield* generatePendingToken();
        const now = yield* DateTime.now;

        const record: OtpSecondFactorRecord = {
          pendingToken,
          userId: user.id,
          otpHash: yield* hashOtp(otp),
          attempts: 0,
          createdAt: now,
          expiresAt: DateTime.add(now, { milliseconds: expiresIn }),
        };

        yield* store.create(record);

        yield* Effect.mapError(
          config.sendOtp(user, otp),
          (err) =>
            new OtpSecondFactorError({
              message: "Failed to send second-factor OTP",
              cause: err,
            }),
        );

        return {
          token: pendingToken,
          expiresAt: record.expiresAt,
        } satisfies SecondFactorChallenge;
      }),

      verify: Effect.fn("OtpSecondFactorService.verify")(function* (
        pendingToken: string,
        otp: string,
        options?: OtpSecondFactorVerifyOptions,
      ) {
        const foundRecord = pendingToken && otp ? yield* store.get(pendingToken) : Option.none();
        if (Option.isNone(foundRecord)) {
          // Unkeyed: the challenge names no user, but the per-IP limit still
          // counts the attempt.
          yield* hooks.beforeAuthenticate({ method: "second-factor" });
          return yield* invalidOtp();
        }
        const record = foundRecord.value;

        const failed = notifyAfter(hooks.afterSecondFactorFailure, {
          userId: record.userId,
          method: "otp",
        });

        if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
          yield* store.delete(pendingToken);
          yield* hooks.beforeAuthenticate({ method: "second-factor" });
          yield* failed;
          return yield* new OtpSecondFactorError({ message: "OTP has expired" });
        }

        // Counted per user across challenges by the lockout plugin.
        yield* hooks.beforeAuthenticate({
          method: "second-factor",
          identifier: { type: "user", value: record.userId },
          userId: record.userId,
        });

        // Count the attempt before comparing, so concurrent guesses
        // each get their own count and at most `maxAttempts` are compared.
        // `None`: a concurrent request spent or exhausted the challenge.
        const foundAttempts = yield* store.incrementAttempts(pendingToken);
        if (Option.isNone(foundAttempts)) return yield* invalidOtp();
        const attempts = foundAttempts.value;
        if (attempts > maxAttempts) {
          yield* store.delete(pendingToken);
          return yield* new OtpSecondFactorError({ message: "Too many attempts" });
        }

        if (!(yield* otpMatches(otp, record.otpHash))) {
          yield* failed;
          if (attempts >= maxAttempts) {
            yield* store.delete(pendingToken);
            return yield* new OtpSecondFactorError({ message: "Too many attempts" });
          }
          return yield* invalidOtp();
        }

        // Spend the challenge atomically: of concurrent requests that all
        // matched, only the one that takes the record gets a session.
        const spent = yield* store.consume(pendingToken);
        if (Option.isNone(spent) || !constantTimeHashEqual(spent.value.otpHash, record.otpHash)) {
          return yield* invalidOtp();
        }

        const ssoLink = yield* ssoLinks.fromChallenge(pendingToken);
        if (Option.exists(ssoLink, (link) => link.endedAt !== undefined)) {
          return yield* new OtpSecondFactorError({
            message: "The identity provider ended this sign-in; start again",
          });
        }

        const { session, token } = yield* sessionManager.createSession(
          record.userId,
          stampAuthentication(options?.sessionAttributes ?? {}, ["otp-second-factor"]),
        );
        if (Option.isSome(ssoLink)) yield* ssoLinks.toSession(ssoLink.value, session);

        return {
          userId: record.userId,
          session,
          token,
        } satisfies OtpSecondFactorVerifyResult;
      }, reportFailure),
    };
  });

// ---------------------------------------------------------------------------
// Gate layer: OTP-only second factor
// ---------------------------------------------------------------------------

/**
 * Gate layer that requires an OTP second factor for every sign-in.
 *
 * `required(user)` always returns `true`. `begin(user)` generates and sends
 * an OTP via the configured `sendOtp`. The client then calls
 * `OtpSecondFactorService.verify(pendingToken, otp)` to redeem it.
 *
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import { EmailPasswordService } from "@thomasfosterau/effect-auth/Email"
 * import {
 *   OtpSecondFactorGateLayer,
 *   OtpSecondFactorService,
 *   type OtpSecondFactorConfig,
 *   type OtpSecondFactorStore,
 * } from "@thomasfosterau/effect-auth/MultiFactor"
 * import { PasswordHasher } from "@thomasfosterau/effect-auth/Password"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * // The app's store adapter and OTP delivery callback, passed in.
 * export const makeServices = (
 *   otpSecondFactorStore: Layer.Layer<OtpSecondFactorStore>,
 *   sendOtp: OtpSecondFactorConfig["sendOtp"],
 * ) =>
 *   Layer.mergeAll(
 *     EmailPasswordService.layer(),
 *     // provideMerge keeps OtpSecondFactorService in the output, for `verify`.
 *     OtpSecondFactorGateLayer.pipe(
 *       Layer.provideMerge(
 *         OtpSecondFactorService.layer({ sendOtp }).pipe(Layer.provide(otpSecondFactorStore)),
 *       ),
 *     ),
 *   )
 *
 * // Built here over the in-memory reference stores and a sender that records
 * // the code; an app passes its own adapters and mailer.
 * const sent: Array<string> = []
 * const sendOtp: OtpSecondFactorConfig["sendOtp"] = (_user, otp) => Effect.sync(() => void sent.push(otp))
 * const services = makeServices(Testing.memoryStores, sendOtp).pipe(
 *   Layer.provideMerge(
 *     SessionService.layer({ sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 } }),
 *   ),
 *   Layer.provideMerge(Layer.mergeAll(Testing.memoryStores, PasswordHasher.layer(), Hooks.Default)),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const emailPassword = yield* EmailPasswordService
 *   const credentials = { email: "ada@example.com", password: "correct horse battery staple" }
 *   yield* emailPassword.signUp(credentials)
 *   // Every sign-in now stops at a second factor, and the code goes out.
 *   const signedIn = yield* emailPassword.signIn(credentials)
 *   assert.equal(signedIn.session, undefined)
 *   const challenge = signedIn.secondFactor
 *   assert.ok(challenge !== undefined && sent.length === 1)
 *   // The code that was sent redeems the challenge for a session.
 *   const verified = yield* (yield* OtpSecondFactorService).verify(challenge.token, sent[0]!)
 *   assert.equal(verified.session.userId, signedIn.user.id)
 * })
 *
 * await Effect.runPromise(program.pipe(Effect.provide(services)))
 * ```
 */
export const OtpSecondFactorGateLayer: Layer.Layer<
  SecondFactorGate,
  never,
  OtpSecondFactorService
> = Layer.effect(
  SecondFactorGate,
  Effect.gen(function* () {
    const service = yield* OtpSecondFactorService;

    const gate: typeof SecondFactorGate.Service = {
      required: (_user) => Effect.succeed(true),
      begin: (user) =>
        service
          .begin(user)
          .pipe(
            Effect.catchTag("OtpSecondFactorError", (err) =>
              Effect.fail(new Errors.AuthError({ message: err.message, cause: err })),
            ),
          ),
    };
    return gate;
  }),
);

// ---------------------------------------------------------------------------
// Convenience gate: trusted device + OTP second factor
// ---------------------------------------------------------------------------

/**
 * Gate layer combining trusted-device short-circuit with OTP second factor.
 *
 * When a valid device token is present in `TrustedDeviceCookieRef`, sign-in
 * skips the second factor entirely. Otherwise an OTP is sent via `sendOtp`
 * and the user must verify it with `OtpSecondFactorService.verify`.
 *
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Redacted } from "effect"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import {
 *   TrustedDeviceService,
 *   type TrustedDeviceStore,
 * } from "@thomasfosterau/effect-auth/TrustedDevice"
 * import { EmailPasswordService } from "@thomasfosterau/effect-auth/Email"
 * import {
 *   OtpSecondFactorService,
 *   TrustedDeviceWithOtpSecondFactorGateLayer,
 *   type OtpSecondFactorConfig,
 *   type OtpSecondFactorStore,
 * } from "@thomasfosterau/effect-auth/MultiFactor"
 * import { PasswordHasher } from "@thomasfosterau/effect-auth/Password"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * // The app's storage adapters and OTP delivery callback, passed in.
 * export const makeServices = (
 *   trustedDeviceStore: Layer.Layer<TrustedDeviceStore>,
 *   otpSecondFactorStore: Layer.Layer<OtpSecondFactorStore>,
 *   sendOtp: OtpSecondFactorConfig["sendOtp"],
 * ) =>
 *   Layer.mergeAll(
 *     EmailPasswordService.layer(),
 *     TrustedDeviceWithOtpSecondFactorGateLayer.pipe(
 *       Layer.provide(
 *         TrustedDeviceService.layer({ secret: Redacted.make("example-trusted-device-secret-0123456789") }).pipe(
 *           Layer.provide(trustedDeviceStore),
 *         ),
 *       ),
 *       // provideMerge keeps OtpSecondFactorService in the output, for `verify`.
 *       Layer.provideMerge(
 *         OtpSecondFactorService.layer({ sendOtp }).pipe(Layer.provide(otpSecondFactorStore)),
 *       ),
 *     ),
 *   )
 *
 * // Built here over the in-memory reference stores and a sender that records
 * // the code; an app passes its own adapters and mailer.
 * const sent: Array<string> = []
 * const sendOtp: OtpSecondFactorConfig["sendOtp"] = (_user, otp) => Effect.sync(() => void sent.push(otp))
 * const services = makeServices(Testing.memoryStores, Testing.memoryStores, sendOtp).pipe(
 *   Layer.provideMerge(
 *     SessionService.layer({ sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 } }),
 *   ),
 *   Layer.provideMerge(Layer.mergeAll(Testing.memoryStores, PasswordHasher.layer(), Hooks.Default)),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const emailPassword = yield* EmailPasswordService
 *   const credentials = { email: "ada@example.com", password: "correct horse battery staple" }
 *   yield* emailPassword.signUp(credentials)
 *   // No trusted-device cookie: the sign-in stops at a second factor, and the code goes out.
 *   const signedIn = yield* emailPassword.signIn(credentials)
 *   assert.equal(signedIn.session, undefined)
 *   const challenge = signedIn.secondFactor
 *   assert.ok(challenge !== undefined && sent.length === 1)
 *   // The code that was sent redeems the challenge for a session.
 *   const verified = yield* (yield* OtpSecondFactorService).verify(challenge.token, sent[0]!)
 *   assert.equal(verified.session.userId, signedIn.user.id)
 * })
 *
 * await Effect.runPromise(program.pipe(Effect.provide(services)))
 * ```
 */
export const TrustedDeviceWithOtpSecondFactorGateLayer: Layer.Layer<
  SecondFactorGate,
  never,
  TrustedDeviceService | OtpSecondFactorService
> = Layer.effect(
  SecondFactorGate,
  Effect.gen(function* () {
    const tdService = yield* TrustedDeviceService;
    const otpService = yield* OtpSecondFactorService;

    const otpGate: typeof SecondFactorGate.Service = {
      required: (_user) => Effect.succeed(true),
      begin: (user) =>
        otpService
          .begin(user)
          .pipe(
            Effect.catchTag("OtpSecondFactorError", (err) =>
              Effect.fail(new Errors.AuthError({ message: err.message, cause: err })),
            ),
          ),
    };

    return TrustedDevice.gate(tdService, otpGate);
  }),
);
