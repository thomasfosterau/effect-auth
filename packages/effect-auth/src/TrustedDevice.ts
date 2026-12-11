/**
 * Trusted-device tokens that skip second-factor challenges, off by default. The
 * cookie is `v1.<rawToken>.<hmac>`, the HMAC-SHA256 of `v1.<rawToken>`, or
 * under the `cnsa2` crypto profile `v2.<rawToken>.<hmac>` with HMAC-SHA384 (a
 * cookie issued before the `v1` scheme, `<rawToken>.<hmac>`, verifies until it
 * expires); the HMAC is checked first and only the token's digest is stored. A password change or reset and disabling multi-factor
 * revoke every device. The gate reads the cookie from {@link
 * TrustedDeviceCookieRef}.
 *
 * @example Providing the device cookie per request
 * ```ts
 * import assert from "node:assert/strict"
 * import { Context, Effect, Option } from "effect"
 * import { TrustedDeviceCookieRef } from "@thomasfosterau/effect-auth/TrustedDevice"
 *
 * // The incoming request, with its cookie reader.
 * const request = {
 *   cookie: (name: string) => (name === "device" ? Option.some("device-token-123") : Option.none()),
 * }
 *
 * const withDeviceCookie = Effect.provide(
 *   Context.make(TrustedDeviceCookieRef, request.cookie("device")),
 * )
 *
 * const program = Effect.gen(function* () {
 *   assert.deepEqual(yield* TrustedDeviceCookieRef, Option.some("device-token-123"))
 * }).pipe(withDeviceCookie)
 *
 * await Effect.runPromise(program)
 * ```
 *
 * @module trusted-device
 */
import * as Str from "effect/String";
import * as DateTime from "effect/DateTime";
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Digest, Mac, SecureRandom } from "effect/crypto";
import { Hex } from "effect/encoding";
import * as Cipher from "./Cipher.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import * as Errors from "./Errors.ts";
import { SecondFactorGate } from "./email/EmailPassword.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  atStoredDigest,
  constantTimeHashEqual,
  findByDigest,
  tokenDigests,
  tokenHasher,
} from "./TokenHash.ts";
import type * as Types from "./Types.ts";
import { MultiFactorService } from "./multifactor/MultiFactor.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { type TrustedDeviceRecord, TrustedDeviceStore } from "./TrustedDeviceStore.ts";
import { lifetime } from "./Lifetime.ts";
import { weakSecretProblem } from "./RootSecret.ts";

export { type TrustedDeviceRecord, TrustedDeviceStore } from "./TrustedDeviceStore.ts";

// ---------------------------------------------------------------------------
// Per-request Context.Reference
// ---------------------------------------------------------------------------

/**
 * Per-request `Context.Reference` carrying the trusted-device cookie value
 * supplied by the HTTP handler. Defaults to `undefined` (no cookie present).
 * Override it at the request boundary before running sign-in:
 *
 * ```ts
 * import assert from "node:assert/strict"
 * import { Context, Effect, Option } from "effect"
 * import { TrustedDeviceCookieRef } from "@thomasfosterau/effect-auth/TrustedDevice"
 *
 * // The incoming request, with its cookie reader.
 * const req = {
 *   cookie: (name: string) =>
 *     name === "device-token" ? Option.some("device-token-123") : Option.none(),
 * }
 *
 * const withDeviceCookie = Effect.provide(
 *   Context.make(TrustedDeviceCookieRef, req.cookie("device-token")),
 * )
 *
 * const program = Effect.gen(function* () {
 *   assert.deepEqual(yield* TrustedDeviceCookieRef, Option.some("device-token-123"))
 * }).pipe(withDeviceCookie)
 *
 * await Effect.runPromise(program)
 * ```
 *
 * Because `Context.Reference` carries a `defaultValue`, yielding it has
 * R = never — no explicit provision required in the gate.
 */
export const TrustedDeviceCookieRef: Context.Reference<Option.Option<string>> = Context.Reference<
  Option.Option<string>
>("@effect-auth/TrustedDeviceCookieRef", { defaultValue: () => Option.none() });

// ---------------------------------------------------------------------------
// Config + Service
// ---------------------------------------------------------------------------

/**
 * Configuration for {@link TrustedDeviceService}.
 */
export interface TrustedDeviceConfig {
  /**
   * Max age for trusted-device tokens (a number is milliseconds).
   * Default: 30 days.
   */
  readonly maxAge?: Duration.Input;
  /**
   * HMAC-SHA256 signing secret. Keep server-side and rotate periodically.
   * Rotating the secret automatically invalidates all outstanding device tokens.
   * At least 32 bytes once trimmed, with at least eight distinct characters
   * (as `AUTH_SECRET`); a weaker one makes the layer build die with
   * {@link TrustedDeviceConfigError}.
   */
  readonly secret: Redacted.Redacted;
}

/**
 * {@link TrustedDeviceService} was built with a `secret` shorter than 32
 * bytes once trimmed, or with fewer than eight distinct characters. The layer
 * build dies with it, so the app fails to start.
 */
export class TrustedDeviceConfigError extends Schema.TaggedError<
  TrustedDeviceConfigError,
  { readonly brand: unique symbol }
>()("TrustedDeviceConfigError", {
  message: Schema.String,
}) {}

/** The cookie value and expiry of a newly trusted device. */
export interface TrustedDeviceIssueResult {
  /** Raw cookie value to set (`v1.rawToken.hmac`, or `v2.` under `cnsa2`). */
  readonly cookieValue: string;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Remembers a device that completed a second factor, so later sign-ins from it can skip the factor until the HMAC-signed cookie expires or is revoked. Never use it to satisfy step-up authentication.
 *
 * Requires `TrustedDeviceStore`.
 */
export class TrustedDeviceService extends Context.Service<
  TrustedDeviceService,
  {
    /**
     * Issue a new trusted-device token for a user. Returns the value to
     * store in a `Set-Cookie` header (`HttpOnly; Secure; SameSite=Strict`
     * recommended).
     */
    readonly issue: (userId: string) => Effect.Effect<TrustedDeviceIssueResult, Errors.AuthError>;

    /**
     * Verify a device cookie value. Returns the associated `userId` if the
     * token is valid (HMAC matches, not expired, not revoked), or `None`
     * otherwise. Never fails on an invalid token: it answers `None` instead.
     */
    readonly verify: (
      cookieValue: string,
    ) => Effect.Effect<Option.Option<string>, Errors.AuthError>;

    /**
     * Revoke a single device token by its cookie value.
     * Use when the user explicitly signs out on one device.
     */
    readonly revoke: (cookieValue: string) => Effect.Effect<void, Errors.AuthError>;

    /**
     * Revoke all trusted-device tokens for a user. Password change (by
     * default), password reset and multi-factor disable already do; call it
     * on sign-out-everywhere.
     */
    readonly revokeAll: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/TrustedDeviceService") {
  static readonly layer = (config: TrustedDeviceConfig) =>
    Layer.effect(TrustedDeviceService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));

  /**
   * Construct a Layer from environment variables via {@link trustedDeviceConfig}.
   *
   * Required env vars: `TRUSTED_DEVICE_SECRET`.
   * Optional: `TRUSTED_DEVICE_MAX_AGE_MS` (default: 30 days).
   */
  static readonly layerFromEnv = Layer.effect(
    TrustedDeviceService,
    Effect.gen(function* () {
      const config = yield* trustedDeviceConfig;
      return yield* make(config);
    }),
  ).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Effect `Config` for {@link TrustedDeviceConfig}.
 *
 * Required env vars: `TRUSTED_DEVICE_SECRET`.
 * Optional: `TRUSTED_DEVICE_MAX_AGE_MS` (default: 30 days in milliseconds).
 */
export const trustedDeviceConfig: Config.Config<TrustedDeviceConfig> = Config.all({
  secret: Config.Redacted("TRUSTED_DEVICE_SECRET"),
  maxAge: Config.Int("TRUSTED_DEVICE_MAX_AGE_MS").pipe(
    Config.withDefault(30 * 24 * 60 * 60 * 1000),
  ),
});

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

/**
 * The signature scheme a cookie names first, and the HMAC it names: `v1` is
 * HMAC-SHA256 over `v1.` and the token, so the scheme is signed too, and `v2`
 * HMAC-SHA384 over `v2.` and the token, which the `cnsa2` crypto profile
 * issues. Both are read under any profile.
 */
const COOKIE_SCHEMES = { v1: "sha256", v2: "sha384" } as const;

type CookieScheme = keyof typeof COOKIE_SCHEMES;

const isCookieScheme = (scheme: string): scheme is CookieScheme =>
  scheme === "v1" || scheme === "v2";

/** Constant-time comparison of two hex strings of equal expected length. */
const timingSafeHexEqual = constantTimeHashEqual;

/** A cookie split into what was signed, the raw token and the HMAC. */
interface ParsedCookie {
  readonly algorithm: "sha256" | "sha384";
  readonly signed: string;
  readonly rawToken: string;
  readonly hmac: string;
}

/** Neither the base64url token nor the hex HMAC contains a `.`. */
const parseCookie = (cookieValue: string): Option.Option<ParsedCookie> => {
  const parts = cookieValue.split(".");
  const [scheme = ""] = parts;
  if (parts.length === 3 && isCookieScheme(scheme)) {
    const [, rawToken = "", hmac = ""] = parts;
    return rawToken && hmac
      ? Option.some({
          algorithm: COOKIE_SCHEMES[scheme],
          signed: `${scheme}.${rawToken}`,
          rawToken,
          hmac,
        })
      : Option.none();
  }
  // Issued before the scheme: HMAC-SHA256 over the token alone.
  if (parts.length === 2) {
    const [rawToken = "", hmac = ""] = parts;
    return rawToken && hmac
      ? Option.some({ algorithm: "sha256", signed: rawToken, rawToken, hmac })
      : Option.none();
  }
  return Option.none();
};

/**
 * Build a {@link TrustedDeviceService} from its config; requires `TrustedDeviceStore` and `SecureRandom.SecureRandom`.
 */
export const make = (
  config: TrustedDeviceConfig,
): Effect.Effect<
  typeof TrustedDeviceService.Service,
  never,
  TrustedDeviceStore | SecureRandom.SecureRandom | Mac.Mac | Digest.Digest
> =>
  Effect.gen(function* () {
    const weak = weakSecretProblem("TrustedDeviceConfig.secret", Redacted.value(config.secret));
    if (Option.isSome(weak)) {
      return yield* Effect.die(new TrustedDeviceConfigError({ message: weak.value }));
    }
    const maxAge = yield* lifetime("TrustedDeviceConfig.maxAge", "30 days", config.maxAge);
    const store = yield* TrustedDeviceStore;
    const hashToken = yield* tokenHasher;
    const digests = yield* tokenDigests;
    const crypto = yield* SecureRandom.SecureRandom;
    const mac = yield* Mac.Mac;

    const scheme: CookieScheme = (yield* CryptoProfile.CryptoProfile) === "cnsa2" ? "v2" : "v1";

    const computeHmac = (
      algorithm: "sha256" | "sha384",
      signed: string,
    ): Effect.Effect<string, Errors.AuthError> =>
      Cipher.hmac(algorithm, Redacted.value(config.secret), signed).pipe(
        Effect.provideService(Mac.Mac, mac),
        Effect.map(Hex.encode),
      );

    const generateRawToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    return {
      issue: Effect.fn("TrustedDeviceService.issue")(function* (userId: string) {
        const rawToken = yield* generateRawToken();
        const signed = `${scheme}.${rawToken}`;
        const hmac = yield* computeHmac(COOKIE_SCHEMES[scheme], signed);
        const tokenHash = yield* hashToken(rawToken);
        const now = yield* DateTime.now;
        const record: TrustedDeviceRecord = {
          tokenHash,
          userId,
          createdAt: now,
          expiresAt: DateTime.add(now, { milliseconds: maxAge }),
        };
        yield* store.upsert(record);
        return {
          cookieValue: `${signed}.${hmac}`,
          expiresAt: record.expiresAt,
        };
      }),

      verify: Effect.fn("TrustedDeviceService.verify")(function* (cookieValue: string) {
        const parsed = parseCookie(cookieValue);
        if (Option.isNone(parsed)) return Option.none<string>();
        const { algorithm, signed, rawToken, hmac } = parsed.value;

        // Verify HMAC before touching the DB (forgery protection)
        const expectedHmac = yield* computeHmac(algorithm, signed);
        if (!timingSafeHexEqual(expectedHmac, hmac)) return Option.none<string>();

        const located = yield* findByDigest(yield* digests(rawToken), store.getByTokenHash);
        if (Option.isNone(located)) return Option.none<string>();
        const { digest: tokenHash, value: record } = located.value;

        if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
          yield* store.delete(tokenHash);
          return Option.none<string>();
        }

        return Option.some(record.userId);
      }),

      revoke: Effect.fn("TrustedDeviceService.revoke")(function* (cookieValue: string) {
        const parsed = parseCookie(cookieValue);
        if (Option.isNone(parsed)) return;
        yield* atStoredDigest(digests, store.getByTokenHash, store.delete)(parsed.value.rawToken);
      }),

      revokeAll: Effect.fn("TrustedDeviceService.revokeAll")((userId: string) =>
        store.deleteByUserId(userId),
      ),
    };
  });

// ---------------------------------------------------------------------------
// Gate composition helper
// ---------------------------------------------------------------------------

/**
 * Wrap any `SecondFactorGate` implementation with a trusted-device short-circuit.
 *
 * `required(user)` reads `TrustedDeviceCookieRef` — if a valid, non-expired,
 * non-revoked token for this exact user is present, it returns `false` (skip
 * second factor). Otherwise it delegates to `inner`.
 *
 * `service` already resolved its own store at Layer-construction time
 * (R = never), so the returned shape has R = never too.
 */
export const gate = (
  service: typeof TrustedDeviceService.Service,
  inner: typeof SecondFactorGate.Service,
): typeof SecondFactorGate.Service => ({
  required: (user: Types.User) =>
    Effect.gen(function* () {
      const cookie = Option.filter(yield* TrustedDeviceCookieRef, Str.isNonEmpty);
      if (Option.isSome(cookie)) {
        const userId = yield* service.verify(cookie.value);
        if (Option.contains(userId, user.id)) return false;
      }
      return yield* inner.required(user);
    }),
  begin: (user: Types.User) => inner.begin(user),
});

// ---------------------------------------------------------------------------
// Convenience gate: trusted device + TOTP
// ---------------------------------------------------------------------------

/**
 * Gate layer combining trusted-device short-circuit with TOTP second factor.
 *
 * When a valid device token is present in `TrustedDeviceCookieRef`, sign-in
 * skips the second factor entirely. Otherwise, TOTP enrollment is checked and
 * a TOTP challenge is started via `MultiFactorService`.
 *
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Redacted } from "effect"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import {
 *   TrustedDeviceService,
 *   type TrustedDeviceStore,
 *   TrustedDeviceWithMultiFactorGateLayer,
 * } from "@thomasfosterau/effect-auth/TrustedDevice"
 * import { EmailPasswordService } from "@thomasfosterau/effect-auth/Email"
 * import {
 *   MultiFactorService,
 *   type MultiFactorStore,
 *   type PendingMultiFactorStore,
 * } from "@thomasfosterau/effect-auth/MultiFactor"
 * import { PasswordHasher } from "@thomasfosterau/effect-auth/Password"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * // The app's storage adapters, passed in.
 * export const makeServices = (
 *   trustedDeviceStore: Layer.Layer<TrustedDeviceStore>,
 *   multiFactorStores: Layer.Layer<MultiFactorStore | PendingMultiFactorStore>,
 * ) =>
 *   Layer.mergeAll(
 *     EmailPasswordService.layer(),
 *     TrustedDeviceWithMultiFactorGateLayer.pipe(
 *       Layer.provide(
 *         TrustedDeviceService.layer({ secret: Redacted.make("example-trusted-device-secret-0123456789") }).pipe(
 *           Layer.provide(trustedDeviceStore),
 *         ),
 *       ),
 *       Layer.provide(
 *         MultiFactorService.layer({ issuer: "MyApp" }).pipe(Layer.provide(multiFactorStores)),
 *       ),
 *     ),
 *   )
 *
 * // Built here over the in-memory reference stores; an app passes its own.
 * const services = makeServices(Testing.memoryStores, Testing.memoryStores).pipe(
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
 *   // No device cookie and no TOTP enrollment: sign-in goes straight to a session.
 *   const signedIn = yield* emailPassword.signIn(credentials)
 *   assert.equal(signedIn.secondFactor, undefined)
 *   assert.equal(signedIn.session?.userId, signedIn.user.id)
 * })
 *
 * await Effect.runPromise(program.pipe(Effect.provide(services)))
 * ```
 *
 * Password change (by default), password reset and multi-factor disable
 * revoke the user's devices themselves; call `TrustedDeviceService.revokeAll`
 * when the user signs out everywhere.
 */
export const TrustedDeviceWithMultiFactorGateLayer: Layer.Layer<
  SecondFactorGate,
  never,
  TrustedDeviceService | MultiFactorService
> = Layer.effect(
  SecondFactorGate,
  Effect.gen(function* () {
    const trustedDeviceService = yield* TrustedDeviceService;
    const multiFactor = yield* MultiFactorService;

    const totpGate: typeof SecondFactorGate.Service = {
      required: (user) => multiFactor.isEnabled(user.id),
      begin: (user) =>
        multiFactor
          .beginChallenge(user.id)
          .pipe(
            Effect.catchTag("MultiFactorError", (err) =>
              Effect.fail(new Errors.AuthError({ message: err.message })),
            ),
          ),
    };

    return gate(trustedDeviceService, totpGate);
  }),
);
