/**
 * Device Bound Session Credentials (W3C DBSC): a browser binds a session to a
 * key in its secure hardware, and the session then works only beside a
 * short-lived cookie the browser earns by proving that key, so a stolen
 * session cookie stops working within the bound cookie's lifetime.
 *
 * The browser registers after a sign-in answered `Secure-Session-Registration`
 * ({@link registrationHeader}), proving a key over a {@link challenge}; the
 * session stores the key's public JWK (`Types.DEVICE_BOUND_KEY_ATTRIBUTE`).
 * From then on `validateSession` accepts the session only when the request's
 * {@link PresentedBoundCookie} names it, and the browser refreshes that cookie
 * with a proof signed by the stored key. Challenges and bound cookies are
 * MACs under the root secret's `device-bound-session` key, so neither is
 * stored. Where binding is required ({@link RequiredBinding}), an unbound
 * session is refused once the time to register has passed. `Http.make` does
 * all of it under its `deviceBoundSessions` option.
 *
 * @since 0.13.0
 */
import * as DateTime from "effect/DateTime";
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import type { Mac } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import * as Errors from "./Errors.ts";
import { jwkSuitsAlgorithm, verifiesWithJwk } from "./JwsSignature.ts";
import { readAssertion } from "./OidcClientAssertion.ts";
import { deviceBoundSessionMacs, type RootSecret } from "./RootSecret.ts";
import { timingSafeEqualBytes } from "./TokenHash.ts";
import { DEVICE_BOUND_KEY_ATTRIBUTE, type JsonObject, type Session } from "./Types.ts";

/**
 * The algorithms a browser may bind a session with, in the order the
 * registration header offers them.
 *
 * @since 0.13.0
 * @category constants
 */
export const ALGORITHMS = ["ES256", "RS256"] as const;
type Algorithm = (typeof ALGORITHMS)[number];

/**
 * How long a challenge is accepted after it was issued.
 *
 * @since 0.13.0
 * @category constants
 */
export const CHALLENGE_TTL_MS = 5 * 60_000;

/**
 * The bound cookie's default lifetime: how long a stolen session cookie keeps
 * working without the key.
 *
 * @since 0.13.0
 * @category constants
 */
export const DEFAULT_BOUND_COOKIE_MAX_AGE_SECONDS = 600;

const isAlgorithm = (alg: unknown): alg is Algorithm =>
  ALGORITHMS.some((supported) => supported === alg);

/**
 * The stored id of the session a valid bound cookie on the current request
 * names; `None` when the request carries none, or none that verifies.
 *
 * @since 0.13.0
 * @category references
 */
export const PresentedBoundCookie: Context.Reference<Option.Option<string>> = Context.Reference<
  Option.Option<string>
>("@effect-auth/DeviceBoundSession/PresentedBoundCookie", { defaultValue: () => Option.none() });

/**
 * When the current request must present a device-bound session: how long
 * (milliseconds) after its creation an unbound session is still accepted,
 * the time a browser has to register. `None` (the default) accepts an
 * unbound session at any age.
 *
 * @since 0.13.0
 * @category references
 */
export const RequiredBinding: Context.Reference<Option.Option<number>> = Context.Reference<
  Option.Option<number>
>("@effect-auth/DeviceBoundSession/RequiredBinding", { defaultValue: () => Option.none() });

/**
 * A registration or refresh proof that was refused.
 *
 * @since 0.13.0
 * @category errors
 */
export class DeviceBoundSessionError extends Schema.TaggedError<
  DeviceBoundSessionError,
  { readonly brand: unique symbol }
>()("DeviceBoundSessionError", { message: Schema.String }) {}

const encoder = new TextEncoder();

/** The MACs of `label|sessionId|issued` under the current and each previous root secret. */
const macsOf = (label: string, sessionId: string, issued: number) =>
  Effect.flatMap(deviceBoundSessionMacs, (macs) =>
    macs(encoder.encode(`${label}|${sessionId}|${issued}`)),
  );

const sign = (label: string, sessionId: string, issued: number) =>
  Effect.map(macsOf(label, sessionId, issued), (macs) => `${issued}.${Base64Url.encode(macs[0])}`);

/** The time a `<millis>.<mac>` value carries, when its MAC verifies under any key. */
const verified = (label: string, sessionId: string, value: string) =>
  Effect.gen(function* () {
    const [issuedText, mac = ""] = String.split(value, ".");
    const issued = Number(issuedText);
    const presented = Base64Url.decode(mac);
    if (!/^\d+$/.test(issuedText) || !Number.isSafeInteger(issued) || Result.isFailure(presented)) {
      return Option.none<number>();
    }
    const macs = yield* macsOf(label, sessionId, issued);

    return Array.some(macs, (expected) => timingSafeEqualBytes(expected, presented.success))
      ? Option.some(issued)
      : Option.none<number>();
  });

/**
 * A challenge for `sessionId` issued at `now` (epoch milliseconds): its time
 * and a MAC over it, never stored.
 *
 * @since 0.13.0
 * @category constructors
 */
export const challenge = (
  sessionId: string,
  now: number,
): Effect.Effect<string, never, RootSecret | Mac.Mac> => sign("challenge", sessionId, now);

/**
 * Whether `value` is a challenge this server issued for `sessionId` within
 * {@link CHALLENGE_TTL_MS} of `now`; answers the time it was issued.
 *
 * @since 0.13.0
 * @category verification
 */
export const verifyChallenge = (
  value: string,
  sessionId: string,
  now: number,
): Effect.Effect<Option.Option<number>, never, RootSecret | Mac.Mac> =>
  Effect.map(
    verified("challenge", sessionId, value),
    Option.filter((issued) => issued <= now && now - issued <= CHALLENGE_TTL_MS),
  );

/**
 * The bound cookie's value for `sessionId`, valid until `expiresAt` (epoch
 * milliseconds): `<sessionId>.<expiresAt>.<mac>`.
 *
 * @since 0.13.0
 * @category constructors
 */
export const boundCookieValue = (
  sessionId: string,
  expiresAt: number,
): Effect.Effect<string, never, RootSecret | Mac.Mac> =>
  Effect.map(sign("cookie", sessionId, expiresAt), (signed) => `${sessionId}.${signed}`);

/**
 * The session a bound cookie names, when its MAC verifies and it has not
 * expired at `now`.
 *
 * @since 0.13.0
 * @category verification
 */
export const verifyBoundCookie = (
  value: string,
  now: number,
): Effect.Effect<Option.Option<string>, never, RootSecret | Mac.Mac> => {
  const [sessionId, ...rest] = String.split(value, ".");
  if (sessionId === "" || rest.length !== 2) return Effect.succeedNone;
  return Effect.map(verified("cookie", sessionId, Array.join(rest, ".")), (expiresAt) =>
    Option.as(
      Option.filter(expiresAt, (at) => now < at),
      sessionId,
    ),
  );
};

/**
 * The public JWK `session` is bound to, or `None` for an unbound session.
 *
 * @since 0.13.0
 * @category getters
 */
export const boundKey = (session: Session): Option.Option<JsonObject> => {
  const key = session.attributes[DEVICE_BOUND_KEY_ATTRIBUTE];
  return Predicate.isObject(key) && !globalThis.Array.isArray(key)
    ? Option.some(key)
    : Option.none();
};

/**
 * Succeed for a bound session when the request's {@link PresentedBoundCookie}
 * names it, and for an unbound one unless {@link RequiredBinding} says the
 * time to register has passed; otherwise fail with `SessionNotFoundError`, as
 * for a token nobody issued.
 *
 * @since 0.13.0
 * @category verification
 */
export const requireBoundCookie = (
  session: Session,
): Effect.Effect<void, Errors.SessionNotFoundError> =>
  Effect.gen(function* () {
    if (Option.isNone(boundKey(session))) {
      const window = yield* RequiredBinding;
      const age = (yield* Clock.currentTimeMillis) - DateTime.toEpochMillis(session.createdAt);
      if (Option.isNone(window) || age <= window.value) return yield* Effect.void;
      return yield* new Errors.SessionNotFoundError({
        message: "This session must be bound to a device",
        sessionId: session.id,
      });
    }
    if (Option.contains(yield* PresentedBoundCookie, session.id)) return yield* Effect.void;
    return yield* new Errors.SessionNotFoundError({
      message: "This session is bound to a device and needs its current bound cookie",
      sessionId: session.id,
    });
  });

/**
 * The `Secure-Session-Registration` header value that asks the browser to
 * bind a session: the algorithms, the registration endpoint's path and a
 * challenge.
 *
 * @since 0.13.0
 * @category constructors
 */
export const registrationHeader = (path: string, challengeValue: string): string =>
  `(${Array.join(ALGORITHMS, " ")});path=${quoted(path)};challenge=${quoted(challengeValue)}`;

/**
 * The `Secure-Session-Challenge` header value of a refresh's `403`.
 *
 * @since 0.13.0
 * @category constructors
 */
export const challengeHeader = (challengeValue: string, sessionId: string): string =>
  `${quoted(challengeValue)};id=${quoted(sessionId)}`;

/** A structured-field string (RFC 8941 §3.3.3). */
const quoted = (value: string): string =>
  `"${value.replaceAll(/[\\"]/g, (character) => `\\${character}`)}"`;

/**
 * A structured-field string header value without its quotes; any other value
 * as it is.
 *
 * @since 0.13.0
 * @category parsing
 */
export const unquote = (value: string): string => {
  const trimmed = value.trim();
  return trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')
    ? trimmed.slice(1, -1).replaceAll(/\\(.)/g, "$1")
    : trimmed;
};

/**
 * What a verified registration or refresh proof carries: the key it was
 * signed with, its `jti` (the challenge) and when that challenge stops being
 * accepted.
 *
 * @since 0.13.0
 * @category models
 */
export interface VerifiedProof {
  readonly key: JsonObject;
  readonly jti: string;
  readonly expiresAt: number;
}

const refuse = (message: string) => Effect.fail(new DeviceBoundSessionError({ message }));

/**
 * Check a `Secure-Session-Response` JWT for `sessionId`: `typ` `dbsc+jwt`, an
 * allowed algorithm, a signature by `storedKey` (a refresh) or, when there is
 * none, by the public `jwk` the proof carries in its header or claims (a
 * registration), and a `jti` that is a live {@link challenge} for the session.
 *
 * @since 0.13.0
 * @category verification
 */
export const verifyProof = (
  proof: string,
  options: {
    readonly sessionId: string;
    readonly storedKey: Option.Option<JsonObject>;
    readonly now: number;
  },
): Effect.Effect<VerifiedProof, DeviceBoundSessionError, RootSecret | Mac.Mac> =>
  Effect.gen(function* () {
    const read = readAssertion(proof);
    if (Option.isNone(read)) return yield* refuse("Malformed device-bound session proof");
    const { header, claims } = read.value;
    const alg = header["alg"];
    if (header["typ"] !== "dbsc+jwt" || !isAlgorithm(alg)) {
      return yield* refuse("The proof must be a dbsc+jwt signed with ES256 or RS256");
    }
    const key = Option.orElse(options.storedKey, () =>
      Option.filter(
        Option.firstSomeOf([
          Option.liftPredicate(header["jwk"], Predicate.isObject),
          Option.liftPredicate(claims["jwk"], Predicate.isObject),
        ]),
        (jwk): jwk is JsonObject => !globalThis.Array.isArray(jwk) && jwk["d"] === undefined,
      ),
    );
    if (Option.isNone(key)) return yield* refuse("The proof carries no public key");
    if (!jwkSuitsAlgorithm(alg, key.value)) return yield* refuse("The key does not suit the alg");
    const signed = yield* verifiesWithJwk(proof, key.value, alg).pipe(
      Effect.orElseSucceed(() => false),
    );
    if (!signed) return yield* refuse("The proof's signature does not verify");
    const jti = claims["jti"];
    if (!Predicate.isString(jti)) return yield* refuse("The proof has no jti");
    const issued = yield* verifyChallenge(jti, options.sessionId, options.now);
    if (Option.isNone(issued)) return yield* refuse("The proof's challenge is not current");

    return { key: key.value, jti, expiresAt: issued.value + CHALLENGE_TTL_MS };
  });
