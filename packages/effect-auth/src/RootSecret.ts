/**
 * The one server-side secret every keyed primitive derives from: the OTP and
 * backup-code pepper, the PKCE verifier key, and the encryption keys for TOTP
 * secrets, OAuth provider tokens and JWT private keys, each through HKDF with
 * its own purpose string, so no two purposes share a key.
 *
 * @module root-secret
 */
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as String from "effect/String";
import { Aead, Digest, Kdf, Mac, SecureRandom } from "effect/crypto";
import { Base64Url, Hex } from "effect/encoding";
import * as Cipher from "./Cipher.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import { optionalSecret } from "./OptionalSecretConfig.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { constantTimeHashEqual } from "./TokenHash.ts";

/** The purposes a key is derived for. */
export type Purpose =
  | "otp-pepper"
  | "password-pepper"
  | "pkce-verifier"
  | "totp-secret"
  | "oauth-tokens"
  | "jwt-private-key"
  | "sso-client-secret"
  | "client-network"
  | "audit-checkpoint"
  | "device-bound-session"
  | "ssf-authorization-header"
  | "digital-credential-request"
  | "digital-credential-subject";

const PURPOSES: ReadonlyArray<Purpose> = [
  "otp-pepper",
  "password-pepper",
  "pkce-verifier",
  "totp-secret",
  "oauth-tokens",
  "jwt-private-key",
  "sso-client-secret",
  "client-network",
  "audit-checkpoint",
  "device-bound-session",
  "ssf-authorization-header",
  "digital-credential-request",
  "digital-credential-subject",
];

/** The shortest root secret accepted, in UTF-8 bytes: 256 bits of hex or base64 text. */
export const MIN_ROOT_SECRET_BYTES = 32;

/** The environment variable {@link RootSecret.layerConfig} reads. */
export const ROOT_SECRET_ENV = "AUTH_SECRET";

/**
 * The environment variable {@link RootSecret.layerConfig} reads the previous
 * root secrets from, newest first and comma-separated, while a rotation is
 * under way.
 */
export const PREVIOUS_ROOT_SECRETS_ENV = "AUTH_SECRET_PREVIOUS";

/**
 * The root secret is missing, shorter than {@link MIN_ROOT_SECRET_BYTES} once
 * trimmed, or has fewer than eight distinct characters.
 */
export class RootSecretError extends Schema.TaggedError<
  RootSecretError,
  { readonly brand: unique symbol }
>()("RootSecretError", {
  message: Schema.String,
}) {}

const encoder = new TextEncoder();

/** The fewest distinct characters a secret may have: random hex has 16, a repeated character 1. */
const MIN_DISTINCT_CHARACTERS = 8;

/**
 * Why `secret` is too weak to key anything, or `None` when it is not:
 * fewer than {@link MIN_ROOT_SECRET_BYTES} UTF-8 bytes once surrounding
 * whitespace is trimmed, or fewer than eight distinct characters (thirty-two
 * spaces, one character repeated). A sanity check against placeholders and
 * empty-looking values, not an entropy estimate.
 *
 * @internal
 */
export const weakSecretProblem = (name: string, secret: string): Option.Option<string> => {
  if (encoder.encode(secret.trim()).length < MIN_ROOT_SECRET_BYTES) {
    return Option.some(
      `${name} must be at least ${MIN_ROOT_SECRET_BYTES} bytes; generate one with \`openssl rand -hex 32\``,
    );
  }
  if (Array.dedupe(Array.fromIterable(secret)).length < MIN_DISTINCT_CHARACTERS) {
    return Option.some(
      `${name} must not be one character repeated; generate one with \`openssl rand -hex 32\``,
    );
  }
  return Option.none();
};

/**
 * The hash a key is derived and used with: `sha256` keys are HKDF-SHA256 and
 * key HMAC-SHA256, `sha384` keys HKDF-SHA384 and HMAC-SHA384. The `cnsa2`
 * crypto profile writes under `sha384` keys; every other profile under
 * `sha256` ones.
 *
 * @since 0.13.0
 */
export type KeySuite = "sha256" | "sha384";

/**
 * The suite the profile `profile` writes under.
 *
 * @since 0.13.0
 */
export const keySuite = (profile: CryptoProfile.Profile): KeySuite =>
  profile === "cnsa2" ? "sha384" : "sha256";

const HKDF: Record<KeySuite, Kdf.Hkdf> = { sha256: Kdf.hkdfSha256, sha384: Kdf.hkdfSha384 };

/**
 * The HMAC algorithm a key of `suite` is used with.
 *
 * @since 0.13.0
 */
export const macAlgorithm: Record<KeySuite, Mac.Algorithm> = {
  sha256: Mac.hmacSha256,
  sha384: Mac.hmacSha384,
};

/** The HKDF info string; the version names the derivation (`v2` is HKDF-SHA384), not the data. */
const info = (suite: KeySuite, purpose: Purpose): Uint8Array =>
  encoder.encode(`effect-auth/${purpose}/${suite === "sha384" ? "v2" : "v1"}`);

/**
 * Derive the 32-byte key for `purpose` from `secret` under `suite`, empty
 * salt: HKDF-SHA256 with info `effect-auth/<purpose>/v1`, or HKDF-SHA384 with
 * `effect-auth/<purpose>/v2`.
 *
 * @since 0.13.0
 */
export const deriveKeyIn = (
  suite: KeySuite,
  secret: string,
  purpose: Purpose,
): Effect.Effect<Uint8Array, never, Kdf.Kdf> =>
  Kdf.Kdf.use((kdf) =>
    kdf.derive(HKDF[suite], encoder.encode(secret), {
      salt: new Uint8Array(0),
      length: 32,
      info: info(suite, purpose),
    }),
  ).pipe(Effect.orDie);

/**
 * Derive the 32-byte key for `purpose` from `secret` (HKDF-SHA256, empty
 * salt). Also derives the keys for the per-feature override secrets.
 */
export const deriveKey = (
  secret: string,
  purpose: Purpose,
): Effect.Effect<Uint8Array, never, Kdf.Kdf> => deriveKeyIn("sha256", secret, purpose);

/** Options for {@link RootSecret.layer}. */
export interface RootSecretOptions {
  /**
   * Read a stored TOTP secret, OAuth token or JWT private key that is neither
   * sealed (`v2.`) nor a legacy ciphertext as plaintext, as rows written before
   * the deployment encrypted them are (default `true`). Set it to `false` once
   * no such row remains, or from the start: an unsealed value is then refused,
   * so someone who can write the table but lacks the key cannot plant one.
   */
  readonly allowLegacyPlaintext?: boolean;
  /**
   * The secrets this one replaced, newest first. Everything is still sealed,
   * signed and peppered under the current secret; a sealed value, a JWT
   * private key, an OTP or a backup code written under a previous one keeps
   * opening and matching until that secret is dropped from the list. Each is
   * held to the same strength check as the current secret.
   */
  readonly previous?: ReadonlyArray<Redacted.Redacted | string>;
}

/** The server's root secret, as the keys derived from it. */
export class RootSecret extends Context.Service<
  RootSecret,
  {
    /** The 32-byte key for `purpose`, derived on first use and kept. */
    readonly key: (purpose: Purpose) => Effect.Effect<Uint8Array>;
    /**
     * The keys for `purpose` under the previous secrets, newest first: what
     * a value written before a rotation was keyed with. Omitted means none.
     */
    readonly previousKeys?: (purpose: Purpose) => Effect.Effect<ReadonlyArray<Uint8Array>>;
    /**
     * The `sha384` keys (HKDF-SHA384, info `effect-auth/<purpose>/v2`) the
     * `cnsa2` crypto profile writes under, and the previous secrets' ones,
     * newest first. Omitted, a keyed primitive built under `cnsa2` dies with
     * `CryptoProfileError`.
     */
    readonly sha384?: {
      readonly key: (purpose: Purpose) => Effect.Effect<Uint8Array>;
      readonly previousKeys: (purpose: Purpose) => Effect.Effect<ReadonlyArray<Uint8Array>>;
    };
    /**
     * Whether the sealers read a stored value that is neither sealed nor a
     * legacy ciphertext as plaintext, as a deployment that stored secrets
     * before it encrypted them needs. Omitted means `true`.
     */
    readonly allowLegacyPlaintext?: boolean;
  }
>()("@effect-auth/RootSecret") {
  /**
   * The root secret from a value. Fails with {@link RootSecretError} when it
   * is shorter than {@link MIN_ROOT_SECRET_BYTES} UTF-8 bytes once trimmed, or
   * has fewer than eight distinct characters. It builds
   * synchronously: each key is derived on its first use.
   */
  static readonly layer = (
    secret: Redacted.Redacted | string,
    options?: RootSecretOptions,
  ): Layer.Layer<RootSecret, RootSecretError> =>
    Layer.effect(
      RootSecret,
      make(Redacted.isRedacted(secret) ? Redacted.value(secret) : secret, options),
    );

  /**
   * The root secret from an effect run once, when the layer is built: a
   * secret fetched from a secret manager or unwrapped by a KMS, instead of
   * an environment variable. The result is held to the same checks as
   * {@link RootSecret.layer}, and rotation works as there: return the new
   * secret as `secret` and the ones it replaced as `previous`. The layer is
   * asynchronous, so build `Http.make`'s services with `Http.makeAsync`.
   *
   * To keep the root secret itself out of the process, implement
   * {@link RootSecret} directly: `key(purpose)` may answer a key the KMS
   * derives (a KMS HMAC over `effect-auth/<purpose>/v1`, say), since only the
   * per-purpose keys are used here.
   */
  static readonly layerEffect = <E, R>(
    acquire: Effect.Effect<
      { readonly secret: Redacted.Redacted | string } & RootSecretOptions,
      E,
      R
    >,
  ): Layer.Layer<RootSecret, RootSecretError | E, R> =>
    Layer.effect(
      RootSecret,
      Effect.flatMap(acquire, ({ secret, ...options }) =>
        make(Redacted.isRedacted(secret) ? Redacted.value(secret) : secret, options),
      ),
    );

  /**
   * The root secret from the `AUTH_SECRET` config value, which is required,
   * and the previous ones from `AUTH_SECRET_PREVIOUS` (optional, newest
   * first, comma-separated; set but empty fails).
   */
  static readonly layerConfig: Layer.Layer<RootSecret, RootSecretError | Config.ConfigError> =
    Layer.unwrap(
      Effect.gen(function* () {
        const secret = yield* Config.Redacted(ROOT_SECRET_ENV);
        const previous = yield* optionalSecret(PREVIOUS_ROOT_SECRETS_ENV);

        return RootSecret.layer(
          secret,
          Option.getOrUndefined(Option.map(previous, (list) => ({ previous: splitSecrets(list) }))),
        );
      }),
    );
}

/** A comma-separated list of secrets, each trimmed, the empty entries dropped. */
const splitSecrets = (list: Redacted.Redacted): ReadonlyArray<Redacted.Redacted> =>
  Array.filterMap(String.split(Redacted.value(list), ","), (entry) => {
    const trimmed = String.trim(entry);
    return String.isNonEmpty(trimmed) ? Result.succeed(Redacted.make(trimmed)) : Result.failVoid;
  });

/** Each purpose's key under `secret`, derived on first use and kept. */
const purposeKeys = (secret: string, suite: KeySuite) =>
  Effect.map(
    Effect.forEach(
      PURPOSES,
      (purpose) =>
        Effect.map(
          Effect.cached(PlatformCrypto.provide(deriveKeyIn(suite, secret, purpose))),
          (key) => [purpose, key] as const,
        ),
      { concurrency: "unbounded" },
    ),
    Record.fromEntries,
  );

type PurposeKeys = Readonly<Record<string, Effect.Effect<Uint8Array>>>;

const keyAt = (keys: PurposeKeys, purpose: Purpose): Effect.Effect<Uint8Array> =>
  Effect.suspend(() =>
    Option.getOrElse(Record.get(keys, purpose), () =>
      Effect.die(`The root secret has no key for ${purpose}`),
    ),
  );

/** Each set's key for a purpose, in order. */
const each = (sets: ReadonlyArray<PurposeKeys>) => (purpose: Purpose) =>
  Effect.all(
    Array.map(sets, (set) => keyAt(set, purpose)),
    { concurrency: "unbounded" },
  );

const make = (
  secret: string,
  options?: RootSecretOptions,
): Effect.Effect<typeof RootSecret.Service, RootSecretError> =>
  Effect.gen(function* () {
    const weak = weakSecretProblem(ROOT_SECRET_ENV, secret);
    if (Option.isSome(weak)) return yield* new RootSecretError({ message: weak.value });
    const previous = Array.map(options?.previous ?? [], (entry) =>
      Redacted.isRedacted(entry) ? Redacted.value(entry) : entry,
    );
    const problem = Array.findFirst(previous, (entry) =>
      weakSecretProblem(PREVIOUS_ROOT_SECRETS_ENV, entry),
    );
    if (Option.isSome(problem)) return yield* new RootSecretError({ message: problem.value });
    const keys = yield* purposeKeys(secret, "sha256");
    const previousKeys = yield* Effect.forEach(previous, (entry) => purposeKeys(entry, "sha256"), {
      concurrency: 1,
    });
    const sha384Keys = yield* purposeKeys(secret, "sha384");
    const previousSha384Keys = yield* Effect.forEach(
      previous,
      (entry) => purposeKeys(entry, "sha384"),
      { concurrency: 1 },
    );

    return RootSecret.of({
      key: (purpose) => keyAt(keys, purpose),
      previousKeys: each(previousKeys),
      sha384: {
        key: (purpose) => keyAt(sha384Keys, purpose),
        previousKeys: each(previousSha384Keys),
      },
      allowLegacyPlaintext: options?.allowLegacyPlaintext ?? true,
    });
  });

/**
 * The keys a value for one purpose may be keyed under in one suite: the
 * current secret's, then each previous secret's, newest first.
 *
 * @since 0.13.0
 */
export interface SuiteKeys {
  readonly suite: KeySuite;
  readonly key: Effect.Effect<Uint8Array>;
  readonly previousKeys: Effect.Effect<ReadonlyArray<Uint8Array>>;
}

const refuseSha384 = (purpose: Purpose) =>
  Effect.die(
    new CryptoProfile.CryptoProfileError({
      profile: "cnsa2",
      message: `The root secret has no SHA-384 keys, which the cnsa2 crypto profile keys ${purpose} under`,
    }),
  );

/**
 * How {@link keySets} reads.
 *
 * @since 0.13.0
 */
export interface KeySetOptions {
  /**
   * Also answer the suite the profile does not write in, last, where its keys
   * are available: what a long-lived value keyed while another profile was in
   * force (a sealed secret, a peppered password, a JWT private key, an audit
   * checkpoint) was keyed under. Default `false`.
   */
  readonly readAll?: boolean;
}

/**
 * The key sets for `purpose`, the one the crypto profile in force writes
 * under first: under `cnsa2` the `sha384` keys and then the `sha256` ones,
 * which values written before the switch were keyed under; under any other
 * profile the `sha256` keys alone, and with `readAll` the `sha384` ones after
 * them when the root secret has them. Dies with `CryptoProfileError` under
 * `cnsa2` when the root secret has no `sha384` keys.
 *
 * @since 0.13.0
 */
export const keySets = (
  purpose: Purpose,
  options?: KeySetOptions,
): Effect.Effect<Array.NonEmptyReadonlyArray<SuiteKeys>, never, RootSecret> =>
  Effect.gen(function* () {
    const rootSecret = yield* RootSecret;
    const sha256: SuiteKeys = {
      suite: "sha256",
      key: rootSecret.key(purpose),
      previousKeys: rootSecret.previousKeys?.(purpose) ?? Effect.succeed([]),
    };
    const sha384 = Option.map(Option.fromUndefinedOr(rootSecret.sha384), (keys): SuiteKeys => ({
      suite: "sha384",
      key: keys.key(purpose),
      previousKeys: keys.previousKeys(purpose),
    }));
    if (keySuite(yield* CryptoProfile.CryptoProfile) === "sha256") {
      return options?.readAll === true && Option.isSome(sha384) ? [sha256, sha384.value] : [sha256];
    }
    if (Option.isNone(sha384)) return yield* refuseSha384(purpose);

    return [sha384.value, sha256];
  });

/**
 * The key sets of a per-feature override secret for `purpose`, derived as
 * the root secret's are and ordered as {@link keySets} orders them; an
 * override has no previous secrets.
 *
 * @since 0.13.0
 */
export const overrideKeySets = (
  secret: string,
  purpose: Purpose,
  options?: KeySetOptions,
): Effect.Effect<Array.NonEmptyReadonlyArray<SuiteKeys>, never, Kdf.Kdf> =>
  Effect.gen(function* () {
    const context = yield* Effect.context<Kdf.Kdf>();
    const keys = (suite: KeySuite): Effect.Effect<SuiteKeys> =>
      Effect.map(
        Effect.cached(Effect.provideContext(deriveKeyIn(suite, secret, purpose), context)),
        (key) => ({ suite, key, previousKeys: Effect.succeed([]) }),
      );
    const sha256 = yield* keys("sha256");
    if (keySuite(yield* CryptoProfile.CryptoProfile) === "sha384") {
      return [yield* keys("sha384"), sha256];
    }

    return options?.readAll === true ? [sha256, yield* keys("sha384")] : [sha256];
  });

/** The keys of one set, its current key first. */
const keysOf = (set: SuiteKeys) =>
  Effect.map(Effect.all([set.key, set.previousKeys], { concurrency: 1 }), ([current, previous]) =>
    Array.map(Array.prepend(previous, current), (key) => ({ suite: set.suite, key })),
  );

/**
 * Every key in `sets`, in order: each set's current key, then its previous ones.
 *
 * @since 0.13.0
 */
export const everyKey = ([head, ...tail]: Array.NonEmptyReadonlyArray<SuiteKeys>) =>
  Effect.gen(function* () {
    const first = yield* keysOf(head);
    const rest = yield* Effect.forEach(tail, keysOf, { concurrency: 1 });

    return Array.appendAll(first, Array.flatten(rest));
  });

/** The HMAC of `suite` under `bytes`, the key imported on first use. */
const macUnder = (
  mac: typeof Mac.Mac.Service,
  suite: KeySuite,
  bytes: Effect.Effect<Uint8Array>,
): Effect.Effect<(data: Uint8Array) => Effect.Effect<Uint8Array>> =>
  Effect.map(
    Effect.cached(Effect.orDie(Effect.flatMap(bytes, (raw) => Mac.key(macAlgorithm[suite], raw)))),
    (key) => (data) => Effect.orDie(Effect.flatMap(key, (value) => mac.sign(value, data))),
  );

/** The HMAC the profile writes with, under the current key for `purpose`, imported on first use. */
const macWith = (
  purpose: Purpose,
): Effect.Effect<
  { readonly suite: KeySuite; readonly sign: (data: Uint8Array) => Effect.Effect<Uint8Array> },
  never,
  RootSecret | Mac.Mac
> =>
  Effect.gen(function* () {
    const [first] = yield* keySets(purpose);

    return { suite: first.suite, sign: yield* macUnder(yield* Mac.Mac, first.suite, first.key) };
  });

/** A MAC and the suite of the key it was made under. */
interface SuiteMac {
  readonly suite: KeySuite;
  readonly digest: Uint8Array;
}

/**
 * The HMAC under every key of {@link keySets} for `purpose`, the one the
 * profile writes with first; the previous keys are read on first use.
 */
const macsWith = (
  purpose: Purpose,
): Effect.Effect<
  (data: Uint8Array) => Effect.Effect<Array.NonEmptyReadonlyArray<SuiteMac>>,
  never,
  RootSecret | Mac.Mac
> =>
  Effect.gen(function* () {
    const mac = yield* Mac.Mac;
    const sets = yield* keySets(purpose);
    const [first] = sets;
    const current = yield* macUnder(mac, first.suite, first.key);
    const rest = yield* Effect.cached(
      Effect.flatMap(everyKey(sets), (all) =>
        Effect.forEach(
          Array.drop(all, 1),
          (entry) =>
            Effect.map(macUnder(mac, entry.suite, Effect.succeed(entry.key)), (sign) => ({
              suite: entry.suite,
              sign,
            })),
          { concurrency: 1 },
        ),
      ),
    );

    return (data) =>
      Effect.gen(function* () {
        const others = yield* Effect.forEach(
          yield* rest,
          (entry) => Effect.map(entry.sign(data), (digest) => ({ suite: entry.suite, digest })),
          { concurrency: "unbounded" },
        );

        return Array.prepend(others, { suite: first.suite, digest: yield* current(data) });
      });
  });

/**
 * The HMAC under the `device-bound-session` key: the current key's tag
 * first, then each previous secret's, newest first. Device-bound session
 * challenges and bound cookies are signed with the first and accepted under
 * any (`DeviceBoundSession.ts`).
 */
export const deviceBoundSessionMacs: Effect.Effect<
  (data: Uint8Array) => Effect.Effect<Array.NonEmptyReadonlyArray<Uint8Array>>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macsWith("device-bound-session"),
  (macs) => (data) =>
    Effect.map(
      macs(data),
      Array.map((mac) => mac.digest),
    ),
);

/**
 * A peppered digest as it is stored: bare hex for HMAC-SHA256, and
 * `sha384:<hex>` for HMAC-SHA384, so the two never compare equal.
 */
const pepperText = ({ suite, digest }: SuiteMac): string =>
  suite === "sha384" ? `sha384:${Hex.encode(digest)}` : Hex.encode(digest);

/**
 * The keyed digest of a short secret (an OTP, a backup code): hex
 * HMAC-SHA256 under the root secret's `otp-pepper` key (in the `cnsa2`
 * profile HMAC-SHA384 under its `sha384` key, written `sha384:<hex>`), so a
 * database read alone cannot brute-force it.
 */
export const pepperHasher: Effect.Effect<
  (secret: string) => Effect.Effect<string>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macWith("otp-pepper"),
  ({ suite, sign }) =>
    (secret: string) =>
      Effect.map(sign(encoder.encode(secret)), (digest) => pepperText({ suite, digest })),
);

/**
 * The keyed digest of a client's coarse network (`ClientIP.networkPrefix`):
 * base64url HMAC under the root secret's `client-network` key (HMAC-SHA384
 * in the `cnsa2` profile, HMAC-SHA256 otherwise), so a session row tells two
 * networks apart without naming either. A /24 is only 2^24 values, so a bare
 * digest would be reversible.
 *
 * @since 0.13.0
 */
export const networkHasher: Effect.Effect<
  (network: string) => Effect.Effect<string>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macWith("client-network"),
  ({ sign }) =>
    (network: string) =>
      Effect.map(sign(encoder.encode(network)), Base64Url.encode),
);

/**
 * Every digest a stored short secret may have been written as: the
 * {@link pepperHasher} digest under the current secret first, then under
 * each previous secret, newest first, and in the `cnsa2` profile the
 * HMAC-SHA256 ones after the HMAC-SHA384 ones. A comparison checks them all.
 */
export const pepperCandidates: Effect.Effect<
  (secret: string) => Effect.Effect<Array.NonEmptyReadonlyArray<string>>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macsWith("otp-pepper"),
  (sign) => (secret: string) => Effect.map(sign(encoder.encode(secret)), Array.map(pepperText)),
);

/**
 * Every digest a wallet credential's subject may be linked under, the current
 * key's first: hex HMAC under the `digital-credential-subject` key, so a link
 * row never holds the document number it was made from.
 *
 * @since 0.21.0
 */
export const credentialSubjectDigests: Effect.Effect<
  (subject: string) => Effect.Effect<Array.NonEmptyReadonlyArray<string>>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macsWith("digital-credential-subject"),
  (sign) => (subject: string) => Effect.map(sign(encoder.encode(subject)), Array.map(pepperText)),
);

/** One password pepper key: its public id, its suite and the HMAC under it. */
export interface PasswordPepperKey {
  /** Eight hex characters naming the key, written beside a peppered hash. */
  readonly id: string;
  /** The suite the key was derived in, and so the HMAC it keys. */
  readonly suite: KeySuite;
  /** The HMAC of `data` under the key: HMAC-SHA256, or HMAC-SHA384 for a `sha384` key. */
  readonly mac: (data: Uint8Array) => Effect.Effect<Uint8Array>;
}

const PEPPER_KEY_ID_LABEL = encoder.encode("effect-auth/password-pepper/key-id");

const pepperKey = (
  mac: typeof Mac.Mac.Service,
  suite: KeySuite,
  bytes: Effect.Effect<Uint8Array>,
): Effect.Effect<Effect.Effect<PasswordPepperKey>> =>
  Effect.flatMap(macUnder(mac, suite, bytes), (sign) =>
    Effect.cached(
      Effect.map(sign(PEPPER_KEY_ID_LABEL), (label) => ({
        id: Hex.encode(label.subarray(0, 4)),
        suite,
        mac: sign,
      })),
    ),
  );

const pepperKeysUnder = Effect.fn("RootSecret.passwordPepperKeys")(function* (
  mac: typeof Mac.Mac.Service,
) {
  const sets = yield* keySets("password-pepper", { readAll: true });
  const [first] = sets;
  const current = yield* pepperKey(mac, first.suite, first.key);
  return yield* Effect.cached(
    Effect.gen(function* () {
      const all = yield* everyKey(sets);
      const previous = yield* Effect.forEach(
        Array.drop(all, 1),
        (entry) => Effect.flatten(pepperKey(mac, entry.suite, Effect.succeed(entry.key))),
        { concurrency: 1 },
      );

      return Array.prepend(previous, yield* current);
    }),
  );
});

/**
 * The password pepper keys (the root secret's `password-pepper` purpose):
 * the one the profile writes under first, then the rest ({@link keySets}),
 * each derived on first use. A key's id is a MAC of a fixed label under it,
 * so a stored hash names the key it was peppered under without revealing it.
 */
export const passwordPepperKeys: Effect.Effect<
  Effect.Effect<Array.NonEmptyReadonlyArray<PasswordPepperKey>>,
  never,
  RootSecret | Mac.Mac
> = Mac.Mac.use(pepperKeysUnder);

/**
 * Whether `secret` is what the stored `digest` was peppered from, under the
 * current secret or any previous one. Every candidate is compared in
 * constant time, so the answer takes as long whichever matched.
 */
export const pepperMatcher: Effect.Effect<
  (secret: string, digest: string) => Effect.Effect<boolean>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  pepperCandidates,
  (candidates) => (secret: string, digest: string) =>
    Effect.map(candidates(secret), (all) =>
      Array.reduce(all, false, (matched, candidate) =>
        constantTimeHashEqual(digest, candidate) ? true : matched,
      ),
    ),
);

/**
 * The PKCE `code_verifier` for an OAuth `state`, derived rather than stored:
 * base64url HMAC-SHA256 of the raw state under the `pkce-verifier` key (43
 * characters, within RFC 7636's 43 to 128), or HMAC-SHA384 under its `sha384`
 * key in the `cnsa2` profile (64 characters).
 */
export const pkceVerifier: Effect.Effect<
  (state: string) => Effect.Effect<string>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macWith("pkce-verifier"),
  ({ sign }) =>
    (state: string) =>
      Effect.map(sign(encoder.encode(state)), Base64Url.encode),
);

/**
 * How a feature encrypts what it stores: the root secret's key for its
 * purpose by default, an override secret (whose key is derived the same way,
 * and whose earlier ciphertexts still open), or a custom cipher.
 */
export type Encryption =
  | { readonly secret: Redacted.Redacted }
  | { readonly cipher: Cipher.TokenCipher };

/** The {@link Cipher.SecretSealer} for `purpose` under `encryption`. */
export const sealerFor = (
  purpose: Purpose,
  encryption?: Encryption,
): Effect.Effect<
  Cipher.SecretSealer,
  never,
  RootSecret | Aead.Aead | Digest.Digest | Kdf.Kdf | SecureRandom.SecureRandom
> =>
  Effect.gen(function* () {
    if (encryption !== undefined && "cipher" in encryption) {
      return Cipher.cipherSealer(encryption.cipher);
    }
    const rootSecret = yield* RootSecret;
    const allowLegacyPlaintext = rootSecret.allowLegacyPlaintext ?? true;
    // Dies under cnsa2 without SHA-384 keys; a `v3.` value opens under them whatever the profile.
    const [{ suite: sealIn }] = yield* keySets(purpose);
    if (encryption === undefined) {
      return yield* Cipher.secretSealer({
        key: rootSecret.key(purpose),
        ...(rootSecret.previousKeys !== undefined && {
          previousKeys: rootSecret.previousKeys(purpose),
        }),
        ...(rootSecret.sha384 !== undefined && {
          sha384: {
            key: rootSecret.sha384.key(purpose),
            previousKeys: rootSecret.sha384.previousKeys(purpose),
          },
        }),
        sealIn,
        purpose,
        allowLegacyPlaintext,
      });
    }
    const secret = Redacted.value(encryption.secret);
    // A weak override secret is not refused: rows already sealed under it would have no way
    // back, since nothing reseals them under another key.
    const weak = weakSecretProblem(`the ${purpose} override secret`, secret);
    if (Option.isSome(weak)) {
      yield* Effect.logWarning(
        `${weak.value}. What it seals can be brute-forced from a copy of the database; a new deployment should omit the override and use AUTH_SECRET.`,
      );
    }
    return yield* Cipher.secretSealer({
      key: deriveKey(secret, purpose),
      sha384: { key: deriveKeyIn("sha384", secret, purpose) },
      sealIn,
      purpose,
      legacy: Cipher.aes256GcmCipher(secret),
      allowLegacyPlaintext,
    });
  });
