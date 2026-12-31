/**
 * The device authorization grant (RFC 8628): a registered client gets a
 * `device_code` and a short `user_code`, and polls while the user reviews the
 * client and scopes on another device and approves. The session records the
 * client and scopes.
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Digest, SecureRandom } from "effect/crypto";
import * as Errors from "./Errors.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import type * as Types from "./Types.ts";
import {
  CREDENTIAL_CLASS_ATTRIBUTE,
  DEVICE_GRANT_ATTRIBUTE,
  isImpersonationSession,
  sessionCredentialClass,
} from "./Types.ts";
import { SessionService } from "./SessionService.ts";
import { PresentedDpopKey } from "./SessionBinding.ts";
import type { HookError } from "./Hooks.ts";
import { locateByToken, lookupByToken, tokenDigests, tokenHasher } from "./TokenHash.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { lifetime } from "./Lifetime.ts";

/** Lifecycle status of a device authorization request. */
export type DeviceAuthorizationStatus = "pending" | "approved" | "denied";

/**
 * A stored device authorization request. `lastPolledAt` is
 * {@link NEVER_POLLED} until the device's first accepted poll.
 */
export interface DeviceAuthorizationRecord {
  readonly deviceCode: string;
  readonly userCode: string;
  /** The registered client that began the request. */
  readonly clientId: string;
  /** The scopes it asked for, each one the client is registered for. */
  readonly scopes: readonly string[];
  readonly status: DeviceAuthorizationStatus;
  /** The user who approved or denied the request. */
  readonly userId?: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
  readonly lastPolledAt: DateTime.Utc;
  readonly interval: number;
}

/** The `lastPolledAt` of a request no poll has reached yet: the epoch. */
export const NEVER_POLLED: DateTime.Utc = DateTime.makeUnsafe(0);

/** The user's decision on a pending request, as {@link DeviceAuthorizationStore.settle} records it. */
export interface DeviceDecision {
  readonly status: "approved" | "denied";
  readonly userId: string;
}

/**
 * The one field a poll writes: the time of an accepted poll, or the
 * escalated interval after a `slow_down`.
 */
export type DevicePollTouch =
  | { readonly lastPolledAt: DateTime.Utc }
  | { readonly interval: number };

/** Persistence for device authorization requests. */
export class DeviceAuthorizationStore extends Context.Service<
  DeviceAuthorizationStore,
  {
    readonly create: (
      record: DeviceAuthorizationRecord,
    ) => Effect.Effect<DeviceAuthorizationRecord, Errors.AuthError>;
    readonly getByDeviceCode: (
      deviceCode: string,
    ) => Effect.Effect<Option.Option<DeviceAuthorizationRecord>, Errors.AuthError>;
    readonly getByUserCode: (
      userCode: string,
    ) => Effect.Effect<Option.Option<DeviceAuthorizationRecord>, Errors.AuthError>;
    /**
     * Atomically record a decision: if the record the user-code digest names
     * is `"pending"` and `expiresAt >= now`, set its `status` and `userId` and
     * return the updated record; otherwise return `None` and change nothing.
     * One conditional write (`UPDATE … WHERE status = 'pending' AND expires_at
     * >= ? RETURNING`), so a decision is never overwritten: of two concurrent
     * decisions only one lands, and a denial can never become an approval.
     */
    readonly settle: (
      userCode: string,
      decision: DeviceDecision,
      now: DateTime.Utc,
    ) => Effect.Effect<Option.Option<DeviceAuthorizationRecord>, Errors.AuthError>;
    /**
     * Write only the given poll field of an existing record and return the
     * record as it now stands (its current `status` included), or `None` when
     * it is gone. Never writes `status` or `userId`, so a poll racing a
     * decision cannot undo it.
     */
    readonly touch: (
      deviceCode: string,
      touch: DevicePollTouch,
    ) => Effect.Effect<Option.Option<DeviceAuthorizationRecord>, Errors.AuthError>;
    readonly delete: (deviceCode: string) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Delete every request `userId` decided, approved or denied, so an
     * approved code nobody has polled yet mints no session once its approver
     * is evicted (a first proof of their address, a password reset, a ban).
     * Pending requests name no user and stay.
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Atomically consume an approved record: if the record exists and its status
     * is `"approved"`, delete it and return it; otherwise return `None`.
     * Implementations must make the read-then-delete atomic (e.g. a conditional
     * delete or compare-and-swap) so that two concurrent polls on the same
     * approved code each see at most one win.
     */
    readonly claimApproval: (
      deviceCode: string,
    ) => Effect.Effect<Option.Option<DeviceAuthorizationRecord>, Errors.AuthError>;
  }
>()("@effect-auth/DeviceAuthorizationStore") {}

/** RFC 8628 polling errors, mapped to the standard OAuth `error` codes. */
export class DevicePollError extends Schema.TaggedError<
  DevicePollError,
  { readonly brand: unique symbol }
>()("DevicePollError", {
  error: Schema.Literals([
    "authorization_pending",
    "slow_down",
    "expired_token",
    "access_denied",
    "invalid_grant",
  ]),
  message: Schema.String,
}) {}

/** Raised when a user code is unknown, expired or already decided at lookup, approve or deny time. */
export class DeviceCodeError extends Schema.TaggedError<
  DeviceCodeError,
  { readonly brand: unique symbol }
>()("DeviceCodeError", {
  message: Schema.String,
}) {}

/**
 * Raised when a device authorization request names a client that is not
 * registered (`invalid_client`) or a scope the client is not registered for
 * (`invalid_scope`), the OAuth error codes RFC 8628 §3.2 answers with.
 */
export class DeviceClientError extends Schema.TaggedError<
  DeviceClientError,
  { readonly brand: unique symbol }
>()("DeviceClientError", {
  error: Schema.Literals(["invalid_client", "invalid_scope"]),
  message: Schema.String,
}) {}

/**
 * The user-code settings would make codes guessable: `userCodeAlphabet` has a
 * character outside `A-Z0-9` (lookup upper-cases and strips everything else,
 * so such codes collide), a repeated character or fewer than two, or
 * `userCodeLength` × log2(alphabet size) is under {@link MIN_USER_CODE_BITS}.
 * Thrown when the layer is built, so the app fails to start.
 */
export class DeviceUserCodeConfigError extends Schema.TaggedError<
  DeviceUserCodeConfigError,
  { readonly brand: unique symbol }
>()("DeviceUserCodeConfigError", {
  message: Schema.String,
}) {}

/**
 * The least entropy a user code may carry, in bits. The default (8 characters
 * from 30) carries about 39; RFC 8628 §6.1's example (8 from 20) about 34.
 */
export const MIN_USER_CODE_BITS = 32;

/** A client allowed to start the device grant. */
export interface DeviceClient {
  /** The `clientId` the device sends. */
  readonly id: string;
  /** The name the verification page shows the user. */
  readonly name: string;
  /** The scopes it may ask for. Default none. */
  readonly scopes?: readonly string[];
}

/** Configuration for {@link DeviceAuthorizationService}. */
export interface DeviceAuthorizationConfig {
  /** URL where the user enters their code. Shown to the device. */
  readonly verificationUri: string;
  /**
   * The clients that may start a request. A request naming any other client
   * is refused with `invalid_client`, and one asking for a scope its client is
   * not registered for with `invalid_scope`. A request begun by a client that
   * is later removed can no longer be looked up, approved or redeemed.
   */
  readonly clients: ReadonlyArray<DeviceClient>;
  /** Request lifetime (a number is milliseconds). Default `"30 minutes"`. */
  readonly expiresIn?: Duration.Input;
  /**
   * Minimum polling interval, in whole seconds (RFC 8628 counts it in
   * seconds; a number is milliseconds, so `5000` or `"5 seconds"`). Default
   * `"5 seconds"`.
   */
  readonly interval?: Duration.Input;
  /**
   * Number of user-code characters (grouped in two halves). Default 8. With
   * the alphabet it must give at least {@link MIN_USER_CODE_BITS} bits.
   */
  readonly userCodeLength?: number;
  /**
   * Alphabet for the user code (ambiguous characters excluded by default):
   * distinct characters from `A-Z0-9` only, since a code is looked up
   * upper-cased with everything else stripped.
   */
  readonly userCodeAlphabet?: string;
  /**
   * Accept that the user-code limit may be off. Default `false`.
   *
   * The HTTP layer limits lookups and decisions to 10 per signed-in caller per
   * 15 minutes (RFC 8628 §5.2) through the `RateLimiter` in `services`, beside
   * the per-address endpoint limit. The limit counts as configured whenever
   * this service is in `services`, so without a `RateLimiter`, `Http.make`
   * throws `RateLimiterConfigError`, and the lookup and decision endpoints
   * served outside `Http.make` refuse every request with `429`.
   *
   * With `true`, they run without the limit when no `RateLimiter` is in
   * `services`. A `RateLimiter` in `services` still applies the limit. Prefer
   * adding a `RateLimiter`: without the limit, a signed-in caller can try user
   * codes as fast as the address limit allows.
   */
  readonly allowMissingRateLimiter?: boolean;
}

/** What {@link DeviceAuthorizationService.begin} takes: the registered client and the scopes it asks for. */
export interface DeviceBeginInput {
  readonly clientId: string;
  readonly scopes?: readonly string[];
}

/**
 * What a device shows and polls with after {@link DeviceAuthorizationService.begin}. `expiresIn` and `interval` are in seconds.
 */
export interface DeviceBeginResult {
  readonly deviceCode: string;
  readonly userCode: string;
  readonly verificationUri: string;
  /**
   * `verificationUri` with the user code as its `user_code` query parameter
   * (RFC 8628 §3.3.1), for a QR code or a link the user need not type into.
   */
  readonly verificationUriComplete: string;
  readonly expiresIn: number;
  readonly interval: number;
}

/**
 * A request as the verification page shows it: which client asks, for which
 * scopes, and its status. `id` is the stored device-code digest, never the
 * device code.
 */
export interface DeviceAuthorizationRequest {
  readonly id: string;
  readonly clientId: string;
  readonly clientName: string;
  readonly scopes: readonly string[];
  readonly status: DeviceAuthorizationStatus;
  readonly expiresAt: DateTime.Utc;
}

/** The user and session a device receives once its request is approved. */
export interface DevicePollResult {
  readonly user: Types.User;
  readonly session: Types.Session;
  /** The raw session token, the credential the client presents; `session.id` is its digest. */
  readonly token: string;
  /** The client and scopes the session was granted to, as recorded on it. */
  readonly grant: DeviceGrant;
}

/**
 * The device scope that lets a device session create an API key, which the
 * HTTP API otherwise allows only an interactive session. A client asks for it
 * only when registered for it (`DeviceClient.scopes`), and the user sees it on
 * the verification page before approving, so a CLI can sign in through the
 * device grant and trade its session for a key. It never lets the session
 * update a key: widening one still takes an interactive session.
 *
 * @since 0.12.0
 * @category constants
 */
export const API_KEY_CREATE_SCOPE = "api-keys:create";

/** The client and scopes a device session was granted to. */
export interface DeviceGrant {
  readonly clientId: string;
  readonly scopes: readonly string[];
}

const decodeDeviceGrant = Schema.decodeUnknownOption(
  Schema.Struct({ clientId: Schema.String, scopes: Schema.Array(Schema.String) }),
);

/**
 * The device grant a session was issued under, or `None` for a session issued
 * any other way. An app restricts what a device session may do by reading it.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import * as Option from "effect/Option"
 * import { deviceGrantOf } from "@thomasfosterau/effect-auth/DeviceAuthorization"
 * import * as DateTime from "effect/DateTime"
 *
 * const session = {
 *   id: "digest",
 *   userId: "u-1",
 *   expiresAt: DateTime.nowUnsafe(),
 *   createdAt: DateTime.nowUnsafe(),
 *   lastActivityAt: DateTime.nowUnsafe(),
 *   attributes: { deviceGrant: { clientId: "cli", scopes: ["read"] } },
 * }
 * assert.deepEqual(deviceGrantOf(session), Option.some({ clientId: "cli", scopes: ["read"] }))
 * assert.equal(Option.isNone(deviceGrantOf({ ...session, attributes: {} })), true)
 * ```
 */
export const deviceGrantOf = (session: Types.Session): Option.Option<DeviceGrant> =>
  decodeDeviceGrant(session.attributes[DEVICE_GRANT_ATTRIBUTE]);

/**
 * Whether `session` was issued by a device grant that includes
 * {@link API_KEY_CREATE_SCOPE}.
 *
 * @since 0.12.0
 * @category predicates
 */
export const mayCreateApiKey = (session: Types.Session): boolean =>
  Option.exists(deviceGrantOf(session), (grant) => grant.scopes.includes(API_KEY_CREATE_SCOPE));

/**
 * The RFC 8628 device authorization grant: a registered client begins a
 * request, the signed-in user looks up its code to see the client and scopes
 * and approves or denies it, and the device polls for a session that records
 * the client and scopes.
 *
 * Requires `DeviceAuthorizationStore` and `SessionService`.
 */
export class DeviceAuthorizationService extends Context.Service<
  DeviceAuthorizationService,
  {
    /** Start a device authorization request for a registered client. */
    readonly begin: (
      input: DeviceBeginInput,
    ) => Effect.Effect<DeviceBeginResult, DeviceClientError | Errors.AuthError>;

    /**
     * Poll for completion. Returns a session once approved; otherwise fails with
     * the RFC 8628 error (`authorization_pending`, `slow_down`, `expired_token`,
     * `access_denied`). With `clientId` (RFC 8628 §3.4's `client_id`), a device
     * code issued to another client fails with `invalid_grant` and changes
     * nothing.
     */
    readonly poll: (
      deviceCode: string,
      clientId?: string,
    ) => Effect.Effect<
      DevicePollResult,
      | DevicePollError
      | Errors.AuthError
      | Errors.SessionNotFoundError
      | Errors.SessionExpiredError
      | Errors.UserNotFoundError
      | HookError
    >;

    /**
     * The pending request a user code names, with its client and scopes, for
     * the verification page to show before the user decides.
     */
    readonly lookup: (
      userCode: string,
    ) => Effect.Effect<DeviceAuthorizationRequest, DeviceCodeError | Errors.AuthError>;

    /**
     * Approve a pending user code on behalf of `approver`, the session of the
     * signed-in user on the verification page. The grant is recorded for
     * `approver.userId`. An approval mints a session for that user, so it must
     * come from an interactive sign-in: an impersonation fails with
     * `ImpersonationForbiddenError` and a machine-class session (another
     * device grant's) with `InteractiveSessionRequiredError`, before the code
     * is read.
     */
    readonly approve: (
      userCode: string,
      approver: Types.Session,
    ) => Effect.Effect<
      DeviceAuthorizationRequest,
      | DeviceCodeError
      | Errors.ImpersonationForbiddenError
      | Errors.InteractiveSessionRequiredError
      | Errors.AuthError
    >;

    /** Deny a pending user code as `userId` (called from an authenticated verification page). */
    readonly deny: (
      userCode: string,
      userId: string,
    ) => Effect.Effect<DeviceAuthorizationRequest, DeviceCodeError | Errors.AuthError>;

    /**
     * `true` when the service was built with
     * {@link DeviceAuthorizationConfig.allowMissingRateLimiter}. The HTTP layer
     * reads it to decide whether lookups and decisions may run without a
     * `RateLimiter`. Absent means `false`.
     */
    readonly allowMissingRateLimiter?: boolean;
  }
>()("@effect-auth/DeviceAuthorizationService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: DeviceAuthorizationConfig) =>
    Layer.effect(DeviceAuthorizationService, make(config)).pipe(
      Layer.provide(PlatformCrypto.layer),
    );
}

const DEFAULT_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ0123456789";

/** Generate a random code by drawing each character via unbiased rejection sampling. */
const randomCode = (
  crypto: typeof SecureRandom.SecureRandom.Service,
  length: number,
  alphabet: string,
): Effect.Effect<string> =>
  Effect.replicateEffect(
    Effect.map(crypto.intBetween(0, alphabet.length, { halfOpen: true }), (index) =>
      alphabet.charAt(index),
    ),
    length,
    { concurrency: 1 },
  ).pipe(Effect.map((chars) => chars.join("")));

/** Format a raw code as two dash-separated halves, e.g. `BDWM-HQPK`. */
const formatUserCode = (raw: string): string => {
  const half = Math.ceil(raw.length / 2);
  return `${raw.slice(0, half)}-${raw.slice(half)}`;
};

/** Why the user-code settings are refused, if they are. */
const userCodeProblem = (length: number, alphabet: string): Option.Option<string> => {
  if (!/^[A-Z0-9]*$/.test(alphabet)) {
    return Option.some("DeviceAuthorizationConfig.userCodeAlphabet may hold only A-Z and 0-9");
  }
  const size = Array.dedupe(Array.fromIterable(alphabet)).length;
  if (size !== alphabet.length || size < 2) {
    return Option.some(
      "DeviceAuthorizationConfig.userCodeAlphabet needs at least two distinct characters",
    );
  }
  return Number.isInteger(length) && length * Math.log2(size) >= MIN_USER_CODE_BITS
    ? Option.none()
    : Option.some(
        `DeviceAuthorizationConfig.userCodeLength must be a whole number giving at least ${MIN_USER_CODE_BITS} bits with the alphabet`,
      );
};

/** The user-code settings, or a {@link DeviceUserCodeConfigError} thrown at build. */
const checkUserCode = (length: number, alphabet: string): void => {
  const problem = userCodeProblem(length, alphabet);
  if (Option.isSome(problem)) {
    throw new DeviceUserCodeConfigError({ message: problem.value });
  }
};

/** Normalize a user code for lookup (uppercase, strip non-alphanumerics). */
export const normalizeUserCode = (code: string): string =>
  code.toUpperCase().replace(/[^A-Z0-9]/g, "");

/** `verificationUri` with `user_code` added to its query (RFC 8628 §3.3.1). */
const completeVerificationUri = (verificationUri: string, userCode: string): string =>
  `${verificationUri}${verificationUri.includes("?") ? "&" : "?"}user_code=${encodeURIComponent(userCode)}`;

const invalidCode = () => new DeviceCodeError({ message: "Invalid or expired code" });

const make = (
  config: DeviceAuthorizationConfig,
): Effect.Effect<
  typeof DeviceAuthorizationService.Service,
  never,
  DeviceAuthorizationStore | SessionService | SecureRandom.SecureRandom | Digest.Digest
> =>
  Effect.gen(function* () {
    const expiresIn = yield* lifetime(
      "DeviceAuthorizationConfig.expiresIn",
      "30 minutes",
      config.expiresIn,
    );
    const interval =
      (yield* lifetime("DeviceAuthorizationConfig.interval", "5 seconds", config.interval, {
        allowZero: true,
        wholeSeconds: true,
      })) / 1000;
    const userCodeLength = config.userCodeLength ?? 8;
    const alphabet = config.userCodeAlphabet ?? DEFAULT_ALPHABET;
    yield* Effect.sync(() => checkUserCode(userCodeLength, alphabet));
    const findClient = (clientId: string): Option.Option<DeviceClient> =>
      Array.findFirst(config.clients, (client) => client.id === clientId);

    const store = yield* DeviceAuthorizationStore;
    const sessionManager = yield* SessionService;
    const crypto = yield* SecureRandom.SecureRandom;
    const hashToken = yield* tokenHasher;
    const digests = yield* tokenDigests;

    const generateDeviceCode = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    /** The request as the verification page shows it; refused once its client is gone. */
    const described = (
      record: DeviceAuthorizationRecord,
    ): Effect.Effect<DeviceAuthorizationRequest, DeviceCodeError> =>
      Option.match(findClient(record.clientId), {
        onNone: () => Effect.fail(invalidCode()),
        onSome: (client) =>
          Effect.succeed({
            id: record.deviceCode,
            clientId: client.id,
            clientName: client.name,
            scopes: record.scopes,
            status: record.status,
            expiresAt: record.expiresAt,
          }),
      });

    /** Record the user's decision on the pending request a user code names. */
    const decide = (userCode: string, decision: DeviceDecision) =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;
        const settled = yield* lookupByToken(digests, (digest) =>
          store.settle(digest, decision, now),
        )(normalizeUserCode(userCode));
        // A request whose client was removed since is refused here, and its
        // poll answers `expired_token` whatever was recorded.
        return yield* Option.match(settled, {
          onNone: () => Effect.fail(invalidCode()),
          onSome: described,
        });
      });

    return {
      begin: Effect.fn("DeviceAuthorizationService.begin")(function* (input: DeviceBeginInput) {
        const found = findClient(input.clientId);
        if (Option.isNone(found)) {
          return yield* new DeviceClientError({
            error: "invalid_client",
            message: "Unknown client",
          });
        }
        const client = found.value;
        const scopes = Array.dedupe(input.scopes ?? []);
        const allowed = client.scopes ?? [];
        if (!scopes.every((scope) => allowed.includes(scope))) {
          return yield* new DeviceClientError({
            error: "invalid_scope",
            message: "The client is not registered for the requested scope",
          });
        }

        const rawDeviceCode = yield* generateDeviceCode();
        const rawUserCode = yield* randomCode(crypto, userCodeLength, alphabet);
        const userCode = formatUserCode(rawUserCode);
        const normalizedUserCode = normalizeUserCode(userCode);
        const now = yield* DateTime.now;

        yield* store.create({
          // Both codes are stored as SHA-256 hashes; the raw values are
          // returned to the caller and never persisted.
          deviceCode: yield* hashToken(rawDeviceCode),
          userCode: yield* hashToken(normalizedUserCode),
          clientId: client.id,
          scopes,
          status: "pending",
          createdAt: now,
          expiresAt: DateTime.add(now, { milliseconds: expiresIn }),
          lastPolledAt: NEVER_POLLED,
          interval,
        });

        return {
          deviceCode: rawDeviceCode,
          userCode,
          verificationUri: config.verificationUri,
          verificationUriComplete: completeVerificationUri(config.verificationUri, userCode),
          expiresIn: Math.floor(expiresIn / 1000),
          interval,
        };
      }),

      poll: Effect.fn("DeviceAuthorizationService.poll")(function* (
        deviceCode: string,
        clientId?: string,
      ) {
        const [digest, found] = yield* locateByToken(digests, store.getByDeviceCode)(deviceCode);
        const now = yield* DateTime.now;

        // RFC 8628 §3.4 / RFC 6749 §5.2: a code issued to another client is
        // `invalid_grant`. Checked before anything is written, so another
        // client's polls neither slow nor spend the request.
        if (Option.exists(found, (read) => clientId !== undefined && read.clientId !== clientId)) {
          return yield* new DevicePollError({
            error: "invalid_grant",
            message: "The device code was issued to another client",
          });
        }

        if (
          Option.isNone(found) ||
          DateTime.isGreaterThan(now, found.value.expiresAt) ||
          Option.isNone(findClient(found.value.clientId))
        ) {
          if (Option.isSome(found)) yield* store.delete(found.value.deviceCode);
          return yield* new DevicePollError({
            error: "expired_token",
            message: "The device code has expired",
          });
        }
        const read = found.value;

        // Enforce the minimum polling interval (RFC 8628 slow_down).
        // Don't update lastPolledAt on rejection: a slightly-too-fast client
        // would otherwise continually reset its own window and never progress.
        // Instead, escalate the stored interval by 5 s per RFC 8628 §3.5 so
        // subsequent valid polls are gated by the new minimum.
        if (
          !DateTime.Equivalence(read.lastPolledAt, NEVER_POLLED) &&
          Duration.isLessThan(
            DateTime.distance(read.lastPolledAt, now),
            Duration.seconds(read.interval),
          )
        ) {
          yield* store.touch(digest, { interval: read.interval + 5 });
          return yield* new DevicePollError({
            error: "slow_down",
            message: "Polling too frequently",
          });
        }
        // The touch writes only `lastPolledAt` and answers the record as it
        // now stands, so the status read below is never older than the poll.
        const foundRecord = yield* store.touch(digest, { lastPolledAt: now });
        if (Option.isNone(foundRecord)) {
          return yield* new DevicePollError({
            error: "expired_token",
            message: "The device code has expired",
          });
        }
        const record = foundRecord.value;

        if (record.status === "denied") {
          yield* store.delete(record.deviceCode);
          return yield* new DevicePollError({
            error: "access_denied",
            message: "The user denied the request",
          });
        }

        if (record.status === "pending") {
          return yield* new DevicePollError({
            error: "authorization_pending",
            message: "The user has not yet approved the request",
          });
        }

        // Atomically consume the approved record before minting a session.
        // claimApproval does a conditional delete so that only one concurrent
        // poll wins; a second poll racing the same approval sees `None` here and
        // gets expired_token instead of minting a duplicate session.
        const claimed = Option.getOrUndefined(yield* store.claimApproval(record.deviceCode));
        if (claimed?.userId === undefined) {
          return yield* new DevicePollError({
            error: "expired_token",
            message: "The device code has already been consumed",
          });
        }

        const grant: DeviceGrant = { clientId: claimed.clientId, scopes: claimed.scopes };
        // User is resolved through the session manager so this flow needs no
        // direct user-store dependency (it isn't part of `AuthServices`).
        // A device session is machine-class for its whole life: the class is
        // read from the session, never from how a request carries its token.
        const { session, token } = yield* sessionManager.createSession(claimed.userId, {
          [CREDENTIAL_CLASS_ATTRIBUTE]: "machine",
          [DEVICE_GRANT_ATTRIBUTE]: { clientId: grant.clientId, scopes: [...grant.scopes] },
        });
        // The session was just bound to this request's proof key, if any, so
        // reading it back presents that key for this session.
        const { user } = yield* sessionManager.validateSession(token).pipe(
          Effect.provideService(
            PresentedDpopKey,
            Option.map(yield* PresentedDpopKey, (key) => ({
              ...key,
              sessionIds: [session.id],
            })),
          ),
        );

        return { user, session, token, grant };
      }),

      lookup: Effect.fn("DeviceAuthorizationService.lookup")(function* (userCode: string) {
        const record = yield* lookupByToken(
          digests,
          store.getByUserCode,
        )(normalizeUserCode(userCode));
        const now = yield* DateTime.now;
        if (
          Option.isNone(record) ||
          record.value.status !== "pending" ||
          DateTime.isGreaterThan(now, record.value.expiresAt)
        ) {
          return yield* invalidCode();
        }
        return yield* described(record.value);
      }),

      approve: Effect.fn("DeviceAuthorizationService.approve")(function* (
        userCode: string,
        approver: Types.Session,
      ) {
        if (isImpersonationSession(approver)) {
          return yield* new Errors.ImpersonationForbiddenError({
            message: "A device cannot be approved while impersonating a user",
          });
        }
        if (sessionCredentialClass(approver) !== "interactive") {
          return yield* new Errors.InteractiveSessionRequiredError({
            message: "A device can be approved only from an interactive session",
          });
        }
        return yield* decide(userCode, { status: "approved", userId: approver.userId });
      }),

      deny: Effect.fn("DeviceAuthorizationService.deny")((userCode: string, userId: string) =>
        decide(userCode, { status: "denied", userId }),
      ),

      allowMissingRateLimiter: config.allowMissingRateLimiter === true,
    };
  });
