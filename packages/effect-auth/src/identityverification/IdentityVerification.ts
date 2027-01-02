import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { Mac } from "effect/crypto";
import type { HttpClient } from "effect/http";
import * as Errors from "../Errors.ts";
import { guardCurrentSession } from "../Impersonation.ts";
import * as OutboundHttp from "../OutboundHttp.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import type * as Types from "../Types.ts";
import {
  IDENTITY_VERIFICATION_ATTRIBUTE,
  IDENTITY_VERIFIED_ATTRIBUTE,
  UserServiceStore,
  type UserAttributesUpdate,
  userOrNotFound,
} from "../User.ts";
import { verifiedAccountGate } from "../VerifiedAccount.ts";
import {
  IdentityVerificationError,
  type IdentityVerificationProvider,
  IdentityVerificationStatus,
  type VerificationHandoff,
  type VerificationSnapshot,
  type VerifiedPerson,
  type WebhookDelivery,
} from "./Provider.ts";

export { IDENTITY_VERIFICATION_ATTRIBUTE, IDENTITY_VERIFIED_ATTRIBUTE };

/**
 * The verification a user last started, as their
 * {@link IDENTITY_VERIFICATION_ATTRIBUTE} attribute keeps it.
 *
 * @since 0.22.0
 * @category models
 */
export const VerificationAttempt = Schema.Struct({
  provider: Schema.String,
  /** The vendor's id for the verification. */
  id: Schema.String,
  status: IdentityVerificationStatus,
  /** The vendor's code for a failed check, such as `document_expired`. */
  reason: Schema.optionalKey(Schema.String),
  /** Epoch milliseconds. */
  startedAt: Schema.Finite,
});
/** @since 0.22.0 */
export type VerificationAttempt = typeof VerificationAttempt.Type;

/**
 * The approval a user holds, as their {@link IDENTITY_VERIFIED_ATTRIBUTE}
 * attribute keeps it. It names the verification and holds no personal data.
 *
 * @since 0.22.0
 * @category models
 */
export const VerifiedIdentity = Schema.Struct({
  provider: Schema.String,
  /** The vendor's id for the verification that was approved. */
  id: Schema.String,
  /** When this library learned of the approval, in epoch milliseconds. */
  verifiedAt: Schema.Finite,
});
/** @since 0.22.0 */
export type VerifiedIdentity = typeof VerifiedIdentity.Type;

const decodeAttempt = Schema.decodeUnknownOption(VerificationAttempt);
const decodeVerified = Schema.decodeUnknownOption(VerifiedIdentity);

/**
 * The verification `user` last started, if any.
 *
 * @since 0.22.0
 * @category getters
 */
export const attemptOf = (user: Types.User): Option.Option<VerificationAttempt> =>
  Option.flatMap(Record.get(user.attributes, IDENTITY_VERIFICATION_ATTRIBUTE), decodeAttempt);

/**
 * The approval `user` holds, if any.
 *
 * @since 0.22.0
 * @category getters
 */
export const verifiedIdentityOf = (user: Types.User): Option.Option<VerifiedIdentity> =>
  Option.flatMap(Record.get(user.attributes, IDENTITY_VERIFIED_ATTRIBUTE), decodeVerified);

/**
 * What an approval must be to count.
 *
 * @since 0.22.0
 * @category models
 */
export interface VerifiedOptions {
  /** The longest since the approval (a number is milliseconds). Default: any age. */
  readonly maxAge?: Duration.Input;
}

/**
 * Whether `user` holds an approval that satisfies `options` at `now` (epoch
 * milliseconds).
 *
 * @since 0.22.0
 * @category predicates
 */
export const isVerified = (user: Types.User, now: number, options?: VerifiedOptions): boolean =>
  Option.exists(
    verifiedIdentityOf(user),
    ({ verifiedAt }) =>
      options?.maxAge === undefined || now - verifiedAt <= Duration.toMillis(options.maxAge),
  );

/**
 * Fail with an {@link IdentityVerificationError} (`not-verified`) unless
 * `user` holds an approval that satisfies `options`. It reads only `user`: one
 * served from the session cookie cache can be as old as the cache's `maxAge`.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Exit } from "effect"
 * import * as DateTime from "effect/DateTime"
 * import { IdentityVerification } from "@thomasfosterau/effect-auth"
 *
 * const now = DateTime.nowUnsafe()
 * const ada = { id: "u-1", createdAt: now, updatedAt: now, attributes: {} }
 * const exit = await Effect.runPromiseExit(
 *   IdentityVerification.requireVerified(ada, { maxAge: "365 days" }),
 * )
 * assert.equal(Exit.isFailure(exit), true)
 * ```
 *
 * @since 0.22.0
 * @category guards
 */
export const requireVerified = Effect.fn("IdentityVerification.requireVerified")(function* (
  user: Types.User,
  options?: VerifiedOptions,
): Effect.fn.Return<void, IdentityVerificationError> {
  const now = yield* Clock.currentTimeMillis;

  return yield* isVerified(user, now, options)
    ? Effect.void
    : refuse("not-verified", "Verify your identity to continue");
});

const refuse = (reason: IdentityVerificationError["reason"], message: string) =>
  new IdentityVerificationError({ reason, message });

/**
 * What a user's verification came to, after a webhook or a refresh.
 *
 * @since 0.22.0
 * @category models
 */
export interface VerificationUpdate {
  readonly user: Types.User;
  /** The vendor's id for the verification. */
  readonly id: string;
  readonly status: IdentityVerificationStatus;
  /** Whether anything stored changed. Vendors deliver an event more than once; act only when it is `true`. */
  readonly changed: boolean;
}

/**
 * Input to {@link IdentityVerificationService}'s `start`.
 *
 * @since 0.22.0
 * @category models
 */
export interface StartVerificationInput {
  readonly userId: string;
  /** Where the vendor sends the browser afterwards. Choose it on the server. */
  readonly returnUrl?: string;
  /**
   * Open a new verification even when the user is verified, has one under
   * way, or was declined. Vendors bill per verification: decide it on the
   * server, never from the request.
   */
  readonly restart?: boolean;
}

/** The statuses under which the user has nothing to do but wait. */
const UNDER_WAY: ReadonlyArray<IdentityVerificationStatus> = ["processing", "review"];

/** The statuses that take back an approval the same verification gave. */
const WITHDRAWN: ReadonlyArray<IdentityVerificationStatus> = ["review", "failed", "declined"];

/** The attribute writes that record `snapshot` on `user`, or `None` when it changes nothing. */
const changesFor = (
  provider: string,
  user: Types.User,
  snapshot: VerificationSnapshot,
  now: number,
): Option.Option<Omit<UserAttributesUpdate, "updatedAt">> => {
  const isThis = (record: { readonly provider: string; readonly id: string }) =>
    record.provider === provider && record.id === snapshot.id;
  const attempt = Option.filter(attemptOf(user), isThis);
  const held = Option.exists(verifiedIdentityOf(user), isThis);
  const reason = Option.getOrUndefined(snapshot.reason);
  const attemptChange = Option.filter(
    attempt,
    (current) => current.status !== snapshot.status || current.reason !== reason,
  ).pipe(
    Option.map(({ id, startedAt }) => ({
      [IDENTITY_VERIFICATION_ATTRIBUTE]: {
        provider,
        id,
        startedAt,
        status: snapshot.status,
        ...(reason !== undefined && { reason }),
      },
    })),
  );
  const approve = snapshot.status === "approved" && !held && Option.isSome(attempt);
  const withdraw = held && Array.contains(WITHDRAWN, snapshot.status);
  return Option.isSome(attemptChange) || approve || withdraw
    ? Option.some({
        set: {
          ...Option.getOrElse(attemptChange, () => ({})),
          ...(approve && {
            [IDENTITY_VERIFIED_ATTRIBUTE]: { provider, id: snapshot.id, verifiedAt: now },
          }),
        },
        ...(withdraw && { remove: [IDENTITY_VERIFIED_ATTRIBUTE] }),
      })
    : Option.none();
};

/**
 * Verifies users' identities through an {@link IdentityVerificationProvider}.
 *
 * It stores which verification a user started, its status and the approval, in
 * the user's attributes, and never a name, a document or a date of birth. Only
 * the vendor's own API decides a status: a webhook says which verification to
 * read again, so a replayed, reordered or repeated one does no harm, and one
 * for a verification this service did not start for that user is ignored.
 *
 * Requires `UserServiceStore` and `HttpClient`.
 *
 * @since 0.22.0
 * @category services
 */
export class IdentityVerificationService extends Context.Service<
  IdentityVerificationService,
  {
    /**
     * Begin a verification, or carry on with the one the user left
     * unfinished, and answer where to send the browser. Refused while
     * impersonating, for an account with no verified address, and (without
     * `restart`) for a user who is verified, waiting for a decision, or
     * declined.
     */
    readonly start: (
      input: StartVerificationInput,
    ) => Effect.Effect<
      VerificationHandoff,
      | IdentityVerificationError
      | Errors.AuthError
      | Errors.UserNotFoundError
      | Errors.UnverifiedAccountError
      | Errors.ImpersonationForbiddenError
    >;
    /**
     * Authenticate a webhook and record what the verification it names has
     * come to. `None` when there is nothing to record: answer `200` to that
     * too. Answer `400` to an {@link IdentityVerificationError} and `500` to
     * an `AuthError`, which has the vendor deliver it again.
     */
    readonly handleWebhook: (
      delivery: WebhookDelivery,
    ) => Effect.Effect<
      Option.Option<VerificationUpdate>,
      IdentityVerificationError | Errors.AuthError
    >;
    /**
     * Ask the vendor how the user's latest verification stands, for the page
     * they return to (the webhook may still be on its way) or a missed
     * webhook. `None` when there is none to ask about.
     */
    readonly refresh: (
      userId: string,
    ) => Effect.Effect<
      Option.Option<VerificationUpdate>,
      Errors.AuthError | Errors.UserNotFoundError
    >;
    /**
     * The person the user's approved verification confirmed, read from the
     * vendor. Fails with `not-verified` when there is none, or it came from
     * another provider.
     */
    readonly person: (
      userId: string,
    ) => Effect.Effect<
      VerifiedPerson,
      IdentityVerificationError | Errors.AuthError | Errors.UserNotFoundError
    >;
    /**
     * Have the vendor erase the personal data behind the user's latest and
     * approved verifications. Irreversible; the user stays verified here.
     * Call it before deleting a user, whose row holds the only record of the
     * ids.
     */
    readonly redact: (
      userId: string,
    ) => Effect.Effect<void, Errors.AuthError | Errors.UserNotFoundError>;
  }
>()("@effect-auth/IdentityVerificationService") {
  /** Construct a Layer providing this service over `provider`. */
  static readonly layer = (
    provider: IdentityVerificationProvider,
  ): Layer.Layer<IdentityVerificationService, never, UserServiceStore | HttpClient.HttpClient> =>
    Layer.effect(IdentityVerificationService, make(provider)).pipe(
      Layer.provide(PlatformCrypto.layer),
    );
}

const make = Effect.fnUntraced(function* (
  provider: IdentityVerificationProvider,
): Effect.fn.Return<
  typeof IdentityVerificationService.Service,
  never,
  UserServiceStore | HttpClient.HttpClient | Mac.Mac
> {
  const users = yield* UserServiceStore;
  const mac = yield* Mac.Mac;
  const outbound = OutboundHttp.provide(yield* OutboundHttp.resolve());
  const requireVerifiedAccount = yield* verifiedAccountGate;

  const getUser = (userId: string) => userOrNotFound(userId)(users.get(userId));
  const ofThisProvider = <A extends { readonly provider: string }>(record: Option.Option<A>) =>
    Option.filter(record, (found) => found.provider === provider.id);

  /** Record `snapshot` on `user`, a redacted one excepted: erasing the data decides nothing. */
  const record = Effect.fnUntraced(function* (user: Types.User, snapshot: VerificationSnapshot) {
    const unchanged = { user, id: snapshot.id, status: snapshot.status, changed: false };
    if (snapshot.redacted) return unchanged;
    const updatedAt = yield* DateTime.now;
    const changes = changesFor(provider.id, user, snapshot, DateTime.toEpochMillis(updatedAt));
    if (Option.isNone(changes)) return unchanged;
    const stored = yield* users.updateAttributes(user.id, { ...changes.value, updatedAt });

    return Option.match(stored, {
      onNone: () => unchanged,
      onSome: (updated) => ({ ...unchanged, user: updated, changed: true }),
    });
  });

  /** The user's latest attempt, read again from the vendor and recorded. */
  const reread = Effect.fnUntraced(function* (user: Types.User) {
    const attempt = ofThisProvider(attemptOf(user));
    if (Option.isNone(attempt)) return Option.none();
    const snapshot = yield* outbound(provider.retrieve(attempt.value.id));
    if (Option.isNone(snapshot)) return Option.none();

    return Option.some({
      snapshot: snapshot.value,
      update: yield* record(user, snapshot.value),
    });
  });

  /** The handoff of the unfinished attempt, or the reason not to open another. */
  const carryOn = Effect.fnUntraced(function* (user: Types.User) {
    const current = yield* reread(user);
    const latest = Option.match(current, {
      onNone: () => user,
      onSome: ({ update }) => update.user,
    });
    if (Option.isSome(verifiedIdentityOf(latest))) {
      return yield* refuse("already-verified", "Your identity is already verified");
    }
    if (Option.isNone(current)) return Option.none();
    const { snapshot } = current.value;
    if (Array.contains(UNDER_WAY, snapshot.status)) {
      return yield* refuse("in-progress", "Your identity is still being verified");
    }
    if (snapshot.status === "declined") {
      return yield* refuse("declined", "Your identity could not be verified");
    }

    return snapshot.redacted ? Option.none() : yield* outbound(provider.resume(snapshot));
  });

  return {
    start: Effect.fn("IdentityVerificationService.start")(function* (input) {
      yield* guardCurrentSession;
      const user = yield* getUser(input.userId);
      // An approval belongs to whoever proved the address, never to a squatter.
      yield* requireVerifiedAccount(user.id).pipe(
        Effect.catchTag("UnverifiedAccountError", () =>
          Effect.fail(
            new Errors.UnverifiedAccountError({
              message: "Verify your email address before verifying your identity",
            }),
          ),
        ),
      );
      const unfinished = input.restart === true ? Option.none() : yield* carryOn(user);
      if (Option.isSome(unfinished)) return unfinished.value;
      const handoff = yield* outbound(
        provider.create({
          userId: user.id,
          ...(input.returnUrl !== undefined && { returnUrl: input.returnUrl }),
        }),
      );
      const updatedAt = yield* DateTime.now;
      const attempt: VerificationAttempt = {
        provider: provider.id,
        id: handoff.id,
        status: "pending",
        startedAt: DateTime.toEpochMillis(updatedAt),
      };
      yield* userOrNotFound(user.id)(
        users.updateAttributes(user.id, {
          set: { [IDENTITY_VERIFICATION_ATTRIBUTE]: attempt },
          updatedAt,
        }),
      );

      return handoff;
    }),

    handleWebhook: Effect.fn("IdentityVerificationService.handleWebhook")(function* (delivery) {
      const id = yield* provider.webhook(delivery).pipe(Effect.provideService(Mac.Mac, mac));
      if (Option.isNone(id)) return Option.none();
      const snapshot = yield* outbound(provider.retrieve(id.value));
      if (Option.isNone(snapshot) || Option.isNone(snapshot.value.userId)) return Option.none();
      const user = yield* users.get(snapshot.value.userId.value);
      if (Option.isNone(user)) return Option.none();
      // The vendor's reference alone names a user: a hosted link can let its
      // holder choose it. Only a verification started here counts.
      const isThis = (found: { readonly id: string }) => found.id === snapshot.value.id;
      const known =
        Option.exists(ofThisProvider(attemptOf(user.value)), isThis) ||
        Option.exists(ofThisProvider(verifiedIdentityOf(user.value)), isThis);

      return known ? Option.some(yield* record(user.value, snapshot.value)) : Option.none();
    }),

    refresh: Effect.fn("IdentityVerificationService.refresh")(function* (userId) {
      return Option.map(yield* reread(yield* getUser(userId)), ({ update }) => update);
    }),

    person: Effect.fn("IdentityVerificationService.person")(function* (userId) {
      const verified = ofThisProvider(verifiedIdentityOf(yield* getUser(userId)));
      const person = Option.isNone(verified)
        ? Option.none()
        : yield* outbound(provider.person(verified.value.id));
      return yield* Effect.fromOption(person).pipe(
        Effect.mapError(() => refuse("not-verified", "This user's identity is not verified")),
      );
    }),

    redact: Effect.fn("IdentityVerificationService.redact")(function* (userId) {
      const user = yield* getUser(userId);
      const ids = Array.getSomes([
        Option.map(ofThisProvider(attemptOf(user)), ({ id }) => id),
        Option.map(ofThisProvider(verifiedIdentityOf(user)), ({ id }) => id),
      ]);
      yield* Effect.forEach(Array.dedupe(ids), (id) => outbound(provider.redact(id)), {
        concurrency: 1,
        discard: true,
      });
    }),
  };
});
