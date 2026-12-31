/**
 * The persistence contracts of the Shared Signals transmitter ({@link
 * SsfStreamStore}) and receiver ({@link SsfReplayStore}), with the in-memory
 * implementation of each. Imports no service, so `UserCredentials.ts` can.
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Order from "effect/Order";
import { amortizedPrune } from "../AmortizedPrune.ts";
import type { AuthError } from "../Errors.ts";
import type * as Types from "../Types.ts";
import type { SubjectIdentifier } from "./SecurityEvent.ts";

/**
 * Whether a stream sends events, holds them until it is enabled again, or
 * neither sends nor holds them.
 *
 * @since 0.20.0
 */
export type SsfStreamStatus = "enabled" | "paused" | "disabled";

/**
 * A stream a receiver created: which events it gets and where they are pushed.
 *
 * @since 0.20.0
 */
export interface SsfStream {
  readonly id: string;
  /** The `id` of the configured receiver that owns the stream. */
  readonly receiverId: string;
  /** The `aud` of the stream's SETs. */
  readonly audience: string;
  readonly status: SsfStreamStatus;
  readonly statusReason?: string;
  /** The event-type URIs the receiver asked for; absent when it named none. */
  readonly eventsRequested?: ReadonlyArray<string>;
  /** Where SETs are pushed (RFC 8935). */
  readonly endpointUrl: string;
  /**
   * The `Authorization` header each push carries. The service hands the store
   * only its sealed form (`RootSecret.sealerFor("ssf-authorization-header")`,
   * the stream id as associated data).
   */
  readonly authorizationHeader?: string;
  readonly description?: string;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

/**
 * A user a receiver added to, or removed from, one of its streams.
 *
 * @since 0.20.0
 */
export interface SsfStreamSubject {
  readonly streamId: string;
  readonly userId: string;
  /** The identifier the receiver named the user by, which its events use. */
  readonly subject: SubjectIdentifier;
  /** `false` when the receiver removed the user. */
  readonly included: boolean;
}

/**
 * A SET waiting to be delivered. `claims` are signed at each attempt, so a
 * rotated signing key never leaves a stored signature behind.
 *
 * @since 0.20.0
 */
export interface SsfPendingSet {
  /** The SET's `jti`. */
  readonly id: string;
  readonly streamId: string;
  readonly claims: Types.JsonObject;
  /** The delivery runs that have failed. */
  readonly attempts: number;
  /** No other worker takes the SET before this. */
  readonly nextAttemptAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
}

/**
 * Persistence for the transmitter's streams, their subjects and the SETs
 * waiting to be delivered.
 *
 * @since 0.20.0
 * @category services
 */
export class SsfStreamStore extends Context.Service<
  SsfStreamStore,
  {
    /**
     * Store `stream` unless its receiver already holds `maxPerReceiver`
     * streams; answers `None`, and stores nothing, when it does. One atomic
     * step, so concurrent creates never pass the limit.
     */
    readonly create: (
      stream: SsfStream,
      maxPerReceiver: number,
    ) => Effect.Effect<Option.Option<SsfStream>, AuthError>;
    readonly get: (id: string) => Effect.Effect<Option.Option<SsfStream>, AuthError>;
    /** The receiver's streams, oldest first. */
    readonly listByReceiver: (
      receiverId: string,
    ) => Effect.Effect<ReadonlyArray<SsfStream>, AuthError>;
    /** Every stream that is not `disabled`. */
    readonly listActive: Effect.Effect<ReadonlyArray<SsfStream>, AuthError>;
    /** Replace the stream `stream.id`; `None` when there is none. */
    readonly update: (stream: SsfStream) => Effect.Effect<Option.Option<SsfStream>, AuthError>;
    /** Delete the stream with its subjects and pending SETs; nothing when there is none. */
    readonly delete: (id: string) => Effect.Effect<void, AuthError>;
    /**
     * Record that the stream was asked for a verification event at `at`,
     * unless one was already recorded after `notAfter`. One atomic step;
     * answers whether it recorded, so of concurrent requests one passes.
     */
    readonly recordVerification: (request: {
      readonly streamId: string;
      readonly at: DateTime.Utc;
      readonly notAfter: DateTime.Utc;
    }) => Effect.Effect<boolean, AuthError>;

    /** Insert or replace the row of `(streamId, userId)`. */
    readonly putSubject: (subject: SsfStreamSubject) => Effect.Effect<void, AuthError>;
    readonly getSubject: (
      streamId: string,
      userId: string,
    ) => Effect.Effect<Option.Option<SsfStreamSubject>, AuthError>;
    /** Forget `userId` in every stream: deleting the user deletes it. */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, AuthError>;

    readonly enqueue: (pending: SsfPendingSet) => Effect.Effect<void, AuthError>;
    /**
     * Take up to `limit` SETs of `enabled` streams whose `nextAttemptAt` is
     * not after `now`, oldest first, moving each one's `nextAttemptAt` to
     * `leaseUntil`. Of concurrent claims, one takes each SET.
     */
    readonly claimDue: (request: {
      readonly now: DateTime.Utc;
      readonly leaseUntil: DateTime.Utc;
      readonly limit: number;
    }) => Effect.Effect<ReadonlyArray<SsfPendingSet>, AuthError>;
    /**
     * Move a pending SET's `nextAttemptAt` and set its `attempts`; answers
     * `false` when the SET is no longer pending.
     */
    readonly reschedule: (request: {
      readonly id: string;
      readonly attempts: number;
      readonly nextAttemptAt: DateTime.Utc;
    }) => Effect.Effect<boolean, AuthError>;
    /** Delete a pending SET that was delivered, or never will be. */
    readonly complete: (id: string) => Effect.Effect<void, AuthError>;
    /** Delete every pending SET of a stream. */
    readonly dropPending: (streamId: string) => Effect.Effect<void, AuthError>;
    /** Delete every pending SET created before `before`; answers how many. */
    readonly purgePending: (before: DateTime.Utc) => Effect.Effect<number, AuthError>;
  }
>()("@effect-auth/SharedSignals/SsfStreamStore") {
  /** Streams and pending SETs held in this process, for tests and development. */
  static readonly layerMemory: Layer.Layer<SsfStreamStore> = Layer.sync(SsfStreamStore, () =>
    memorySsfStreamStore(),
  );
}

/**
 * A SET the receiver has applied.
 *
 * @since 0.20.0
 */
export interface SsfReceivedSet {
  readonly issuer: string;
  readonly jti: string;
  /** The SHA-256 digest of the SET's claims. */
  readonly digest: string;
  /** When a SET with this `jti` would be refused as too old anyway. */
  readonly expiresAt: DateTime.Utc;
}

/**
 * The SETs the receiver has applied, by issuer and `jti`, so a redelivery is
 * not applied twice and a `jti` reused for another event is refused.
 *
 * @since 0.20.0
 * @category services
 */
export class SsfReplayStore extends Context.Service<
  SsfReplayStore,
  {
    /** The digest recorded for `(issuer, jti)`. */
    readonly get: (issuer: string, jti: string) => Effect.Effect<Option.Option<string>, AuthError>;
    /** Record a SET; one already recorded under its `(issuer, jti)` is kept as it is. */
    readonly record: (received: SsfReceivedSet) => Effect.Effect<void, AuthError>;
    /** Delete the records whose `expiresAt` is before `before`; answers how many. */
    readonly purgeExpired: (before: DateTime.Utc) => Effect.Effect<number, AuthError>;
  }
>()("@effect-auth/SharedSignals/SsfReplayStore") {
  /** Records held in this process, for tests, development and a single server. */
  static readonly layerMemory: Layer.Layer<SsfReplayStore> = Layer.sync(SsfReplayStore, () =>
    memorySsfReplayStore(),
  );
}

const byCreation = Order.mapInput(
  DateTime.Order,
  (row: { readonly createdAt: DateTime.Utc }) => row.createdAt,
);

/** Remove the entries `drop` picks; answers how many there were. */
const removeWhere = <K, V>(
  map: MutableHashMap.MutableHashMap<K, V>,
  drop: (value: V) => boolean,
): number => {
  const dropped = Array.filter(Array.fromIterable(map), ([, value]) => drop(value));
  Array.forEach(dropped, ([key]) => {
    MutableHashMap.remove(map, key);
  });
  return dropped.length;
};

/**
 * An in-memory {@link SsfStreamStore}.
 *
 * @since 0.20.0
 */
export const memorySsfStreamStore = (): typeof SsfStreamStore.Service => {
  const streams = MutableHashMap.empty<string, SsfStream>();
  const verifiedAt = MutableHashMap.empty<string, DateTime.Utc>();
  const subjects = MutableHashMap.empty<readonly [string, string], SsfStreamSubject>();
  const pending = MutableHashMap.empty<string, SsfPendingSet>();
  const all = () => Array.sort(MutableHashMap.values(streams), byCreation);
  const heldBy = (receiverId: string) =>
    Array.filter(all(), (stream) => stream.receiverId === receiverId);
  return {
    create: (stream, maxPerReceiver) =>
      Effect.sync(() => {
        if (heldBy(stream.receiverId).length >= maxPerReceiver) return Option.none();
        MutableHashMap.set(streams, stream.id, stream);
        return Option.some(stream);
      }),
    get: (id) => Effect.sync(() => MutableHashMap.get(streams, id)),
    listByReceiver: (receiverId) => Effect.sync(() => heldBy(receiverId)),
    listActive: Effect.sync(() => Array.filter(all(), (stream) => stream.status !== "disabled")),
    update: (stream) =>
      Effect.sync(() => {
        if (!MutableHashMap.has(streams, stream.id)) return Option.none();
        MutableHashMap.set(streams, stream.id, stream);
        return Option.some(stream);
      }),
    delete: (id) =>
      Effect.sync(() => {
        MutableHashMap.remove(streams, id);
        MutableHashMap.remove(verifiedAt, id);
        removeWhere(subjects, (subject) => subject.streamId === id);
        removeWhere(pending, (set) => set.streamId === id);
      }),
    recordVerification: ({ streamId, at, notAfter }) =>
      Effect.sync(() => {
        const last = MutableHashMap.get(verifiedAt, streamId);
        if (
          !MutableHashMap.has(streams, streamId) ||
          Option.exists(last, DateTime.isGreaterThan(notAfter))
        ) {
          return false;
        }
        MutableHashMap.set(verifiedAt, streamId, at);
        return true;
      }),
    putSubject: (subject) =>
      Effect.sync(() => {
        MutableHashMap.set(subjects, [subject.streamId, subject.userId] as const, subject);
      }),
    getSubject: (streamId, userId) =>
      Effect.sync(() => MutableHashMap.get(subjects, [streamId, userId] as const)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        removeWhere(subjects, (subject) => subject.userId === userId);
      }),
    enqueue: (set) =>
      Effect.sync(() => {
        MutableHashMap.set(pending, set.id, set);
      }),
    claimDue: ({ now, leaseUntil, limit }) =>
      Effect.sync(() => {
        const due = Array.filter(
          Array.sort(MutableHashMap.values(pending), byCreation),
          (set) =>
            DateTime.isLessThanOrEqualTo(set.nextAttemptAt, now) &&
            Option.exists(
              MutableHashMap.get(streams, set.streamId),
              (stream) => stream.status === "enabled",
            ),
        );
        return Array.map(Array.take(due, limit), (set) => {
          const claimed = { ...set, nextAttemptAt: leaseUntil };
          MutableHashMap.set(pending, set.id, claimed);
          return claimed;
        });
      }),
    reschedule: ({ id, attempts, nextAttemptAt }) =>
      Effect.sync(() =>
        Option.match(MutableHashMap.get(pending, id), {
          onNone: () => false,
          onSome: (set) => {
            MutableHashMap.set(pending, id, { ...set, attempts, nextAttemptAt });
            return true;
          },
        }),
      ),
    complete: (id) =>
      Effect.sync(() => {
        MutableHashMap.remove(pending, id);
      }),
    dropPending: (streamId) =>
      Effect.sync(() => {
        removeWhere(pending, (set) => set.streamId === streamId);
      }),
    purgePending: (before) =>
      Effect.sync(() => removeWhere(pending, (set) => DateTime.isLessThan(set.createdAt, before))),
  };
};

/**
 * An in-memory {@link SsfReplayStore}, which drops expired records as it grows.
 *
 * @since 0.20.0
 */
export const memorySsfReplayStore = (): typeof SsfReplayStore.Service => {
  const received = MutableHashMap.empty<readonly [string, string], SsfReceivedSet>();
  const prune = amortizedPrune(received);
  return {
    get: (issuer, jti) =>
      Effect.sync(() =>
        Option.map(MutableHashMap.get(received, [issuer, jti] as const), (set) => set.digest),
      ),
    record: (set) =>
      Effect.map(DateTime.now, (now) => {
        prune((held) => DateTime.isLessThan(held.expiresAt, now));
        const key = [set.issuer, set.jti] as const;
        if (!MutableHashMap.has(received, key)) MutableHashMap.set(received, key, set);
      }),
    purgeExpired: (before) =>
      Effect.sync(() => removeWhere(received, (set) => DateTime.isLessThan(set.expiresAt, before))),
  };
};
