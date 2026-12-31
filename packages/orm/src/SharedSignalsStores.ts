/**
 * The Shared Signals stores over effect-orm: the transmitter's streams with
 * their subjects and pending SETs, and the receiver's record of applied SETs.
 * `claimDue` is one guarded `UPDATE … RETURNING`, so of concurrent claims one
 * takes each SET. `create` holds the receiver's stream limit in one transaction.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Order from "effect/Order";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, asc, count, eq, isNull, lt, lte, ne, or, sql } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import {
  landed,
  presentKeys,
  queryRunner,
  routed,
  rowsAs,
  transaction,
  writeOptional,
} from "./internal.ts";

/** What the stream store takes. */
export interface StreamTables {
  readonly ssfStreams: CoreTables["ssfStreams"];
  readonly ssfStreamSubjects: CoreTables["ssfStreamSubjects"];
  readonly ssfPendingSets: CoreTables["ssfPendingSets"];
}

/** What the replay store takes. */
export interface ReplayTables {
  readonly ssfReceivedSets: CoreTables["ssfReceivedSets"];
}

type Stream = Auth.SharedSignals.SsfStream;
type PendingSet = Auth.SharedSignals.SsfPendingSet;
type StreamSubject = Auth.SharedSignals.SsfStreamSubject;

interface StreamRow {
  readonly id: string;
  readonly receiverId: string;
  readonly audience: string;
  readonly status: string;
  readonly statusReason: Option.Option<string>;
  readonly eventsRequested: Option.Option<ReadonlyArray<string>>;
  readonly endpointUrl: string;
  readonly authorizationHeader: Option.Option<string>;
  readonly description: Option.Option<string>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

const isStatus = Schema.is(Schema.Literals(["enabled", "paused", "disabled"]));

const toStream = (row: StreamRow): Effect.Effect<Stream, Auth.Errors.AuthError> => {
  const { status } = row;
  return isStatus(status)
    ? Effect.succeed({
        id: row.id,
        receiverId: row.receiverId,
        audience: row.audience,
        status,
        endpointUrl: row.endpointUrl,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
        ...presentKeys({
          statusReason: row.statusReason,
          eventsRequested: row.eventsRequested,
          authorizationHeader: row.authorizationHeader,
          description: row.description,
        }),
      })
    : Effect.fail(new Auth.Errors.AuthError({ message: `ssfStream: unknown status ${status}` }));
};

const toStreams = (rows: ReadonlyArray<unknown>) =>
  Effect.forEach(rowsAs<StreamRow>()(rows), toStream, { concurrency: 1 });

const firstStream = (rows: ReadonlyArray<unknown>) => Effect.map(toStreams(rows), Array.head);

const streamValues = (stream: Stream) => ({
  receiverId: stream.receiverId,
  audience: stream.audience,
  status: stream.status,
  statusReason: writeOptional(stream.statusReason),
  eventsRequested: writeOptional(stream.eventsRequested),
  endpointUrl: stream.endpointUrl,
  authorizationHeader: writeOptional(stream.authorizationHeader),
  description: writeOptional(stream.description),
  createdAt: stream.createdAt,
  updatedAt: stream.updatedAt,
});

const oldestFirst = Order.combine(
  Order.mapInput(DateTime.Order, (set: PendingSet) => set.createdAt),
  Order.mapInput(Order.String, (set: PendingSet) => set.id),
);

/** `SsfStreamStore` over `tables`. */
export const makeStreams = (
  tables: StreamTables,
): Effect.Effect<typeof Auth.SharedSignals.SsfStreamStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const streams = tables.ssfStreams;
    const subjects = tables.ssfStreamSubjects;
    const pending = tables.ssfPendingSets;
    const streamColumns = {
      id: streams.id,
      receiverId: streams.receiverId,
      audience: streams.audience,
      status: streams.status,
      statusReason: streams.statusReason,
      eventsRequested: streams.eventsRequested,
      endpointUrl: streams.endpointUrl,
      authorizationHeader: streams.authorizationHeader,
      description: streams.description,
      createdAt: streams.createdAt,
      updatedAt: streams.updatedAt,
    };
    const pendingColumns = {
      id: pending.id,
      streamId: pending.streamId,
      claims: pending.claims,
      attempts: pending.attempts,
      nextAttemptAt: pending.nextAttemptAt,
      createdAt: pending.createdAt,
    };
    // Written first and taken back when it is one too many, so the count sees
    // it. SQLite's write lock orders two creates; PostgreSQL, where neither
    // would see the other's row, needs a lock of its own.
    const create = (stream: Stream, maxPerReceiver: number) =>
      transaction(handle, "ssfStream.create", (on) =>
        Effect.gen(function* () {
          yield* on("ssfStream.create.lock", (db) =>
            db.dialect.name === "sqlite"
              ? Effect.void
              : Effect.asVoid(
                  db.sql`SELECT pg_advisory_xact_lock(hashtextextended(${`effect-auth/ssf-streams/${stream.receiverId}`}, 0))`,
                ),
          );
          yield* on("ssfStream.create.insert", (db) =>
            db.insert(streams).values({ id: stream.id, ...streamValues(stream) }),
          );
          const refused = yield* on("ssfStream.create.limit", (db) => {
            const held = db
              .select({ held: count() })
              .from(streams)
              .where(eq(streams.receiverId, stream.receiverId));
            return db
              .deleteFrom(streams)
              .where(
                and(eq(streams.id, stream.id), sql`${held} > ${maxPerReceiver}`.as(Schema.Boolean)),
              )
              .returning({ id: streams.id });
          });

          return landed(refused) ? Option.none() : Option.some(stream);
        }),
      );
    return {
      create,
      get: (id) =>
        query("ssfStream.get", (db) =>
          read(
            db.select(streamColumns).from(streams).where(eq(streams.id, id)).limit(1),
          ).asEffect(),
        ).pipe(Effect.flatMap(firstStream)),
      listByReceiver: (receiverId) =>
        query("ssfStream.listByReceiver", (db) =>
          read(
            db
              .select(streamColumns)
              .from(streams)
              .where(eq(streams.receiverId, receiverId))
              .orderBy(asc(streams.createdAt), asc(streams.id)),
          ).asEffect(),
        ).pipe(Effect.flatMap(toStreams)),
      listActive: query("ssfStream.listActive", (db) =>
        read(
          db
            .select(streamColumns)
            .from(streams)
            .where(ne(streams.status, "disabled"))
            .orderBy(asc(streams.createdAt), asc(streams.id)),
        ).asEffect(),
      ).pipe(Effect.flatMap(toStreams)),
      update: (stream) =>
        query("ssfStream.update", (db) =>
          db
            .update(streams)
            .set(streamValues(stream))
            .where(eq(streams.id, stream.id))
            .returning(streamColumns),
        ).pipe(Effect.flatMap(firstStream)),
      // The stream goes last, so an interrupted D1 batch leaves one a retry finishes.
      delete: (id) =>
        transaction(handle, "ssfStream.delete", (run) =>
          Effect.gen(function* () {
            yield* run("ssfStream.delete", (db) =>
              db.deleteFrom(pending).where(eq(pending.streamId, id)),
            );
            yield* run("ssfStream.delete", (db) =>
              db.deleteFrom(subjects).where(eq(subjects.streamId, id)),
            );
            yield* run("ssfStream.delete", (db) =>
              db.deleteFrom(streams).where(eq(streams.id, id)),
            );
          }),
        ),
      recordVerification: ({ streamId, at, notAfter }) =>
        query("ssfStream.recordVerification", (db) =>
          db
            .update(streams)
            .set({ verifiedAt: at })
            .where(
              and(
                eq(streams.id, streamId),
                or(isNull(streams.verifiedAt), lte(streams.verifiedAt, notAfter)),
              ),
            )
            .returning({ id: streams.id }),
        ).pipe(Effect.map(landed)),

      putSubject: ({ streamId, userId, subject, included }) =>
        query("ssfStream.putSubject", (db) =>
          db
            .insert(subjects)
            .values({ streamId, userId, subject, included })
            .onConflictDoUpdate({
              target: [subjects.streamId, subjects.userId],
              set: { subject, included },
            }),
        ).pipe(Effect.asVoid),
      getSubject: (streamId, userId) =>
        query("ssfStream.getSubject", (db) =>
          read(
            db
              .select({
                streamId: subjects.streamId,
                userId: subjects.userId,
                subject: subjects.subject,
                included: subjects.included,
              })
              .from(subjects)
              .where(and(eq(subjects.streamId, streamId), eq(subjects.userId, userId)))
              .limit(1),
          ).asEffect(),
        ).pipe(Effect.map((rows) => Array.head(rowsAs<StreamSubject>()(rows)))),
      deleteByUserId: (userId) =>
        query("ssfStream.deleteByUserId", (db) =>
          db.deleteFrom(subjects).where(eq(subjects.userId, userId)),
        ).pipe(Effect.asVoid),

      enqueue: (set) =>
        query("ssfStream.enqueue", (db) =>
          db.insert(pending).values({
            id: set.id,
            streamId: set.streamId,
            claims: set.claims,
            attempts: set.attempts,
            nextAttemptAt: set.nextAttemptAt,
            createdAt: set.createdAt,
          }),
        ).pipe(Effect.asVoid),
      // The outer condition is what a concurrent claim is judged by: on
      // PostgreSQL it waits for this one's row lock and then finds the SET leased.
      claimDue: ({ now, leaseUntil, limit }) =>
        query("ssfStream.claimDue", (db) => {
          const enabled = db
            .select({ id: streams.id })
            .from(streams)
            .where(eq(streams.status, "enabled"));
          const due = db
            .select({ id: pending.id })
            .from(pending)
            .where(
              and(
                lte(pending.nextAttemptAt, now),
                sql`${pending.streamId} IN ${enabled}`.as(Schema.Boolean),
              ),
            )
            .orderBy(asc(pending.createdAt), asc(pending.id))
            .limit(limit);
          return db
            .update(pending)
            .set({ nextAttemptAt: leaseUntil })
            .where(
              and(lte(pending.nextAttemptAt, now), sql`${pending.id} IN ${due}`.as(Schema.Boolean)),
            )
            .returning(pendingColumns);
        }).pipe(Effect.map((rows) => Array.sort(rowsAs<PendingSet>()(rows), oldestFirst))),
      reschedule: ({ id, attempts, nextAttemptAt }) =>
        query("ssfStream.reschedule", (db) =>
          db
            .update(pending)
            .set({ attempts, nextAttemptAt })
            .where(eq(pending.id, id))
            .returning({ id: pending.id }),
        ).pipe(Effect.map(landed)),
      complete: (id) =>
        query("ssfStream.complete", (db) => db.deleteFrom(pending).where(eq(pending.id, id))).pipe(
          Effect.asVoid,
        ),
      dropPending: (streamId) =>
        query("ssfStream.dropPending", (db) =>
          db.deleteFrom(pending).where(eq(pending.streamId, streamId)),
        ).pipe(Effect.asVoid),
      purgePending: (before) =>
        query("ssfStream.purgePending", (db) =>
          db.deleteFrom(pending).where(lt(pending.createdAt, before)).returning({ id: pending.id }),
        ).pipe(Effect.map((rows) => rows.length)),
    };
  });

/** `SsfReplayStore` over `tables`; `Preset.purgeExpired` sweeps its table too. */
export const makeReplays = (
  tables: ReplayTables,
): Effect.Effect<typeof Auth.SharedSignals.SsfReplayStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const received = tables.ssfReceivedSets;
    return {
      // From the primary: a replica behind it would let a replay through.
      get: (issuer, jti) =>
        query("ssfReplay.get", (db) =>
          db
            .select({ digest: received.digest })
            .from(received)
            .where(and(eq(received.issuer, issuer), eq(received.jti, jti)))
            .limit(1)
            .primary()
            .asEffect(),
        ).pipe(
          Effect.map((rows) =>
            Option.map(
              Array.head(rowsAs<{ readonly digest: string }>()(rows)),
              ({ digest }) => digest,
            ),
          ),
        ),
      record: ({ issuer, jti, digest, expiresAt }) =>
        query("ssfReplay.record", (db) =>
          db
            .insert(received)
            .values({ issuer, jti, digest, expiresAt })
            .onConflictDoNothing({ target: [received.issuer, received.jti] }),
        ).pipe(Effect.asVoid),
      purgeExpired: (before) =>
        query("ssfReplay.purgeExpired", (db) =>
          db
            .deleteFrom(received)
            .where(lt(received.expiresAt, before))
            .returning({ jti: received.jti }),
        ).pipe(Effect.map((rows) => rows.length)),
    };
  });

/** `SsfStreamStore` as a layer; outside `Layers.layer`, since an application opts in. */
export const streamLayer = (
  tables: StreamTables,
): Layer.Layer<Auth.SharedSignals.SsfStreamStore, never, OrmDatabase> =>
  Layer.effect(Auth.SharedSignals.SsfStreamStore, makeStreams(tables));

/** `SsfReplayStore` as a layer; outside `Layers.layer`, since an application opts in. */
export const replayLayer = (
  tables: ReplayTables,
): Layer.Layer<Auth.SharedSignals.SsfReplayStore, never, OrmDatabase> =>
  Layer.effect(Auth.SharedSignals.SsfReplayStore, makeReplays(tables));
