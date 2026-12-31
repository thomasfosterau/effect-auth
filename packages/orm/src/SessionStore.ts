/**
 * `SessionStore` over effect-orm.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Request from "effect/Request";
import * as RequestResolver from "effect/RequestResolver";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, asc, eq, gte, inArray, sql } from "@thomasfosterau/effect-orm";
import { resolveSchema, type SchemaInput, writeValues } from "./Columns.ts";
import { type AnyClient, OrmDatabase } from "./Database.ts";
import {
  completeById,
  landed,
  queryRunner,
  routed,
  rowsAs,
  transaction,
  type Query,
  valueOrElse,
} from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

interface SessionRow {
  readonly id: string;
  readonly userId: string;
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
  readonly lastActivityAt: DateTime.Utc;
  readonly attributes: Auth.Types.JsonObject | Option.Option<Auth.Types.JsonObject>;
}

interface StoredSessionRow extends SessionRow {
  readonly storedText: string;
}

/** How many times `setAttributes` re-reads a row another writer changed under it. */
const ATTRIBUTE_WRITE_ATTEMPTS = 16;

const toSession = (row: SessionRow): Auth.Types.Session => ({
  id: row.id,
  userId: row.userId,
  expiresAt: row.expiresAt,
  createdAt: row.createdAt,
  lastActivityAt: row.lastActivityAt,
  attributes: valueOrElse(row.attributes, () => ({})),
});

/** `SessionStore` over the sessions table of `schema` (this package's PostgreSQL tables by default). */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.SessionStore.SessionStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const { sessions, users } = resolveSchema(schema);
    const column = sessions.columns;
    const table = sessions.table;
    const asRows = rowsAs<SessionRow>();

    const byId = (db: AnyClient, sessionId: string) =>
      db.select(column).from(table).where(eq(column.id, sessionId)).limit(1);

    const insert = (db: AnyClient, session: Auth.Types.Session) =>
      db.insert(table).values(
        writeValues(sessions, {
          id: session.id,
          userId: session.userId,
          expiresAt: session.expiresAt,
          createdAt: session.createdAt,
          lastActivityAt: session.lastActivityAt,
          attributes: session.attributes,
        }),
      );

    const list = (db: AnyClient, userId: string) =>
      db.select(column).from(table).where(eq(column.userId, userId)).orderBy(asc(column.createdAt));

    // The no-op write on the user's row comes first: it takes the row's lock on
    // PostgreSQL, and SQLite's write lock, so a second sign-in for the user
    // waits and then reads the first one's session. A user kept in another
    // database takes no lock.
    const createWithinLimit = (
      session: Auth.Types.Session,
      limit: Auth.SessionStore.SessionLimit,
    ) =>
      transaction(handle, "session.createWithinLimit", (on: Query) =>
        Effect.gen(function* () {
          yield* on("session.createWithinLimit.lock", (db) =>
            db
              .update(users.table)
              .set(writeValues(users, { updatedAt: users.columns.updatedAt }))
              .where(eq(users.columns.id, session.userId)),
          );
          const held = yield* on("session.createWithinLimit.list", (db) =>
            list(db, session.userId).pipe(Effect.map(asRows)),
          );
          const outcome = Auth.SessionStore.planSessionLimit(held.map(toSession), limit);
          if (Option.isSome(outcome)) {
            const evicted = outcome.value.map((evictee) => evictee.id);
            if (Array.isReadonlyArrayNonEmpty(evicted)) {
              yield* on("session.createWithinLimit.evict", (db) =>
                db.deleteFrom(table).where(inArray(column.id, evicted)),
              );
            }
            yield* on("session.createWithinLimit.insert", (db) => insert(db, session));
          }

          return outcome;
        }),
      );

    const get = (label: string, sessionId: string) =>
      query(label, (db) => read(byId(db, sessionId)).asEffect()).pipe(
        Effect.map((rows) => Option.map(Array.head(asRows(rows)), toSession)),
      );

    // The bag is one column with no version beside it, so the write is a
    // compare-and-set on the bag's stored text, which a `json` column can be
    // compared by too and which no codec rewrites.
    const storedText = sql`COALESCE(CAST(${column.attributes} AS TEXT), '')`.as(Schema.String);
    const setAttributes = (
      sessionId: string,
      change: Auth.SessionStore.SessionAttributesUpdate,
      attempt: number,
    ): Effect.Effect<Option.Option<Auth.Types.Session>, Auth.Errors.AuthError> =>
      Effect.gen(function* () {
        const label = "session.setAttributes";
        const found = yield* query(label, (db) =>
          db
            .select({ ...column, storedText })
            .from(table)
            .where(eq(column.id, sessionId))
            .limit(1)
            .primary()
            .asEffect(),
        ).pipe(Effect.map((rows) => Array.head(rowsAs<StoredSessionRow>()(rows))));
        if (Option.isNone(found)) return Option.none();
        const next = Auth.SessionStore.applySessionAttributes(toSession(found.value), change);
        if (Option.isNone(next)) return Option.none();
        const rows = yield* query(label, (db) =>
          db
            .update(table)
            .set(writeValues(sessions, { attributes: next.value.attributes }))
            .where(and(eq(column.id, sessionId), eq(storedText, found.value.storedText)))
            .returning(column),
        );
        if (landed(rows)) return Option.map(Array.head(asRows(rows)), toSession);
        if (attempt >= ATTRIBUTE_WRITE_ATTEMPTS) {
          return yield* new Auth.Errors.AuthError({
            message: `effect-orm ${label} failed: the session changed under ${attempt} attempts`,
          });
        }
        return yield* setAttributes(sessionId, change, attempt + 1);
      });

    return {
      create: (session) =>
        query("session.create", (db) => insert(db, session)).pipe(Effect.as(session)),

      createWithinLimit,

      get: (sessionId) => get("session.get", sessionId),

      update: (session) =>
        query("session.update", (db) =>
          db
            .update(table)
            .set(
              writeValues(sessions, {
                expiresAt: session.expiresAt,
                lastActivityAt: session.lastActivityAt,
                attributes: session.attributes,
              }),
            )
            .where(eq(column.id, session.id)),
        ).pipe(Effect.as(session)),

      setAttributes: (sessionId, change) => setAttributes(sessionId, change, 1),

      touch: (sessionId, touch) =>
        query("session.touch", (db) =>
          db
            .update(table)
            .set(
              writeValues(sessions, {
                expiresAt: touch.expiresAt,
                lastActivityAt: touch.lastActivityAt,
              }),
            )
            .where(and(eq(column.id, sessionId), gte(column.expiresAt, touch.lastActivityAt)))
            .returning(column),
        ).pipe(Effect.map((rows) => Option.map(Array.head(asRows(rows)), toSession))),

      delete: (sessionId) =>
        query("session.delete", (db) => db.deleteFrom(table).where(eq(column.id, sessionId))).pipe(
          Effect.asVoid,
        ),

      deleteByUserId: (userId) =>
        query("session.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(column.userId, userId)),
        ).pipe(Effect.asVoid),

      listByUserId: (userId) =>
        query("session.listByUserId", (db) => read(list(db, userId)).asEffect()).pipe(
          Effect.map((rows) => asRows(rows).map(toSession)),
        ),
    } satisfies typeof Auth.SessionStore.SessionStore.Service;
  });

/** `SessionStore` as a layer. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.SessionStore.SessionStore, never, OrmDatabase> =>
  Layer.effect(Auth.SessionStore.SessionStore, make(schema));

/** One session by id, for the batched resolver. */
export class GetSession extends Request.TaggedClass("GetSession")<
  { readonly id: string },
  Option.Option<Auth.Types.Session>,
  Auth.Errors.AuthError
> {}

/** Resolve a batch of `GetSession`s with one query. */
export const makeResolver = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<RequestResolver.RequestResolver<GetSession>, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const { sessions } = resolveSchema(schema);
    const column = sessions.columns;
    const asRows = rowsAs<SessionRow>();
    return RequestResolver.make<GetSession>((entries) =>
      completeById(
        entries,
        (ids) =>
          query("session.getMany", (db) =>
            read(db.select(column).from(sessions.table).where(inArray(column.id, ids))).asEffect(),
          ).pipe(Effect.map(asRows)),
        toSession,
      ),
    );
  });
