/**
 * Drizzle `SessionStore` and the batched session reads, over a dialect's {@link
 * Tables} or a `defineSchema` mapping. Session ids are the token digests the
 * service computes. `touch` moves only the expiry columns, guarded so it never
 * recreates a deleted session. `createWithinLimit` is the one store method that
 * opens a transaction.
 */

import {
  and,
  asc,
  type Column,
  eq,
  gte,
  inArray,
  type SQL,
  sql,
  type SQLWrapper,
} from "drizzle-orm";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Request from "effect/Request";
import * as RequestResolver from "effect/RequestResolver";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as String from "effect/String";
import * as Auth from "@thomasfosterau/effect-auth";
import {
  resolveSchema,
  type SchemaInput,
  type SessionColumns,
  type SessionSchema,
  type StoreColumn,
  type UserSchema,
  writeValues,
} from "./Columns.ts";
import { type AuthDatabase, type DrizzleSelected, DrizzleDatabase } from "./Database.ts";
import {
  affectedRows,
  completeById,
  fromColumn,
  queryRunner,
  toColumn,
  transaction,
} from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/**
 * What a session read projects, whatever the underlying columns are called: the
 * mapping names them, so the row comes back under the store's own field names.
 */
type SessionRow = DrizzleSelected<SessionColumns>;

const toSession = (row: SessionRow): Auth.Types.Session => ({
  id: row.id,
  userId: row.userId,
  expiresAt: fromColumn(row.expiresAt),
  createdAt: fromColumn(row.createdAt),
  lastActivityAt: fromColumn(row.lastActivityAt),
  attributes: row.attributes ?? {},
});

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/** How many times `setAttributes` re-reads a row another writer changed under it. */
const ATTRIBUTE_WRITE_ATTEMPTS = 16;

/** `column`'s stored text, `''` for NULL. PostgreSQL's `char` is one character, and MySQL casts to no `text`. */
const textOf = (column: Column): SQL<string> =>
  String.startsWith("MySql")(column.columnType)
    ? sql<string>`coalesce(cast(${column} as char), '')`
    : sql<string>`coalesce(cast(${column} as text), '')`;

/** An expression as a field of a select, whose fields the stores type as columns. */
// SAFETY: drizzle's own `select` takes an expression wherever it takes a
// column, and `textOf` reads back as the string its cast yields.
const asField = (expression: SQLWrapper): StoreColumn<string> =>
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion, typescript/no-unsafe-class-instance-assignment, effect/casting-awareness -- see above
  expression as StoreColumn<string>;

/** `text` equals `value`; binary on MySQL, whose collations ignore case. */
const sameText = (column: Column, value: string): SQL =>
  String.startsWith("MySql")(column.columnType)
    ? sql`cast(${textOf(column)} as binary) = cast(${value} as binary)`
    : sql`${textOf(column)} = ${value}`;

/** Build a `SessionStore` over the ambient {@link DrizzleDatabase}. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.SessionStore.SessionStore.Service, never, DrizzleDatabase> =>
  Effect.gen(function* () {
    const handle = yield* DrizzleDatabase;
    const query = queryRunner(handle);
    const resolved = resolveSchema(schema);
    const sessions: SessionSchema = resolved.sessions;
    const users: UserSchema = resolved.users;
    const column = sessions.columns;
    const table = sessions.table;

    const get = (label: string, sessionId: string) =>
      query(label, (db) =>
        db.select(column).from(table).where(eq(column.id, sessionId)).limit(1).execute(),
      ).pipe(Effect.map((rows) => Option.map(Array.head(rows), toSession)));

    const insertQuery = (db: AuthDatabase, session: Auth.Types.Session) =>
      db.insert(table).values(
        writeValues(sessions, {
          id: session.id,
          userId: session.userId,
          expiresAt: toColumn(session.expiresAt),
          createdAt: toColumn(session.createdAt),
          lastActivityAt: toColumn(session.lastActivityAt),
          attributes: session.attributes,
        }),
      );

    const listQuery = (db: AuthDatabase, userId: string) =>
      db.select(column).from(table).where(eq(column.userId, userId)).orderBy(asc(column.createdAt));

    // The no-op write on the user's row comes first: it takes the row's lock
    // on PostgreSQL and MySQL (whose read view then starts at the list, after
    // the lock), and SQLite's transaction has begun IMMEDIATE, holding the
    // write lock. A second sign-in for the user waits, then reads the first
    // one's session. A user kept in another table takes no lock.
    const createWithinLimit = (
      session: Auth.Types.Session,
      limit: Auth.SessionStore.SessionLimit,
    ) =>
      transaction(handle, "session.createWithinLimit", (on) =>
        Effect.gen(function* () {
          yield* on.write("session.createWithinLimit.lock", (db) =>
            db
              .update(users.table)
              .set(writeValues(users, { updatedAt: sql`${users.columns.updatedAt}` }))
              .where(eq(users.columns.id, session.userId)),
          );
          const held = yield* on.rows("session.createWithinLimit.list", (db) =>
            listQuery(db, session.userId),
          );
          const outcome = Auth.SessionStore.planSessionLimit(held.map(toSession), limit);
          if (Option.isSome(outcome)) {
            const evicted = outcome.value.map((evictee) => evictee.id);
            if (Array.isReadonlyArrayNonEmpty(evicted)) {
              yield* on.write("session.createWithinLimit.evict", (db) =>
                db.delete(table).where(inArray(column.id, evicted)),
              );
            }
            yield* on.write("session.createWithinLimit.insert", (db) => insertQuery(db, session));
          }

          return outcome;
        }),
      );

    // The bag is one column with no version beside it, so the write is a
    // compare-and-set on the bag's stored text, in single statements: a driver
    // without transactions (D1) runs it too.
    const setAttributes = (
      sessionId: string,
      update: Auth.SessionStore.SessionAttributesUpdate,
      attempt: number,
    ): Effect.Effect<Option.Option<Auth.Types.Session>, Auth.Errors.AuthError> =>
      Effect.gen(function* () {
        const label = "session.setAttributes";
        const found = yield* query(label, (db) =>
          db
            .select({ ...column, storedText: asField(textOf(column.attributes)) })
            .from(table)
            .where(eq(column.id, sessionId))
            .limit(1)
            .execute(),
        ).pipe(Effect.map(Array.head));
        if (Option.isNone(found)) return Option.none();
        const next = Auth.SessionStore.applySessionAttributes(toSession(found.value), update);
        if (Option.isNone(next)) return Option.none();
        const matched = yield* affectedRows(
          label,
          query(label, (db) =>
            db
              .update(table)
              .set(writeValues(sessions, { attributes: next.value.attributes }))
              .where(
                and(eq(column.id, sessionId), sameText(column.attributes, found.value.storedText)),
              )
              .execute(),
          ),
        );
        if (matched > 0) return yield* get("session.setAttributes.read", sessionId);
        if (attempt >= ATTRIBUTE_WRITE_ATTEMPTS) {
          return yield* new Auth.Errors.AuthError({
            message: `drizzle ${label} failed: the session changed under ${attempt} attempts`,
          });
        }
        return yield* setAttributes(sessionId, update, attempt + 1);
      });

    return {
      create: (session) =>
        query("session.create", (db) => insertQuery(db, session).execute()).pipe(
          Effect.as(session),
        ),

      createWithinLimit,

      get: (sessionId) => get("session.get", sessionId),

      update: (session) =>
        query("session.update", (db) =>
          db
            .update(table)
            .set(
              writeValues(sessions, {
                expiresAt: toColumn(session.expiresAt),
                lastActivityAt: toColumn(session.lastActivityAt),
                attributes: session.attributes,
              }),
            )
            .where(eq(column.id, session.id))
            .execute(),
        ).pipe(Effect.as(session)),

      setAttributes: (sessionId, update) => setAttributes(sessionId, update, 1),

      touch: (sessionId, touch) =>
        Effect.gen(function* () {
          const matched = yield* affectedRows(
            "session.touch",
            query("session.touch", (db) =>
              db
                .update(table)
                .set(
                  writeValues(sessions, {
                    expiresAt: toColumn(touch.expiresAt),
                    lastActivityAt: toColumn(touch.lastActivityAt),
                  }),
                )
                .where(
                  and(
                    eq(column.id, sessionId),
                    gte(column.expiresAt, toColumn(touch.lastActivityAt)),
                  ),
                )
                .execute(),
            ),
          );

          return matched > 0 ? yield* get("session.touch.read", sessionId) : Option.none();
        }),

      delete: (sessionId) =>
        query("session.delete", (db) =>
          db.delete(table).where(eq(column.id, sessionId)).execute(),
        ).pipe(Effect.asVoid),

      deleteByUserId: (userId) =>
        query("session.deleteByUserId", (db) =>
          db.delete(table).where(eq(column.userId, userId)).execute(),
        ).pipe(Effect.asVoid),

      listByUserId: (userId) =>
        query("session.listByUserId", (db) => listQuery(db, userId).execute()).pipe(
          Effect.map((rows) => rows.map(toSession)),
        ),
    } satisfies typeof Auth.SessionStore.SessionStore.Service;
  });

/** `SessionStore` backed by drizzle, on top of {@link DrizzleDatabase}. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.SessionStore.SessionStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.SessionStore.SessionStore, make(schema));

// ---------------------------------------------------------------------------
// Request / Resolver
// ---------------------------------------------------------------------------

/**
 * Read one session by its id (the SHA-256 hash of the bearer token).
 *
 * Resolves to `None` on a miss, exactly like `SessionStore.get`. Issue it with
 * `Requests.getSession(id)` rather than constructing it by hand.
 */
export class GetSession extends Request.TaggedClass("GetSession")<
  { readonly id: string },
  Option.Option<Auth.Types.Session>,
  Auth.Errors.AuthError
> {}

/**
 * A resolver that collapses every {@link GetSession} in a batch into a single
 * `WHERE id IN (...)` query.
 *
 * Duplicate ids in the same batch are de-duplicated before the query is built,
 * so N concurrent lookups of the same session cost one row read.
 *
 * The returned resolver must be **shared** for batching to happen — requests
 * are grouped per resolver instance. Build it once behind
 * `Requests.AuthRequests`/`Requests.layer` rather than per call site.
 */
export const makeResolver = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<RequestResolver.RequestResolver<GetSession>, never, DrizzleDatabase> =>
  Effect.map(DrizzleDatabase, (handle) => {
    const query = queryRunner(handle);
    const sessions: SessionSchema = resolveSchema(schema).sessions;
    const column = sessions.columns;
    const table = sessions.table;

    return RequestResolver.make<GetSession>((entries) =>
      completeById(
        entries,
        (ids) =>
          query("session.getMany", (db) =>
            db.select(column).from(table).where(inArray(column.id, ids)).execute(),
          ),
        toSession,
      ),
    );
  });
