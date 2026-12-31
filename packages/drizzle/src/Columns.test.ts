/**
 * The stores, bound to tables this package did not define.
 *
 * The schema below is deliberately nothing like `Pg.tables`: `uuid` primary
 * keys instead of `text`, every column under a different name in TypeScript
 * *and* in SQL, and two `NOT NULL` columns the stores know nothing about. It is
 * the shape an application adopting effect-auth in place actually has — one
 * whose entity graph already has foreign keys into `users.id` — and the point
 * of the mapping is that nothing about it has to change.
 *
 * Exercised against a real PostgreSQL engine (PGlite), so `uuid`, `jsonb` and
 * `timestamptz` behave as they do in production.
 */

import type { PGlite } from "@electric-sql/pglite";
import { boolean, jsonb, pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";
import { drizzle, type PgliteDatabase } from "drizzle-orm/pglite";
import { eq, getTableName } from "drizzle-orm";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import { afterAll, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import { type AuthSchema, defineSchema, SchemaMappingError } from "./Columns.ts";
import { databaseLayer } from "./Database.ts";
import * as IdentifierStore from "./IdentifierStore.ts";
import { layer as storesLayer } from "./Layers.ts";
import { migratedPglite, truncate } from "./testing/PgliteTemplate.ts";
import * as UserStore from "./UserStore.ts";

type StoreServices =
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.Identifier.IdentifierStore;

// ---------------------------------------------------------------------------
// An application's own tables
// ---------------------------------------------------------------------------

const appUsers = pgTable("account", {
  /** `uuid`, not `text` — the rest of the application's graph points here. */
  key: uuid("account_id").primaryKey(),
  displayName: text("full_name"),
  avatar: text("avatar_url"),
  meta: jsonb("profile").$type<Auth.Types.Attributes>().notNull().default({}),
  /** A column the stores know nothing about, with a database-level default. */
  role: text("role").notNull().default("member"),
  born: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
  touched: timestamp("updated_at", { mode: "date", withTimezone: true }).notNull(),
});

const appSessions = pgTable("login", {
  digest: text("token_digest").primaryKey(),
  account: uuid("account_id").notNull(),
  expires: timestamp("expires_at", { mode: "date", withTimezone: true }).notNull(),
  born: timestamp("started_at", { mode: "date", withTimezone: true }).notNull(),
  lastSeen: timestamp("last_seen_at", { mode: "date", withTimezone: true }).notNull(),
  meta: jsonb("context").$type<Auth.Types.Attributes>().notNull().default({}),
  /** Another one, likewise defaulted. */
  origin: text("origin").notNull().default("web"),
});

const appIdentifiers = pgTable("handle", {
  key: uuid("handle_id").primaryKey(),
  account: uuid("account_id").notNull(),
  /** Plain `text`, with no `$type` — an application's column usually is. */
  kind: text("kind").notNull(),
  normalized: text("normalized").notNull(),
  confirmed: boolean("is_confirmed").notNull().default(false),
  confirmedOn: timestamp("confirmed_at", { mode: "date", withTimezone: true }),
  born: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
});

/** The application's own migration — this package emits none of it. */
const appMigration = [
  `CREATE TABLE account (
    account_id UUID PRIMARY KEY,
    full_name TEXT,
    avatar_url TEXT,
    profile JSONB NOT NULL DEFAULT '{}'::jsonb,
    role TEXT NOT NULL DEFAULT 'member',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
  )`,
  `CREATE TABLE login (
    token_digest TEXT PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES account(account_id),
    expires_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    context JSONB NOT NULL DEFAULT '{}'::jsonb,
    origin TEXT NOT NULL DEFAULT 'web'
  )`,
  `CREATE TABLE handle (
    handle_id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES account(account_id),
    kind TEXT NOT NULL,
    normalized TEXT NOT NULL,
    is_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    confirmed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
  )`,
  `CREATE UNIQUE INDEX handle_kind_normalized_key ON handle (kind, normalized)`,
];

// ---------------------------------------------------------------------------
// The mapping
// ---------------------------------------------------------------------------

const appSchema: AuthSchema = defineSchema({
  sessions: {
    table: appSessions,
    columns: {
      id: "digest",
      userId: "account",
      expiresAt: "expires",
      createdAt: "born",
      lastActivityAt: "lastSeen",
      attributes: "meta",
    },
  },
  users: {
    table: appUsers,
    columns: {
      id: "key",
      name: "displayName",
      image: "avatar",
      attributes: "meta",
      createdAt: "born",
      updatedAt: "touched",
    },
  },
  identifiers: {
    table: appIdentifiers,
    columns: {
      id: "key",
      userId: "account",
      type: "kind",
      value: "normalized",
      verified: "confirmed",
      verifiedAt: "confirmedOn",
      createdAt: "born",
    },
  },
});

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

const at = (offsetMs: number): DateTime.Utc =>
  DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offsetMs });

const date = (offsetMs: number): Date => DateTime.toDateUtc(at(offsetMs));

const userId = "3f1c0e8a-8b1a-4a5e-9c0e-0a1b2c3d4e5f";
const identifierId = "7a2d4b6c-1e3f-4058-9a7b-2c4d6e8f0a1b";

/**
 * The file's one in-memory Postgres, opened from the run's migrated template,
 * with the application's own tables applied on top, and emptied before
 * each test. Each test starts with the one `account` row the others read.
 */
let client: PGlite;

beforeAll(async () => {
  client = await migratedPglite();
  await Array.reduce(appMigration, Promise.resolve(), async (previous, statement) => {
    await previous;
    await client.exec(statement);
  });
});

afterAll(async () => {
  await client?.close();
});

beforeEach(async () => {
  await truncate(
    client,
    [appIdentifiers, appSessions, appUsers].map((table) => getTableName(table)),
  );
  await drizzle({ client })
    .insert(appUsers)
    .values({
      key: userId,
      displayName: "Ada",
      avatar: "https://example.com/ada.png",
      meta: { plan: "pro" },
      born: date(0),
      touched: date(5_000),
    })
    .execute();
});

/** Run `build`'s program against the stores, bound to the application's tables. */
const runWithDatabase = <A, E>(
  build: (db: PgliteDatabase) => Effect.Effect<A, E, StoreServices>,
): Promise<A> => {
  const db = drizzle({ client });
  return Effect.runPromise(
    build(db).pipe(Effect.provide(storesLayer(appSchema).pipe(Layer.provide(databaseLayer(db))))),
  );
};

// ---------------------------------------------------------------------------
// Type-level: what a mapping will and will not accept
// ---------------------------------------------------------------------------

/** Never called — every line is a compile-time assertion. */
const mappingRejects = () => [
  defineSchema({
    sessions: {
      table: appSessions,
      columns: {
        id: "digest",
        userId: "account",
        // @ts-expect-error `digest` is a text column; `expiresAt` needs a Date one.
        expiresAt: "digest",
        createdAt: "born",
        lastActivityAt: "lastSeen",
        attributes: "meta",
      },
    },
    users: {
      table: appUsers,
      columns: {
        id: "key",
        name: "displayName",
        image: "avatar",
        // @ts-expect-error `role` is text, not an attribute bag.
        attributes: "role",
        createdAt: "born",
        updatedAt: "touched",
      },
    },
    identifiers: {
      table: appIdentifiers,
      columns: {
        id: "key",
        userId: "account",
        type: "kind",
        // @ts-expect-error no such column on the application's table.
        value: "emailAddress",
        verified: "confirmed",
        verifiedAt: "confirmedOn",
        createdAt: "born",
      },
    },
  }),
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("stores over an application's own schema", () => {
  it("rejects a mapping whose columns do not read back as the store needs", () => {
    expect(Predicate.isFunction(mappingRejects)).toBe(true);
  });

  it.effect("reads a user out of uuid-keyed columns under the application's names", () =>
    Effect.gen(function* () {
      const user = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.flatMap(Auth.UserStore.UserStore, (store) => store.get(userId)),
        ),
      );

      expect(user).toEqual(
        Option.some({
          id: userId,
          name: "Ada",
          image: "https://example.com/ada.png",
          attributes: { plan: "pro" },
          createdAt: at(0),
          updatedAt: at(5_000),
        }),
      );
    }),
  );

  it.effect("round-trips a session, leaving the application's own columns to their defaults", () =>
    Effect.gen(function* () {
      const session: Auth.Types.Session = {
        id: "digest-1",
        userId,
        expiresAt: at(60_000),
        createdAt: at(0),
        lastActivityAt: at(0),
        attributes: { device: "laptop" },
      };

      const result = yield* Effect.promise(() =>
        runWithDatabase((db) =>
          Effect.gen(function* () {
            const store = yield* Auth.SessionStore.SessionStore;
            yield* store.create(session);
            const read = yield* store.get("digest-1");
            yield* store.update({ ...session, lastActivityAt: at(30_000) });
            const listed = yield* store.listByUserId(userId);

            // The columns the stores know nothing about kept their defaults, which
            // is what makes an insert of "only the mapped columns" safe.
            const rows = yield* Effect.orDie(
              Effect.tryPromise({
                try: () =>
                  db.select().from(appSessions).where(eq(appSessions.digest, "digest-1")).execute(),
                catch: (cause) =>
                  new Auth.Errors.AuthError({ message: "test setup failed", cause }),
              }),
            );

            yield* store.delete("digest-1");

            return {
              read,
              listed,
              origin: rows[0]?.origin,
              afterDelete: yield* store.get("digest-1"),
            };
          }),
        ),
      );

      expect(result.read).toEqual(Option.some(session));
      expect(result.listed).toEqual([{ ...session, lastActivityAt: at(30_000) }]);
      expect(result.origin).toBe("web");
      expect(Option.isNone(result.afterDelete)).toBe(true);
    }),
  );

  it.effect("claims and verifies an identifier through the application's columns", () =>
    Effect.gen(function* () {
      const identifier: Auth.Identifier.Identifier = {
        id: identifierId,
        userId,
        type: "email",
        value: "ada@example.com",
        verified: false,
        createdAt: at(0),
      };

      const result = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            yield* store.create(identifier);
            const byValue = yield* store.getByValue("email", "ada@example.com");
            const verified = yield* store.setVerified(identifierId, at(10_000));
            const listed = yield* store.listByUser(userId);
            const missing = yield* store.getByValue("username", "ada");

            return { byValue, verified, listed, missing };
          }),
        ),
      );

      expect(result.byValue).toEqual(Option.some(identifier));
      expect(result.verified).toEqual(
        Option.some({
          ...identifier,
          verified: true,
          verifiedAt: at(10_000),
        }),
      );
      expect(result.listed).toHaveLength(1);
      expect(Option.isNone(result.missing)).toBe(true);
    }),
  );

  it.effect("surfaces the application's own unique index as the claim mechanism", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            yield* store.create({
              id: identifierId,
              userId,
              type: "email",
              value: "ada@example.com",
              verified: false,
              createdAt: at(0),
            });
            return yield* Effect.exit(
              store.create({
                id: "2b3c4d5e-6f70-4812-9354-6a7b8c9d0e1f",
                userId,
                type: "email",
                value: "ada@example.com",
                verified: false,
                createdAt: at(1_000),
              }),
            );
          }),
        ),
      );

      expect(exit._tag).toBe("Failure");
    }),
  );
});

/** The application's schema with `users.promoted` set to `promoted`. */
const withPromoted = (
  promoted: Readonly<Record<string, "key" | "displayName" | "avatar" | "role">>,
) =>
  defineSchema({
    sessions: {
      table: appSessions,
      columns: {
        id: "digest",
        userId: "account",
        expiresAt: "expires",
        createdAt: "born",
        lastActivityAt: "lastSeen",
        attributes: "meta",
      },
    },
    users: {
      table: appUsers,
      columns: {
        id: "key",
        name: "displayName",
        image: "avatar",
        attributes: "meta",
        createdAt: "born",
        updatedAt: "touched",
      },
      promoted,
    },
    identifiers: {
      table: appIdentifiers,
      columns: {
        id: "key",
        userId: "account",
        type: "kind",
        value: "normalized",
        verified: "confirmed",
        verifiedAt: "confirmedOn",
        createdAt: "born",
      },
    },
  });

describe("defineSchema's promoted attributes", () => {
  // `createdAt`, `updatedAt` and the bag are refused at the type level: a
  // promoted column must read back as a string, number, boolean or null.
  it.each([
    ["key", "id"],
    ["displayName", "name"],
    ["avatar", "image"],
  ] as const)("refuses an attribute promoted onto %s, the %s column", (column, field) => {
    expect(() => withPromoted({ role: "role", owner: column })).toThrow(SchemaMappingError);
    expect(() => withPromoted({ owner: column })).toThrow(`the ${field} column`);
  });

  it("accepts an attribute promoted onto a column of its own", () => {
    expect(Record.keys(withPromoted({ role: "role" }).users.promoted)).toEqual(["role"]);
  });

  it("refuses an unknown promoted column at runtime", () => {
    expect(() =>
      // @ts-expect-error exercise an untyped JavaScript caller.
      withPromoted({ role: "missing" }),
    ).toThrow('unknown column "missing"');
  });
});

describe("a mapping with no identifiers table", () => {
  const singleTable = defineSchema({
    sessions: {
      table: appSessions,
      columns: {
        id: "digest",
        userId: "account",
        expiresAt: "expires",
        createdAt: "born",
        lastActivityAt: "lastSeen",
        attributes: "meta",
      },
    },
    users: {
      table: appUsers,
      columns: {
        id: "key",
        name: "displayName",
        image: "avatar",
        attributes: "meta",
        createdAt: "born",
        updatedAt: "touched",
      },
    },
  });

  it.effect("still serves the user store", () =>
    Effect.gen(function* () {
      const db = drizzle({ client });
      const user = yield* Effect.flatMap(Auth.UserStore.UserStore, (store) =>
        store.get(userId),
      ).pipe(Effect.provide(UserStore.layer(singleTable).pipe(Layer.provide(databaseLayer(db)))));
      expect(Option.map(user, ({ name }) => name)).toEqual(Option.some("Ada"));
    }),
  );

  it.effect("refuses to build an IdentifierStore, naming the missing mapping", () =>
    Effect.gen(function* () {
      const db = drizzle({ client });
      const exit = yield* Effect.exit(
        Effect.flatMap(Auth.Identifier.IdentifierStore, () => Effect.void).pipe(
          Effect.provide(IdentifierStore.layer(singleTable).pipe(Layer.provide(databaseLayer(db)))),
        ),
      );
      const defect = Result.getOrUndefined(Exit.findDefect(exit));
      expect(defect).toBeInstanceOf(SchemaMappingError);
      expect(String(defect)).toContain("names no identifiers table");
    }),
  );
});
