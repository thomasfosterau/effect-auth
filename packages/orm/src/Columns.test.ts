/**
 * The stores over an application's own tables through `defineSchema`: uuid
 * keys under the application's column names, promoted attributes, and
 * mappings that cannot work.
 */

import { it } from "@effect/vitest";
import * as Arr from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { describe, expect } from "vite-plus/test";
import * as Auth from "@thomasfosterau/effect-auth";
import { Client, Database } from "@thomasfosterau/effect-orm";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { Column, Table } from "@thomasfosterau/effect-orm-pg";
import * as PgMigrator from "@thomasfosterau/effect-orm-pg/Migrator";
import { defineSchema, resolveIdentifiers, SchemaMappingError } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import * as EmailPasswordStore from "./EmailPasswordStore.ts";
import * as SessionStore from "./SessionStore.ts";
import * as UserServiceStore from "./UserServiceStore.ts";
import * as UserStore from "./UserStore.ts";
import { pgDatabaseLayer } from "./testing/Engines.ts";

const users = Table.make("users", {
  userId: Column.uuid().named("id").primaryKey(),
  displayName: Column.text().named("display_name").nullable(),
  avatar: Column.text().nullable(),
  meta: Column.jsonb(Auth.Types.JsonObject).nullable(),
  password: Column.text().named("password_hash").nullable(),
  role: Column.literals(["user", "moderator", "admin"]).nullable().default("user"),
  plan: Column.text().nullable(),
  created: Column.timestamp().named("created_at"),
  updated: Column.timestamp().named("updated_at"),
});

const sessions = Table.make("user_sessions", {
  sessionId: Column.uuid().named("id").primaryKey(),
  owner: Column.uuid().named("user_id"),
  expires: Column.timestamp().named("expires_at"),
  created: Column.timestamp().named("created_at"),
  seen: Column.timestamp().named("last_seen_at"),
  data: Column.jsonb(Auth.Types.JsonObject).nullable(),
  device: Column.text().default("unknown"),
});

const app = Database.make("app", users, sessions);

const sessionColumns = {
  id: "sessionId",
  userId: "owner",
  expiresAt: "expires",
  createdAt: "created",
  lastActivityAt: "seen",
  attributes: "data",
} as const;

const userColumns = {
  id: "userId",
  name: "displayName",
  image: "avatar",
  createdAt: "created",
  updatedAt: "updated",
  passwordHash: "password",
} as const;

/** The users row's own bag, and `role` and `plan` promoted onto their columns. */
const withBag = defineSchema({
  sessions: { table: sessions, columns: sessionColumns },
  users: {
    table: users,
    columns: { ...userColumns, attributes: "meta" },
    promoted: { role: "role", plan: "plan" },
  },
});

/** No attribute bag: every attribute is a promoted column. */
const bagless = defineSchema({
  sessions: { table: sessions, columns: sessionColumns },
  users: { table: users, columns: userColumns, promoted: { role: "role", plan: "plan" } },
});

const database = pgDatabaseLayer(PgMigrator.apply(app), Client.make(app));

const ids = {
  ada: "00000000-0000-4000-8000-00000000000a",
  grace: "00000000-0000-4000-8000-00000000000b",
} as const;

const seed = (rows: ReadonlyArray<OrmTable.Insert<typeof users>>) =>
  Effect.gen(function* () {
    const db = yield* (yield* OrmDatabase).client;
    yield* db.deleteFrom(sessions).all();
    yield* db.deleteFrom(users).all();
    yield* Arr.match(rows, {
      onEmpty: () => Effect.void,
      onNonEmpty: (seeded) => db.insert(users).values(seeded).asEffect(),
    });
  }).pipe(Effect.orDie);

const at = (millis: number) => DateTime.makeUnsafe(millis);

// The type check is the test: a mapping whose column reads back as the wrong type.
export const mistypedMapping = () =>
  defineSchema({
    // @ts-expect-error `device` is text, not an instant
    sessions: { table: sessions, columns: { ...sessionColumns, expiresAt: "device" } },
    users: { table: users, columns: userColumns },
  });

describe("stores over an application's own schema", () => {
  it("refuses a promoted attribute mapped onto a fixed column", () => {
    expect(() =>
      defineSchema({
        sessions: { table: sessions, columns: sessionColumns },
        users: { table: users, columns: userColumns, promoted: { nickname: "displayName" } },
      }),
    ).toThrow(SchemaMappingError);
  });

  it("refuses an IdentifierStore over a mapping with no identifiers table", () => {
    expect(() => resolveIdentifiers(withBag)).toThrow(/names no identifiers table/);
  });

  it.layer(database)((layered) => {
    layered.effect("round-trips a session under the application's names and defaults", () =>
      Effect.gen(function* () {
        yield* seed([{ userId: ids.ada, created: at(0), updated: at(0) }]);
        const store = yield* SessionStore.make(withBag);
        const session: Auth.Types.Session = {
          id: "00000000-0000-4000-8000-0000000000f1",
          userId: ids.ada,
          expiresAt: at(60_000),
          createdAt: at(0),
          lastActivityAt: at(0),
          attributes: { ip: "127.0.0.1" },
        };
        yield* store.create(session);
        expect(yield* store.get(session.id)).toEqual(Option.some(session));
        const touched = yield* store.touch(session.id, {
          expiresAt: at(120_000),
          lastActivityAt: at(30_000),
        });
        expect(Option.map(touched, (found) => found.expiresAt)).toEqual(Option.some(at(120_000)));
        // A session that expired before the touch stays expired.
        const late = yield* store.touch(session.id, {
          expiresAt: at(500_000),
          lastActivityAt: at(400_000),
        });
        expect(late).toEqual(Option.none());
      }),
    );

    layered.effect("reads promoted columns into the attributes, the column owning its key", () =>
      Effect.gen(function* () {
        yield* seed([
          {
            userId: ids.ada,
            meta: { role: "admin", theme: "dark" },
            role: "moderator",
            created: at(0),
            updated: at(0),
          },
          {
            userId: ids.grace,
            meta: { role: "admin" },
            role: null,
            created: at(0),
            updated: at(0),
          },
        ]);
        const store = yield* UserStore.make(withBag);
        const ada = yield* store.get(ids.ada);
        const grace = yield* store.get(ids.grace);
        // A stale `role` in the bag never leaks past the column that owns the key.
        expect(Option.map(ada, (user) => user.attributes)).toEqual(
          Option.some({ role: "moderator", theme: "dark" }),
        );
        expect(Option.map(grace, (user) => user.attributes)).toEqual(Option.some({}));
      }),
    );

    layered.effect(
      "creates a user with promoted attributes in their columns and the rest in the bag",
      () =>
        Effect.gen(function* () {
          yield* seed([]);
          const store = yield* EmailPasswordStore.make(withBag);
          const { user } = yield* store.createUser({
            name: "Ada",
            attributes: { role: "moderator", theme: "dark" },
          });
          const db = yield* (yield* OrmDatabase).client;
          const [row] = yield* db
            .select({ role: users.role, meta: users.meta, name: users.displayName })
            .from(users);
          expect(row).toEqual({ role: "moderator", meta: { theme: "dark" }, name: "Ada" });
          expect(user.attributes).toEqual({ role: "moderator", theme: "dark" });
        }),
    );

    layered.effect("fails a write of an unpromoted attribute when the table has no bag", () =>
      Effect.gen(function* () {
        yield* seed([]);
        const store = yield* EmailPasswordStore.make(bagless);
        const failure = yield* Effect.flip(store.createUser({ attributes: { theme: "dark" } }));
        expect(failure).toBeInstanceOf(Auth.Errors.AuthError);
        expect(failure.message).toMatch(/no attribute bag for theme/);
      }),
    );

    layered.effect("updates a promoted attribute in its column and clears it on removal", () =>
      Effect.gen(function* () {
        yield* seed([{ userId: ids.ada, plan: "free", created: at(0), updated: at(0) }]);
        const store = yield* UserServiceStore.make(bagless);
        const updated = yield* store.updateAttributes(ids.ada, {
          set: { plan: "pro" },
          remove: ["role"],
          updatedAt: at(1_000),
        });
        expect(Option.map(updated, (user) => user.attributes)).toEqual(
          Option.some({ plan: "pro" }),
        );
        expect(Option.map(updated, (user) => user.updatedAt)).toEqual(Option.some(at(1_000)));
      }),
    );

    layered.effect("keeps the password hash out of the user and reads it back on its own", () =>
      Effect.gen(function* () {
        yield* seed([{ userId: ids.ada, password: "hash", created: at(0), updated: at(0) }]);
        const passwords = yield* EmailPasswordStore.make(withBag);
        const store = yield* UserStore.make(withBag);
        expect(yield* passwords.getPasswordHash(ids.ada)).toEqual(Option.some("hash"));
        yield* passwords.clearPasswordHash(ids.ada);
        expect(yield* passwords.getPasswordHash(ids.ada)).toEqual(Option.none());
        expect(Option.map(yield* store.get(ids.ada), (user) => "passwordHash" in user)).toEqual(
          Option.some(false),
        );
      }),
    );
  });
});
