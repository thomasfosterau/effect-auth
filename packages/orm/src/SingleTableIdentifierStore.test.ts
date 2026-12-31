/**
 * The single-table `IdentifierStore` on PGlite, over three application-shaped
 * users tables: a nullable email, a NOT NULL one, and one with its own
 * verification time. Runs the shared contract (`@thomasfosterau/effect-auth-adapter-testing/IdentifierStoreContract`)
 * for each shape and the core's published suite.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as ManagedRuntime from "effect/ManagedRuntime";
import * as Option from "effect/Option";
import { afterAll, beforeEach, describe, expect, it } from "vite-plus/test";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { Client, count, eq } from "@thomasfosterau/effect-orm";
import * as PgMigrator from "@thomasfosterau/effect-orm-pg/Migrator";
import * as OrmDatabase from "@thomasfosterau/effect-orm/Database";
import * as Index from "@thomasfosterau/effect-orm/TableIndex";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { Column, Table } from "@thomasfosterau/effect-orm-pg";
import { type AnyClient, OrmDatabase as Handle } from "./Database.ts";
import { defineUsers, layer, type SingleTableUsers } from "./SingleTableIdentifierStore.ts";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import {
  signUpContract,
  type UserRowInsert,
} from "@thomasfosterau/effect-auth-adapter-testing/SingleTableSignUpContract";
import { pgDatabaseLayer } from "./testing/Engines.ts";
import {
  identifierStoreContract,
  notNullContract,
  singleTableContract,
  USER,
  USER_CREATED_AT,
  verifiedAtContract,
} from "@thomasfosterau/effect-auth-adapter-testing/IdentifierStoreContract";

const appUsers = Table.make("app_users", {
  userId: Column.uuid().named("id").primaryKey(),
  name: Column.text().nullable(),
  email: Column.text().nullable(),
  emailVerified: Column.boolean().named("email_verified").default(false),
  createdAt: Column.timestamp().named("created_at"),
  updatedAt: Column.timestamp().named("updated_at"),
});

const strictUsers = Table.make("app_users_strict", {
  userId: Column.uuid().named("id").primaryKey(),
  email: Column.text(),
  emailVerified: Column.boolean().named("email_verified").default(false),
  createdAt: Column.timestamp().named("created_at"),
});

const verifiedUsers = Table.make("app_users_verified", {
  userId: Column.uuid().named("id").primaryKey(),
  email: Column.text().nullable(),
  emailVerified: Column.boolean().named("email_verified").default(false),
  emailVerifiedAt: Column.timestamp().named("email_verified_at").nullable(),
  createdAt: Column.timestamp().named("created_at"),
});

const signUpUsers = Table.make("app_users_sign_up", {
  userId: Column.uuid().named("id").primaryKey(),
  email: Column.varchar(255).nullable(),
  emailVerified: Column.boolean().named("email_verified").default(false),
  createdAt: Column.timestamp().named("created_at"),
});

const strictSignUpUsers = Table.make("app_users_sign_up_strict", {
  userId: Column.uuid().named("id").primaryKey(),
  email: Column.varchar(255),
  emailVerified: Column.boolean().named("email_verified").default(false),
  createdAt: Column.timestamp().named("created_at"),
});

const app = OrmDatabase.make(
  "app",
  signUpUsers,
  Index.make("app_users_sign_up_email_key", signUpUsers, [signUpUsers.email], { unique: true }),
  strictSignUpUsers,
  Index.make("app_users_sign_up_strict_email_key", strictSignUpUsers, [strictSignUpUsers.email], {
    unique: true,
  }),
  appUsers,
  Index.make("app_users_email_key", appUsers, [appUsers.email], { unique: true }),
  strictUsers,
  Index.make("app_users_strict_email_key", strictUsers, [strictUsers.email], { unique: true }),
  verifiedUsers,
  Index.make("app_users_verified_email_key", verifiedUsers, [verifiedUsers.email], {
    unique: true,
  }),
);

const usersMapping = defineUsers({
  table: appUsers,
  columns: { id: "userId", email: "email", emailVerified: "emailVerified", createdAt: "createdAt" },
});

const strictMapping = defineUsers({
  table: strictUsers,
  columns: { id: "userId", email: "email", emailVerified: "emailVerified", createdAt: "createdAt" },
});

const verifiedMapping = defineUsers({
  table: verifiedUsers,
  columns: {
    id: "userId",
    email: "email",
    emailVerified: "emailVerified",
    emailVerifiedAt: "emailVerifiedAt",
    createdAt: "createdAt",
  },
});

/** One database for the file, behind a runtime; each case provides its store. */
const runtime = ManagedRuntime.make(pgDatabaseLayer(PgMigrator.apply(app), Client.make(app)));
afterAll(() => runtime.dispose());

const currentClient = Effect.flatMap(Handle, (handle) => handle.client);

const withClient = <A, E>(body: (client: AnyClient) => Effect.Effect<A, E>): Promise<A> =>
  runtime.runPromise(Effect.flatMap(currentClient, body));

beforeEach(() =>
  withClient((client) =>
    Effect.forEach(
      [appUsers, strictUsers, verifiedUsers, signUpUsers, strictSignUpUsers],
      (table: OrmTable.AnyTable) => client.deleteFrom(table).all().asEffect(),
      { concurrency: 1, discard: true },
    ),
  ),
);

const runWith =
  (mapping: SingleTableUsers) =>
  <A, E>(build: () => Effect.Effect<A, E, Auth.Identifier.IdentifierStore | Handle>): Promise<A> =>
    runtime.runPromise(Effect.suspend(build).pipe(Effect.provide(layer(mapping))));

const readRow =
  (
    table:
      | typeof appUsers
      | typeof strictUsers
      | typeof verifiedUsers
      | typeof signUpUsers
      | typeof strictSignUpUsers,
  ) =>
  (userId: string) =>
    withClient((client) =>
      client
        .select({ email: table.email, emailVerified: table.emailVerified })
        .from(table)
        .where(eq(table.userId, userId))
        .limit(1)
        .asEffect(),
    )
      .then((rows) => Option.getOrNull(Array.head(rows)))
      .then((row) =>
        row === null
          ? null
          : {
              ...row,
              email: Option.getOrNull(
                Option.isOption(row.email) ? row.email : Option.some(row.email),
              ),
            },
      );

// oxlint-disable-next-line effect/no-unsafe-dictionary-type -- rows for whichever fixture table, which effect-orm encodes
const seed = (table: OrmTable.AnyTable, rows: ReadonlyArray<Record<string, unknown>>) =>
  withClient((client) => client.insert(table).values(rows).asEffect());

const baseRow = (userId: string) => ({ userId, createdAt: USER_CREATED_AT });

const harness = {
  run: runWith(usersMapping),
  seedUsers: () =>
    seed(
      appUsers,
      [USER.ada, USER.grace].map((userId) => ({
        userId,
        createdAt: USER_CREATED_AT,
        updatedAt: USER_CREATED_AT,
      })),
    ),
  readUserRow: readRow(appUsers),
};

identifierStoreContract("single-table PostgreSQL", harness);
singleTableContract("single-table PostgreSQL", harness);

notNullContract("single-table PostgreSQL", {
  run: runWith(strictMapping),
  seedUsers: () =>
    seed(strictUsers, [
      { ...baseRow(USER.ada), email: "ada@example.com" },
      { ...baseRow(USER.grace), email: "grace@example.com" },
    ]),
  readUserRow: readRow(strictUsers),
  deleteUserRow: (userId) =>
    withClient((client) =>
      client.deleteFrom(strictUsers).where(eq(strictUsers.userId, userId)).asEffect(),
    ),
});

verifiedAtContract("single-table PostgreSQL", {
  run: runWith(verifiedMapping),
  seedUsers: () => seed(verifiedUsers, [baseRow(USER.ada), baseRow(USER.grace)]),
  readUserRow: readRow(verifiedUsers),
  readVerifiedAt: (userId) =>
    withClient((client) =>
      client
        .select({ verifiedAt: verifiedUsers.emailVerifiedAt })
        .from(verifiedUsers)
        .where(eq(verifiedUsers.userId, userId))
        .limit(1)
        .asEffect(),
    )
      .then((rows) => Option.getOrNull(Option.flatMap(Array.head(rows), (row) => row.verifiedAt)))
      .then((at) => (at === null ? null : DateTime.toDateUtc(at))),
});

describe("defineUsers", () => {
  it("reads the email column's NOT NULL setting", () => {
    expect(usersMapping.emailNullable).toBe(true);
    expect(strictMapping.emailNullable).toBe(false);
  });

  it("replace refuses other identifier types and ids that are not the user id", async () => {
    await runWith(usersMapping)(() =>
      Effect.gen(function* () {
        const store = yield* Auth.Identifier.IdentifierStore;
        const username: Auth.Identifier.Identifier = {
          id: "old-username",
          userId: USER.ada,
          type: "username",
          value: "ada",
          verified: false,
          createdAt: USER_CREATED_AT,
        };
        const failure = yield* Effect.flip(
          store.replace(username, {
            ...username,
            id: "new-username",
            value: "ada-new",
          }),
        );
        expect(failure).toBeInstanceOf(Auth.Errors.AuthError);
        const email: Auth.Identifier.Identifier = {
          id: "not-the-user-id",
          userId: USER.ada,
          type: "email",
          value: "ada@example.com",
          verified: false,
          createdAt: USER_CREATED_AT,
        };
        expect(
          yield* store.replace(email, {
            ...email,
            id: "new-email-id",
            value: "new@example.com",
          }),
        ).toEqual(Option.none());
      }),
    );
  });
});

conformance(
  "single-table PostgreSQL",
  Testing.identifierStoreConformance({
    seedUser: (user) =>
      Effect.flatMap(currentClient, (db) =>
        db
          .insert(appUsers)
          .values({ userId: user.id, createdAt: user.createdAt, updatedAt: user.updatedAt })
          .asEffect(),
      ).pipe(Effect.orDie),
  }),
  (effect) => runWith(usersMapping)(() => effect),
);

const signUpHarness = (table: typeof signUpUsers | typeof strictSignUpUsers) => ({
  run: runWith(
    defineUsers({
      table,
      columns: {
        id: "userId",
        email: "email",
        emailVerified: "emailVerified",
        createdAt: "createdAt",
      },
    }),
  ),
  insertUser: (row: UserRowInsert) =>
    seed(table, [
      {
        userId: row.id,
        ...(row.email !== null && { email: row.email }),
        emailVerified: row.emailVerified,
        createdAt: DateTime.fromDateUnsafe(row.createdAt),
      },
    ]),
  readUserRow: readRow(table),
  countUserRows: () =>
    withClient((client) => client.select({ n: count() }).from(table).asEffect()).then((rows) =>
      Option.getOrElse(
        Option.map(Array.head(rows), (row) => row.n),
        () => 0,
      ),
    ),
});

signUpContract("single-table PostgreSQL", false, signUpHarness(strictSignUpUsers));
signUpContract("single-table PostgreSQL", true, signUpHarness(signUpUsers));
