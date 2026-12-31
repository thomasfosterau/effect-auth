/**
 * Core sign-up over the single-table `IdentifierStore` on MySQL, without a MySQL
 * server.
 *
 * As in `SingleTableIdentifierStore.mysql.test.ts`, the dialect runs through
 * `drizzle-orm/mysql-proxy`: what is pinned is the SQL a server would receive.
 * On a NOT NULL `email` column the application's writer inserts the row with
 * the address core passes it, and the claim that follows reads the address back
 * from the row and writes nothing.
 */

import { boolean, datetime, mysqlTable, varchar } from "drizzle-orm/mysql-core";
import { drizzle, type MySqlRemoteDatabase } from "drizzle-orm/mysql-proxy";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Predicate from "effect/Predicate";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { databaseLayer } from "./Database.ts";
import { binaryVarchar } from "./MySqlSchema.ts";
import { defineUsers, layer } from "./SingleTableIdentifierStore.ts";
import {
  makeAppWriter,
  type UserRowInsert,
} from "@thomasfosterau/effect-auth-adapter-testing/SingleTableSignUpContract";

/** The application's users table with `email` NOT NULL. */
const strictUsers = mysqlTable("app_users_strict", {
  userId: varchar("id", { length: 255 }).primaryKey(),
  email: binaryVarchar("email", { length: 255 }).notNull().unique(),
  emailVerified: boolean("email_verified").notNull().default(false),
  createdAt: datetime("created_at", { mode: "date", fsp: 3 }).notNull(),
});

const strictMapping = defineUsers({
  table: strictUsers,
  columns: { id: "userId", email: "email", emailVerified: "emailVerified", createdAt: "createdAt" },
});

const CREATED_AT = DateTime.toDateUtc(DateTime.makeUnsafe("2026-10-15T00:00:00.000Z"));

interface Statement {
  readonly sql: string;
  readonly params: ReadonlyArray<unknown>;
}

/**
 * A proxy that records every statement and answers each `SELECT` on `email` with
 * the row the last `INSERT` wrote, or no row before any insert: the table as a
 * server would hold it after the application's writer ran.
 */
const makeProxy = () => {
  const statements: Array<Statement> = [];
  let inserted: ReadonlyArray<unknown> | null = null;
  const db: MySqlRemoteDatabase = drizzle(async (sql, params, method) => {
    statements.push({ sql, params });
    if (sql.startsWith("insert")) {
      // (`id`, `email`, `email_verified`, `created_at`), in the projection's order;
      // the proxy decodes nothing, so `created_at` is the `Date` mysql2's codecs give.
      inserted = [params[0], params[1], params[2] ? 1 : 0, CREATED_AT];
    }
    if (method === "all") return { rows: inserted === null ? [] : [[...inserted]] };
    return { rows: [{ insertId: 0, affectedRows: 1 }] };
  });
  return { db, statements };
};

describe("single-table MySQL / core sign-up on a NOT NULL email", () => {
  it.effect(
    "inserts the row with the address, then reads it back on users.email and writes nothing more",
    () =>
      Effect.gen(function* () {
        const proxy = makeProxy();
        const writer = makeAppWriter(async (row: UserRowInsert) => {
          const { email } = row;
          assert(Predicate.isString(email), "sign-up hands the writer the address");
          await proxy.db.insert(strictUsers).values({ ...row, userId: row.id, email });
        }, "writes");

        const result = yield* writer
          .withService((service) =>
            service.signUp({ email: "ada@example.com", password: "correct horse battery staple" }),
          )
          .pipe(Effect.provide(layer(strictMapping).pipe(Layer.provide(databaseLayer(proxy.db)))));

        const select =
          "select `id`, `email`, `email_verified`, `created_at` from `app_users_strict` where `app_users_strict`.`email` = ? limit ?";
        expect(proxy.statements.map((statement) => statement.sql)).toEqual([
          // Core's check that the address is free.
          select,
          // The application's writer, with the address core passed it.
          "insert into `app_users_strict` (`id`, `email`, `email_verified`, `created_at`) values (?, ?, ?, ?)",
          // The claim finds the address on the row, and the re-read confirms it is
          // this user's: no UPDATE follows.
          select,
          select,
        ]);
        expect(proxy.statements[1]?.params.slice(0, 3)).toEqual([
          result.user.id,
          "ada@example.com",
          false,
        ]);
        expect(writer.createdWith).toEqual([
          { type: "email", value: "ada@example.com", verified: false },
        ]);
        expect(result.identifier).toEqual({ type: "email", value: "ada@example.com" });
      }),
  );
});
