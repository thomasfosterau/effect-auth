/**
 * The Drizzle guide's sign-up writer examples (`docs/guides/drizzle.md`),
 * compiled and run.
 *
 * The writers live in `testing/readme/`, between `README:begin` and
 * `README:end` markers, so the type check covers them; the first test checks the
 * guide shows each one verbatim. The rest run them on PGlite against a NOT NULL
 * users table and a nullable one, both mapping `email_verified_at`.
 */

import type { PGlite } from "@electric-sql/pglite";
import { count, eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import { readFile } from "node:fs/promises";
import { afterAll, assert, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import { databaseLayer } from "./Database.ts";
import { defineUsers, layer } from "./SingleTableIdentifierStore.ts";
import { migratedPglite, truncate } from "./testing/PgliteTemplate.ts";
import { createUser as notNullWriter } from "./testing/readme/NotNullWriter.ts";
import { createUser as nullableWriter } from "./testing/readme/NullableWriter.ts";
import { notNullUsers, nullableUsers, readmeTablesSql, setDb } from "./testing/readme/tables.ts";

let client: PGlite;

beforeAll(async () => {
  client = await migratedPglite();
  await client.exec(readmeTablesSql);
  setDb(drizzle({ client }));
});

afterAll(async () => {
  await client?.close();
});

beforeEach(async () => {
  await truncate(client, ["app_users_readme_strict", "app_users_readme"]);
});

const verifiedAt = DateTime.makeUnsafe("2026-10-15T00:00:00.000Z");
const ada: Auth.UserStore.NewUserIdentifier = {
  type: "email",
  value: "ada@example.com",
  verified: true,
  verifiedAt,
};

const region = async (file: string): Promise<string> => {
  const source = await readFile(new URL(file, import.meta.url), "utf8");
  const match = /\/\/ README:begin\n([\s\S]*?)\/\/ README:end\n/.exec(source);
  const body = match?.[1];
  assert(body !== undefined, `${file} has no README region`);
  return body;
};

const read = async (id: string) =>
  (
    await drizzle({ client })
      .select({
        email: nullableUsers.email,
        emailVerified: nullableUsers.emailVerified,
        emailVerifiedAt: nullableUsers.emailVerifiedAt,
      })
      .from(nullableUsers)
      .where(eq(nullableUsers.userId, id))
  )[0];

describe("README: sign-up writer examples", () => {
  it("the guide shows each compiled writer verbatim", async () => {
    const readme = await readFile(
      new URL("../../../docs/guides/drizzle.md", import.meta.url),
      "utf8",
    );
    await Array.reduce(
      ["./testing/readme/NotNullWriter.ts", "./testing/readme/NullableWriter.ts"],
      Promise.resolve(),
      async (previous, file) => {
        await previous;
        expect(readme).toContain("```ts\n" + (await region(file)) + "```");
      },
    );
  });

  it.effect(
    "NOT NULL: inserts the row with the address and its verification, and reports created",
    () =>
      Effect.gen(function* () {
        const result = yield* notNullWriter({ name: "Ada", identifier: ada });

        expect(result.created).toBe(true);
        expect(result.user.name).toBe("Ada");
        const rows = yield* Effect.promise(() =>
          drizzle({ client })
            .select()
            .from(notNullUsers)
            .where(eq(notNullUsers.userId, result.user.id)),
        );
        expect(rows).toMatchObject([
          {
            name: "Ada",
            email: ada.value,
            emailVerified: true,
            emailVerifiedAt: DateTime.toDateUtc(verifiedAt),
          },
        ]);
      }),
  );

  it.effect(
    "NOT NULL: fails with AuthError when there is no email address, and inserts nothing",
    () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(notNullWriter({ name: "Nobody" }));

        expect(error).toBeInstanceOf(Auth.Errors.AuthError);
        const [row] = yield* Effect.promise(() =>
          drizzle({ client }).select({ n: count() }).from(notNullUsers),
        );
        expect(row?.n).toBe(0);
      }),
  );

  it.effect(
    "nullable: inserts NULL when there is no address, and the address when there is one",
    () =>
      Effect.gen(function* () {
        const without = yield* nullableWriter({});
        const withAddress = yield* nullableWriter({ name: "Ada", identifier: ada });

        expect([without.created, withAddress.created]).toEqual([true, true]);
        expect([without.user.name, withAddress.user.name]).toEqual([undefined, "Ada"]);
        expect(yield* Effect.promise(() => read(without.user.id))).toEqual({
          email: null,
          emailVerified: false,
          emailVerifiedAt: null,
        });
        expect(yield* Effect.promise(() => read(withAddress.user.id))).toEqual({
          email: ada.value,
          emailVerified: true,
          emailVerifiedAt: DateTime.toDateUtc(verifiedAt),
        });
      }),
  );

  it.effect("NOT NULL: core's claim finds the address the writer put on the row", () =>
    Effect.gen(function* () {
      const users = defineUsers({
        table: notNullUsers,
        columns: {
          id: "userId",
          email: "email",
          emailVerified: "emailVerified",
          emailVerifiedAt: "emailVerifiedAt",
          createdAt: "createdAt",
        },
      });

      const created = yield* Effect.gen(function* () {
        const identifiers = yield* Auth.Identifier.IdentifierStore;
        return yield* Auth.UserStore.createUserWithIdentifier(identifiers, ada, (identifier) =>
          notNullWriter({ identifier }),
        );
      }).pipe(Effect.provide(layer(users).pipe(Layer.provide(databaseLayer(drizzle({ client }))))));

      expect(created.identifier).toMatchObject({
        id: created.user.id,
        userId: created.user.id,
        value: ada.value,
        verified: true,
        verifiedAt,
      });
    }),
  );
});
