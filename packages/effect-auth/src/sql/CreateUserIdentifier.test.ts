/**
 * effect-auth/sql keeps identifiers in `auth_identifiers`, apart from the user
 * row, so it ignores the `identifier` core passes to `createUser`: every
 * `createUser` seam inserts the user with no identifier and reports
 * `created: true`, and the claim that follows records the address, as it does
 * without the field.
 */

import type { PGlite } from "@electric-sql/pglite";
import * as PgliteClient from "@effect/sql-pglite/PgliteClient";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { afterAll, beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "../index.ts";
import { layer } from "./Stores.ts";
import { migratedPglite } from "./testing/PgliteTemplate.ts";

let database: PGlite;

beforeAll(async () => {
  database = await migratedPglite();
});

afterAll(async () => {
  await database?.close();
});

type Stores = Layer.Success<typeof layer>;

const run = <A, E>(program: Effect.Effect<A, E, Stores>) =>
  program.pipe(
    Effect.provide(layer.pipe(Layer.provide(PgliteClient.layer({ liveClient: database })))),
  );

const identifierFor = (value: string): Auth.UserStore.NewUserIdentifier => ({
  type: "email",
  value,
  verified: true,
  verifiedAt: DateTime.makeUnsafe("2026-10-15T00:00:00.000Z"),
});

describe("effect-auth/sql: createUser ignores the identifier", () => {
  it.effect("every createUser seam inserts a new user without an identifier", () =>
    Effect.gen(function* () {
      const result = yield* run(
        Effect.gen(function* () {
          const identifiers = yield* Auth.Identifier.IdentifierStore;
          const created = [
            yield* (yield* Auth.Email.EmailPasswordStore).createUser({
              identifier: identifierFor("password@example.com"),
            }),
            yield* (yield* Auth.OAuth.OAuthUserStore).createUser({
              identifier: identifierFor("oauth@example.com"),
            }),
            yield* (yield* Auth.MagicLink.MagicLinkUserStore).createUser({
              identifier: identifierFor("link@example.com"),
            }),
            yield* (yield* Auth.Email.EmailOtpUserStore).createUser({
              identifier: identifierFor("otp@example.com"),
            }),
            yield* (yield* Auth.Admin.AdminUserStore).createUser({
              identifier: identifierFor("admin@example.com"),
            }),
          ];
          const held = (yield* Effect.forEach(
            created,
            ({ user }) => identifiers.listByUser(user.id),
            { concurrency: 1 },
          )).flat();

          return { created, held };
        }),
      );

      expect(result.created).toHaveLength(5);
      // A plain insert: each one reports a new user.
      expect(result.created.map(({ created }) => created)).toEqual([true, true, true, true, true]);
      expect(result.held).toEqual([]);
    }),
  );

  it.effect("the claim that follows records the address in auth_identifiers", () =>
    Effect.gen(function* () {
      const result = yield* run(
        Effect.gen(function* () {
          const identifiers = yield* Auth.Identifier.IdentifierStore;
          const store = yield* Auth.Email.EmailPasswordStore;
          const created = yield* Auth.UserStore.createUserWithIdentifier(
            identifiers,
            identifierFor("ada@example.com"),
            (identifier) => store.createUser({ identifier }),
          );

          return { created, listed: yield* identifiers.listByUser(created.user.id) };
        }),
      );

      expect(result.listed).toEqual([result.created.identifier]);
      expect(result.created.identifier).toMatchObject({
        userId: result.created.user.id,
        type: "email",
        value: "ada@example.com",
        verified: true,
      });
    }),
  );
});
