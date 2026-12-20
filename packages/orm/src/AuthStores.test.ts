/**
 * The core's published conformance suites for every store, on PGlite and on
 * `node:sqlite`, over this package's own tables.
 */

import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { afterAll, beforeAll, describe, expect } from "vite-plus/test";
import * as ApiKeyStore from "./ApiKeyStore.ts";
import { resolveSchema, writeValues } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import * as DeviceAuthorizationStore from "./DeviceAuthorizationStore.ts";
import * as IdentifierStore from "./IdentifierStore.ts";
import * as RateLimitStore from "./RateLimitStore.ts";
import * as SessionStore from "./SessionStore.ts";
import * as TokenStore from "./TokenStore.ts";
import * as UserServiceStore from "./UserServiceStore.ts";
import * as UserStore from "./UserStore.ts";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import { writeOptional } from "./internal.ts";
import { engines, runtime } from "./testing/Engines.ts";

engines.forEach(({ label, tables, database }) => {
  const stores = runtime(
    Layer.mergeAll(
      SessionStore.layer(tables),
      UserStore.layer(tables),
      UserServiceStore.layer(tables),
      IdentifierStore.layer(tables),
      ApiKeyStore.layer(tables),
      RateLimitStore.layer(tables),
      TokenStore.layer(tables),
      DeviceAuthorizationStore.layer(tables),
    ),
    database,
  );
  // Opens the database and migrates it under `hookTimeout`, not the first case's timeout.
  beforeAll(() => stores.runPromise(Effect.void));
  afterAll(() => stores.dispose());

  const users = resolveSchema(tables).users;
  const seedUser = (user: Auth.Types.User) =>
    Effect.gen(function* () {
      const { client } = yield* OrmDatabase;
      const db = yield* client;
      yield* db.insert(users.table).values(
        writeValues(users, {
          id: user.id,
          name: writeOptional(user.name),
          image: writeOptional(user.image),
          attributes: user.attributes,
          createdAt: user.createdAt,
          updatedAt: user.updatedAt,
        }),
      );
    }).pipe(Effect.orDie);

  conformance(`${label}: SessionStore`, Testing.sessionStoreConformance({ seedUser }), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: UserStore`, Testing.userStoreConformance({ seedUser }), (effect) =>
    stores.runPromise(effect),
  );
  conformance(
    `${label}: UserServiceStore`,
    Testing.userServiceStoreConformance({ seedUser }),
    (effect) => stores.runPromise(effect),
  );
  conformance(`${label}: IdentifierStore`, Testing.identifierStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: ApiKeyStore`, Testing.apiKeyStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: RateLimitStore`, Testing.tokenBucketStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(
    `${label}: EmailVerificationStore`,
    Testing.emailVerificationStoreConformance(),
    (effect) => stores.runPromise(effect),
  );
  conformance(`${label}: PasswordResetStore`, Testing.passwordResetStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(
    `${label}: DeviceAuthorizationStore`,
    Testing.deviceAuthorizationStoreConformance(),
    (effect) => stores.runPromise(effect),
  );

  describe(`${label}: store behaviour beyond the conformance suites`, () => {
    it.effect("ApiKeyStore.recordUse applies a refill without a cap", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const createdAt = DateTime.makeUnsafe(1_000);
            const key: Auth.ApiKey.ApiKey = {
              id: "key-uncapped-refill",
              userId: "user-uncapped-refill",
              start: "abc123",
              keyHash: "hash-uncapped-refill",
              enabled: true,
              metadata: {},
              remaining: 1,
              lastRefillAt: createdAt,
              createdAt,
              updatedAt: createdAt,
            };
            yield* seedUser({
              id: key.userId,
              attributes: {},
              createdAt,
              updatedAt: createdAt,
            });
            const store = yield* Auth.ApiKey.ApiKeyStore;
            yield* store.create(key);
            const usedAt = DateTime.makeUnsafe(2_000);
            const refill = { from: createdAt, to: usedAt, amount: 5 };
            expect(yield* store.recordUse(key.id, { usedAt, refill })).toEqual(
              Option.some({
                ...key,
                remaining: 5,
                lastRefillAt: usedAt,
                lastUsedAt: usedAt,
                updatedAt: usedAt,
              }),
            );
          }),
        ),
      ),
    );
  });
});
