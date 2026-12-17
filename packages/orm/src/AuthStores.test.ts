/**
 * The core's published conformance suites for every store, on PGlite and on
 * `node:sqlite`, over this package's own tables.
 */

import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { afterAll, beforeAll } from "vite-plus/test";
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
          name: user.name ?? null,
          image: user.image ?? null,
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
});
