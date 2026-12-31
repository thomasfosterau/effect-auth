import { it } from "@effect/vitest";
import { PgliteClient } from "@effect/sql-pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as SqlClient from "effect/sql/SqlClient";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Sql from "@thomasfosterau/effect-auth/sql";
import { Client, Database } from "@thomasfosterau/effect-orm";
import * as Catalog from "@thomasfosterau/effect-orm-pg/Catalog";
import * as PgMigrator from "@thomasfosterau/effect-orm-pg/Migrator";
import * as SqliteOrm from "@thomasfosterau/effect-orm-sqlite";
import * as SqliteClient from "@thomasfosterau/effect-orm-sqlite/Client";
import { describe, expect } from "vite-plus/test";
import * as AccountLockoutStore from "./AccountLockoutStore.ts";
import { OrmDatabase } from "./Database.ts";
import * as FromSql from "./FromSql.ts";
import * as OAuthStores from "./OAuthStores.ts";
import * as PendingMultiFactorStore from "./PendingMultiFactorStore.ts";
import * as Portable from "./Portable.ts";
import * as TokenStore from "./TokenStore.ts";
import * as WebAuthnStores from "./WebAuthnStores.ts";

const database = Database.make("auth", Portable.tables.group);
const tables = Portable.tables;
const at = (millis: number) => DateTime.makeUnsafe(millis);
const later = at(4_102_444_800_000);
const challenge = new Uint8Array([251, 255, 0, 1, 2]);
const publicKey = new Uint8Array([248, 252, 254, 255]);

const coreStores = Layer.mergeAll(
  Sql.EmailVerificationStoreLayer,
  Sql.PasswordResetStoreLayer,
  Sql.ChallengeStoreLayer,
  Sql.CredentialStoreLayer,
  Sql.OAuthStateStoreLayer,
  Sql.PendingMultiFactorStoreLayer,
  Sql.AccountLockoutStoreLayer,
);

const ormStores = Layer.mergeAll(
  TokenStore.layer(tables),
  WebAuthnStores.challengeLayer(tables),
  WebAuthnStores.credentialLayer(tables),
  OAuthStores.oauthStateLayer(tables),
  PendingMultiFactorStore.layer(tables),
  AccountLockoutStore.layer(tables),
).pipe(
  Layer.provide(
    Layer.effect(
      OrmDatabase,
      Effect.map(Client.make(database), (db) => ({
        client: Effect.succeed(db),
        replicaReads: false,
      })),
    ),
  ),
);

// Written through the core's `./sql` stores, before the move.
const seed = Effect.gen(function* () {
  yield* Sql.migrate;
  const token = { userId: "u1", email: "a@example.com", createdAt: at(1), expiresAt: later };
  yield* (yield* Auth.Email.EmailVerificationStore).create({ token: "verify", ...token });
  yield* (yield* Auth.Password.PasswordResetStore).create({ token: "reset", ...token });
  yield* (yield* Auth.MultiFactor.ChallengeStore).create({
    challenge,
    ceremony: "registration",
    expiresAt: later,
    userId: "u1",
  });
  yield* (yield* Auth.MultiFactor.CredentialStore).create({
    id: "cred",
    userId: "u1",
    publicKey,
    algorithm: -7,
    counter: 7,
    createdAt: at(1),
    transports: ["usb"],
    backupEligible: true,
    backupState: false,
    aaguid: "00000000-0000-0000-0000-000000000000",
    attestation: { format: "none", trust: "none" },
    prfEnabled: true,
  });
  yield* (yield* Auth.OAuth.OAuthStateStore).create({
    state: "state",
    provider: "github",
    linkUserId: "u1",
    createdAt: at(1),
    expiresAt: later,
  });
  const pending = yield* Auth.MultiFactor.PendingMultiFactorStore;
  yield* pending.create({ token: "pending", userId: "u1", createdAt: at(1), expiresAt: later });
  yield* pending.recordFailedAttempt("pending");
  yield* pending.recordFailedAttempt("pending");
  yield* (yield* Auth.Plugins.AccountLockoutStore).registerAttempt("lockout:user:u1", {
    maxAttempts: 5,
    lockoutDurationMs: 60_000,
    now: 1_000,
  });
}).pipe(Effect.provide(coreStores));

// Read back through this package's stores, after it.
const readBack = Effect.gen(function* () {
  const verification = yield* (yield* Auth.Email.EmailVerificationStore).get("verify");
  const reset = yield* (yield* Auth.Password.PasswordResetStore).get("reset");
  const storedChallenge = yield* (yield* Auth.MultiFactor.ChallengeStore).get(challenge);
  const credential = yield* (yield* Auth.MultiFactor.CredentialStore).get("cred");
  const state = yield* (yield* Auth.OAuth.OAuthStateStore).consume("state");
  const attempts = yield* (yield* Auth.MultiFactor.PendingMultiFactorStore).recordFailedAttempt(
    "pending",
  );
  const lockout = yield* (yield* Auth.Plugins.AccountLockoutStore).get("lockout:user:u1");

  return { verification, reset, storedChallenge, credential, state, attempts, lockout };
}).pipe(Effect.provide(ormStores));

// What the moved records read as, and what they should.
const moveAndRead = Effect.fn("moveAndRead")(function* () {
  yield* seed;
  yield* FromSql.migrate;
  yield* FromSql.migrate; // a second run finds nothing to move
  const read = yield* readBack;

  return {
    verification: Option.map(read.verification, (emailVerification) => emailVerification.email),
    reset: Option.map(read.reset, (passwordResetToken) => passwordResetToken.userId),
    challenge: Option.map(read.storedChallenge, (webAuthnChallenge) => [
      webAuthnChallenge.ceremony,
      webAuthnChallenge.challenge,
    ]),
    credential: Option.map(read.credential, (webAuthnCredential) => [
      webAuthnCredential.publicKey,
      webAuthnCredential.counter,
      webAuthnCredential.backupEligible,
      webAuthnCredential.backupState,
      webAuthnCredential.attestation,
      webAuthnCredential.prfEnabled,
    ]),
    linkUserId: Option.map(read.state, (oAuthState) => oAuthState.linkUserId),
    attempts: read.attempts,
    lockoutFailures: Option.map(
      read.lockout,
      (accountLockoutRecord) => accountLockoutRecord.failures,
    ),
  };
});

const moved = {
  verification: Option.some("a@example.com"),
  reset: Option.some("u1"),
  challenge: Option.some(["registration", challenge]),
  credential: Option.some([publicKey, 7, true, false, { format: "none", trust: "none" }, true]),
  linkUserId: Option.some("u1"),
  attempts: 3,
  lockoutFailures: Option.some(1),
};

// Integration level: the core's stores write, the move runs, this package's
// stores read the same records, on each engine.
describe("FromSql.migrate", () => {
  it.effect(
    "PostgreSQL: moves every record, and the catalogs match the declaration",
    () =>
      Effect.gen(function* () {
        expect(yield* moveAndRead()).toEqual(moved);
        const comparison = yield* Catalog.verify(database);
        expect(comparison.differences).toEqual([]);
        yield* PgMigrator.baseline(database);
        expect((yield* PgMigrator.plan(database)).statements).toEqual([]);
      }).pipe(Effect.provide(PgliteClient.layer())),
    60_000,
  );

  it.effect("SQLite: moves every record", () =>
    Effect.gen(function* () {
      expect(yield* moveAndRead()).toEqual(moved);
      yield* SqliteOrm.Migrator.baseline(database);
      expect((yield* SqliteOrm.Migrator.plan(database)).statements).toEqual([]);
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  );

  it.effect("leaves a database without the core's tables alone", () =>
    Effect.gen(function* () {
      yield* FromSql.migrate;
      const sql = yield* SqlClient.SqlClient;
      const rows = yield* sql`SELECT name FROM sqlite_master WHERE type = 'table'`;
      expect(rows).toEqual([]);
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  );
});
