import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Order from "effect/Order";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import { SqlClient } from "effect/sql";
import type { RuntimeContext } from "alchemy/RuntimeContext";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import * as D1Client from "./D1Client.ts";
import * as Sql from "@thomasfosterau/effect-auth/sql";
import { tableNames as authTableNames } from "@thomasfosterau/effect-auth-orm/Preset";
import { layer, migrate, purgeExpired } from "./Storage.ts";
import { makeTestD1, runtimeContext } from "./testShim.ts";

/** Run an effect the way a Worker event does: with Alchemy's `RuntimeContext`. */
const runPromise = <A, E>(effect: Effect.Effect<A, E, RuntimeContext>): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provide(runtimeContext)));

/**
 * Run an effect against a fresh D1-backed database with the schema applied and
 * every store of effect-auth-orm's preset provided. Nothing is mocked
 * above the raw binding: the stores, the DDL, the `SqlClient` and Alchemy's
 * D1 client are the real ones, and the binding is SQLite — which is what D1 is.
 */
const run = <A, E>(
  effect: Effect.Effect<
    A,
    E,
    Layer.Success<ReturnType<typeof layer>> | SqlClient.SqlClient | RuntimeContext
  >,
): Promise<A> => {
  const database = makeTestD1();
  const stores = layer(database).pipe(Layer.provideMerge(D1Client.layer({ db: database })));
  return runPromise(migrate(database).pipe(Effect.andThen(effect), Effect.provide(stores)));
};

describe("D1-backed effect-auth storage", () => {
  it.effect("offers no createWithinLimit, so a per-user session cap is refused at build", () =>
    Effect.gen(function* () {
      const offered = yield* Effect.promise(() =>
        run(
          Effect.map(
            Auth.SessionStore.SessionStore,
            (store) => store.createWithinLimit !== undefined,
          ),
        ),
      );
      expect(offered).toBe(false);
    }),
  );

  it.effect("applies the shared schema and converges on a re-run", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const tables = yield* Effect.promise(() =>
        runPromise(
          migrate(database).pipe(
            // The migrator has recorded the schema: a second apply is a no-op.
            Effect.andThen(migrate(database)),
            Effect.andThen(
              Effect.gen(function* () {
                const sql = yield* SqlClient.SqlClient;
                const rows = yield* sql<{
                  readonly name: string;
                }>`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'auth_%' ORDER BY name`;

                return rows.map((row) => row.name);
              }).pipe(Effect.provide(D1Client.layer({ db: database }))),
            ),
          ),
        ),
      );
      expect(tables).toEqual(Array.sort(authTableNames, Order.String));
      expect(tables).toContain("auth_users");
      expect(tables).toContain("auth_sessions");
    }),
  );

  it.effect("moves a database an earlier core `Sql.migrate` deploy created", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const client = D1Client.layer({ db: database });
      const name = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            yield* Sql.migrate.pipe(Effect.provide(client));
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              yield* sql`INSERT INTO auth_users (id, name, created_at, updated_at) VALUES ('u1', 'Ada', 1, 1)`;
            }).pipe(Effect.provide(client));
            yield* migrate(database);
            const users = yield* Effect.gen(function* () {
              const store = yield* Auth.UserStore.UserStore;
              return yield* store.get("u1");
            }).pipe(Effect.provide(layer(database)));

            return Option.map(users, (user) => user.name);
          }),
        ),
      );
      expect(name).toEqual(Option.some("Ada"));
    }),
  );

  it.effect("round-trips users and sessions through the SQL stores", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const users = yield* Auth.Email.EmailPasswordStore;
            const sessions = yield* Auth.SessionStore.SessionStore;
            const { user } = yield* users.createUser({
              name: "Test User",
              attributes: { plan: "pro" },
            });
            const now = yield* DateTime.now;
            const session: Auth.Types.Session = {
              id: "sess-1",
              userId: user.id,
              expiresAt: DateTime.add(now, { milliseconds: 60_000 }),
              createdAt: now,
              lastActivityAt: now,
              attributes: { device: "laptop" },
            };
            yield* sessions.create(session);
            const loaded = yield* sessions.get("sess-1");
            yield* sessions.delete("sess-1");
            const deleted = yield* sessions.get("sess-1");

            return { user, loaded, deleted };
          }),
        ),
      );
      expect(result.user.attributes).toEqual({ plan: "pro" });
      expect(Option.getOrUndefined(result.loaded)?.userId).toBe(result.user.id);
      expect(Option.getOrUndefined(result.loaded)?.attributes).toEqual({ device: "laptop" });
      expect(Option.getOrUndefined(result.loaded)?.expiresAt).toSatisfy(DateTime.isDateTime);
      expect(Option.isNone(result.deleted)).toBe(true);
    }),
  );

  it.effect("runs the atomic single-statement upserts (ON CONFLICT / RETURNING)", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const limits = yield* Auth.RateLimit.RateLimitStore;
            const first = yield* limits.increment("k", 60);
            const second = yield* limits.increment("k", 60);
            yield* limits.delete("k");
            const deleted = yield* limits.get("k");

            return { first, second, deleted };
          }),
        ),
      );
      expect(result.first).toBe(1);
      expect(result.second).toBe(2);
      expect(Option.isNone(result.deleted)).toBe(true);
    }),
  );

  it.effect("purges expired magic links and email OTPs through the binding", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const result = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            const now = yield* DateTime.now;
            yield* migrate(database);
            yield* Effect.gen(function* () {
              const links = yield* Auth.MagicLink.MagicLinkStore;
              yield* links.create({
                token: "stale",
                email: "a@example.com",
                createdAt: DateTime.subtract(now, { milliseconds: 600_000 }),
                expiresAt: DateTime.subtract(now, { milliseconds: 1 }),
              });
              yield* links.create({
                token: "live",
                email: "b@example.com",
                createdAt: now,
                expiresAt: DateTime.add(now, { milliseconds: 300_000 }),
              });
            }).pipe(Effect.provide(layer(database)));
            return yield* purgeExpired(database);
          }),
        ),
      );
      expect(result.magicLinks).toBe(1);
      expect(Array.reduce(Record.values(result), 0, (sum, value) => sum + value)).toBe(1);
    }),
  );

  /**
   * These three stores wrap their DELETE-then-INSERT upsert in
   * `sql.withTransaction`. D1 rejects `BEGIN`/`COMMIT`, so {@link D1Client}
   * sends the transaction's writes as one `batch()` — this asserts that path
   * works end to end rather than dying.
   */
  it.effect("supports the stores that ask for a transaction", () =>
    Effect.gen(function* () {
      const bytes = new Uint8Array([0, 1, 2, 250, 255]);
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const challenges = yield* Auth.MultiFactor.ChallengeStore;
            yield* challenges.create({
              challenge: bytes,
              ceremony: "registration",
              expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 60_000 }),
              userId: "user-1",
            });
            // A second create replaces the row — the DELETE + INSERT pair.
            yield* challenges.create({
              challenge: bytes,
              ceremony: "authentication",
              expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 90_000 }),
            });
            const challenge = yield* challenges.get(bytes);

            const states = yield* Auth.OAuth.OAuthStateStore;
            yield* states.create({
              state: "st-1",
              provider: "google",
              codeVerifier: "cv",
              createdAt: yield* DateTime.now,
              expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 600_000 }),
            });
            const state = yield* states.consume("st-1");
            const replayed = yield* states.consume("st-1");

            const otps = yield* Auth.Email.EmailOtpStore;
            yield* otps.upsert({
              email: "otp@example.com",
              otpHash: "hash",
              purpose: "sign-in",
              attempts: 0,
              createdAt: yield* DateTime.now,
              expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 300_000 }),
            });
            const attempts = yield* otps.incrementAttempts("otp@example.com", "sign-in");

            return { challenge, state, replayed, attempts };
          }),
        ),
      );
      expect(
        globalThis.Array.from(Option.getOrUndefined(result.challenge)?.challenge ?? []),
      ).toEqual([0, 1, 2, 250, 255]);
      expect(Option.getOrUndefined(result.challenge)?.ceremony).toBe("authentication");
      expect(Option.getOrUndefined(result.challenge)?.userId).toBeUndefined();
      expect(Option.getOrUndefined(result.state)?.codeVerifier).toBe("cv");
      // `consume` is one `DELETE … RETURNING`: the state is handed out once.
      expect(Option.isNone(result.replayed)).toBe(true);
      expect(result.attempts).toEqual(Option.some(1));
    }),
  );

  /**
   * `IdentifierStore.replace` asks for a transaction too: its INSERT and its
   * `DELETE … RETURNING` go to D1 in one batch, and a taken address is refused
   * by the unique index with the old address kept.
   */
  it.effect("replaces an identifier, and refuses a taken address keeping the old one", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const identifiers = yield* Auth.Identifier.IdentifierStore;
            const ada = yield* identifiers.create(
              Auth.Identifier.makeIdentifier({
                userId: "user-1",
                type: "email",
                value: "ada@example.com",
                now: yield* DateTime.now,
              }),
            );
            yield* identifiers.create(
              Auth.Identifier.makeIdentifier({
                userId: "user-2",
                type: "email",
                value: "grace@example.com",
                now: yield* DateTime.now,
              }),
            );
            const replaced = yield* Auth.Identifier.replaceIdentifier(
              identifiers,
              ada,
              Auth.Identifier.makeIdentifier({
                userId: "user-1",
                type: "email",
                value: "ada-new@example.com",
                verified: true,
                now: yield* DateTime.now,
              }),
            );
            const taken = yield* Effect.flip(
              Auth.Identifier.replaceIdentifier(
                identifiers,
                replaced,
                Auth.Identifier.makeIdentifier({
                  userId: "user-1",
                  type: "email",
                  value: "grace@example.com",
                  now: yield* DateTime.now,
                }),
              ),
            );
            // A concurrent claim the read-before-write cannot see: the store's own
            // unique index refuses it and the old address stays.
            const raced = yield* Effect.flip(
              identifiers.replace(
                replaced,
                Auth.Identifier.makeIdentifier({
                  userId: "user-1",
                  type: "email",
                  value: "grace@example.com",
                  now: yield* DateTime.now,
                }),
              ),
            );

            return {
              replaced,
              taken,
              raced,
              listed: yield* identifiers.listByUser("user-1"),
              grace: yield* identifiers.getByValue("email", "grace@example.com"),
            };
          }),
        ),
      );
      expect(result.replaced.value).toBe("ada-new@example.com");
      expect(result.taken._tag).toBe("IdentifierTakenError");
      expect(result.raced._tag).toBe("AuthError");
      expect(result.listed.map((identifier) => [identifier.value, identifier.verified])).toEqual([
        ["ada-new@example.com", true],
      ]);
      expect(Option.getOrUndefined(result.grace)?.userId).toBe("user-2");
    }),
  );

  /**
   * The release is a compare-and-swap: two replaces of the same address run
   * concurrently, their batches interleaving on the binding, and only one
   * releases it. The other deletes its own claim again.
   */
  it.effect("lets one of two concurrent replaces of the same address succeed", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const identifiers = yield* Auth.Identifier.IdentifierStore;
            const ada = yield* identifiers.create(
              Auth.Identifier.makeIdentifier({
                userId: "user-1",
                type: "email",
                value: "ada@example.com",
                now: yield* DateTime.now,
              }),
            );
            const outcomes = yield* Effect.forEach(
              ["ada-a@example.com", "ada-b@example.com"],
              (value) =>
                identifiers.replace(
                  ada,
                  Auth.Identifier.makeIdentifier({
                    userId: "user-1",
                    type: "email",
                    value,
                    verified: true,
                    now: DateTime.nowUnsafe(),
                  }),
                ),
              { concurrency: "unbounded" },
            );

            return { outcomes, listed: yield* identifiers.listByUser("user-1") };
          }),
        ),
      );
      const won = result.outcomes.filter((outcome) => Option.isSome(outcome));
      expect(won).toHaveLength(1);
      const [winner] = won;
      assert(winner !== undefined && Option.isSome(winner), "exactly one replace wins");
      expect(result.listed.map((identifier) => identifier.value)).toEqual([winner.value.value]);
    }),
  );

  it.effect("keeps epoch-millisecond timestamps intact through BIGINT columns", () =>
    Effect.gen(function* () {
      // ~2065: overflows a 32-bit INTEGER, so this is the column-type check.
      const farFuture = 3_000_000_000_000;
      const loaded = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const sessions = yield* Auth.SessionStore.SessionStore;
            yield* sessions.create({
              id: "sess-bigint",
              userId: "user-1",
              expiresAt: DateTime.makeUnsafe(farFuture),
              createdAt: DateTime.makeUnsafe(farFuture - 1000),
              lastActivityAt: DateTime.makeUnsafe(farFuture - 500),
              attributes: {},
            });
            return yield* sessions.get("sess-bigint");
          }),
        ),
      );
      expect(Option.map(loaded, (session) => DateTime.toEpochMillis(session.expiresAt))).toEqual(
        Option.some(farFuture),
      );
    }),
  );
});

// The core's published conformance suites (`@thomasfosterau/effect-auth/testing`),
// over the D1 stores: a fresh database per case.
describe("D1-backed effect-auth storage: conformance", () => {
  const encodeAttributes = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));
  const seedUser = (user: Auth.Types.User) =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      yield* sql`INSERT INTO auth_users (id, name, image, password_hash, attributes, created_at, updated_at)
        VALUES (${user.id}, ${user.name ?? null}, ${user.image ?? null}, ${null}, ${encodeAttributes(user.attributes)}, ${DateTime.toEpochMillis(user.createdAt)}, ${DateTime.toEpochMillis(user.updatedAt)})`;
    });
  Array.forEach(
    [
      Testing.sessionStoreConformance({ seedUser }),
      Testing.userStoreConformance({ seedUser }),
      Testing.identifierStoreConformance({ seedUser }),
      Testing.apiKeyStoreConformance({ seedUser }),
      Testing.emailOtpStoreConformance(),
      Testing.pendingMultiFactorStoreConformance({ seedUser }),
      Testing.challengeStoreConformance(),
      // The per-user deletes core's account deletion calls.
      Testing.oauthAccountStoreConformance({ seedUser }),
      Testing.credentialStoreConformance({ seedUser }),
      Testing.multiFactorStoreConformance({ seedUser }),
      Testing.emailVerificationStoreConformance({ seedUser }),
      Testing.passwordResetStoreConformance({ seedUser }),
      // The single-use consumes.
      Testing.magicLinkStoreConformance(),
    ],
    (suite) => {
      describe(suite.contract, () => {
        suite.cases.forEach((testCase) => {
          it(testCase.name, () => expect(run(testCase.run)).resolves.toBeUndefined());
        });
      });
    },
  );
});

/** Run an effect with a `SqlClient` over `database`. */
const withSql = <A, E>(
  database: ReturnType<typeof makeTestD1>,
  effect: Effect.Effect<A, E, SqlClient.SqlClient>,
): Promise<A> => runPromise(effect.pipe(Effect.provide(D1Client.layer({ db: database }))));

// The transaction mapping itself: a transaction's
// writes go to D1 as `batch()`es, so they commit or fail together.
describe("D1Client transactions", () => {
  const setUp = Effect.fn("setUp")(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)`;
    yield* sql`INSERT INTO t (id, n) VALUES ('a', 1)`;
  });

  const ids = Effect.fn("ids")(function* () {
    const sql = yield* SqlClient.SqlClient;
    const rows = yield* sql<{ readonly id: string }>`SELECT id FROM t ORDER BY id`;

    return rows.map((row) => row.id);
  });

  it.effect("rolls back every write of a transaction whose batch fails", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const result = yield* Effect.promise(() =>
        withSql(
          database,
          Effect.gen(function* () {
            yield* setUp();
            const sql = yield* SqlClient.SqlClient;
            const failure = yield* Effect.flip(
              sql.withTransaction(
                Effect.gen(function* () {
                  yield* sql`DELETE FROM t WHERE id = 'a'`;
                  yield* sql`INSERT INTO t (id, n) VALUES ('b', 2)`;
                  // NOT NULL violation: the whole batch, the DELETE included, fails.
                  yield* sql`INSERT INTO t (id, n) VALUES ('c', NULL)`;
                }),
              ),
            );

            return { failure, ids: yield* ids() };
          }),
        ),
      );
      expect(result.failure._tag).toBe("SqlError");
      expect(result.ids).toEqual(["a"]);
    }),
  );

  it.effect("lets a read inside a transaction see the writes buffered before it", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const result = yield* Effect.promise(() =>
        withSql(
          database,
          Effect.gen(function* () {
            yield* setUp();
            const sql = yield* SqlClient.SqlClient;
            const inside = yield* sql.withTransaction(
              Effect.gen(function* () {
                yield* sql`INSERT INTO t (id, n) VALUES ('b', 2)`;
                return yield* sql<{
                  readonly id: string;
                }>`DELETE FROM t WHERE id = 'a' RETURNING id`;
              }),
            );

            return { inside: inside.map((row) => row.id), ids: yield* ids() };
          }),
        ),
      );
      expect(result.inside).toEqual(["a"]);
      expect(result.ids).toEqual(["b"]);
    }),
  );

  it.effect("discards a rolled-back transaction, and a nested one back to its savepoint", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const result = yield* Effect.promise(() =>
        withSql(
          database,
          Effect.gen(function* () {
            yield* setUp();
            const sql = yield* SqlClient.SqlClient;
            yield* Effect.flip(
              sql.withTransaction(
                Effect.andThen(sql`INSERT INTO t (id, n) VALUES ('x', 9)`, Effect.fail("abort")),
              ),
            );
            const afterRollback = yield* ids();
            yield* sql.withTransaction(
              Effect.gen(function* () {
                yield* sql`INSERT INTO t (id, n) VALUES ('b', 2)`;
                yield* Effect.flip(
                  sql.withTransaction(
                    Effect.andThen(
                      sql`INSERT INTO t (id, n) VALUES ('c', 3)`,
                      Effect.fail("inner"),
                    ),
                  ),
                );
              }),
            );

            return { afterRollback, afterNested: yield* ids() };
          }),
        ),
      );
      expect(result.afterRollback).toEqual(["a"]);
      expect(result.afterNested).toEqual(["a", "b"]);
    }),
  );

  it.effect("keeps a committed savepoint's writes, and reads positional rows and streams", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const result = yield* Effect.promise(() =>
        withSql(
          database,
          Effect.gen(function* () {
            yield* setUp();
            const sql = yield* SqlClient.SqlClient;
            const positional = yield* sql.withTransaction(
              Effect.gen(function* () {
                yield* sql.withTransaction(sql`INSERT INTO t (id, n) VALUES ('b', 2)`);
                // A positional read inside the transaction sees the released savepoint's write.
                return yield* sql`SELECT id, n FROM t ORDER BY id`.values;
              }),
            );
            const streamed = yield* Stream.runCollect(
              sql<{ readonly id: string }>`SELECT id FROM t ORDER BY id`.stream,
            );

            return {
              positional,
              streamed: Array.map(Array.fromIterable(streamed), (row) => row.id),
            };
          }),
        ),
      );
      expect(result.positional).toEqual([
        ["a", 1],
        ["b", 2],
      ]);
      expect(result.streamed).toEqual(["a", "b"]);
    }),
  );

  it.effect("reports a failed statement as a SqlError", () =>
    Effect.gen(function* () {
      const database = makeTestD1();
      const failure = yield* Effect.promise(() =>
        withSql(
          database,
          Effect.flip(Effect.flatMap(SqlClient.SqlClient, (sql) => sql`SELECT * FROM missing`)),
        ),
      );
      expect(failure._tag).toBe("SqlError");
    }),
  );
});
