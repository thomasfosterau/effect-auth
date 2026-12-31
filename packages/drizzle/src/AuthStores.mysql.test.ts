/**
 * The stores beyond sign-in on MySQL, without a MySQL server: as in
 * `MySqlSchema.test.ts`, `drizzle-orm/mysql-proxy` compiles the store calls to
 * the SQL a server would receive, and these cases pin it. What is
 * MySQL's own here is `RateLimitStore.increment`'s upsert: MySQL has
 * `ON DUPLICATE KEY UPDATE` and no `RETURNING`, so the count is read back.
 */

import { drizzle } from "drizzle-orm/mysql-proxy";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import * as AccountActivityStore from "./AccountActivityStore.ts";
import * as ApiKeyStore from "./ApiKeyStore.ts";
import * as AuditStore from "./AuditStore.ts";
import { databaseLayer } from "./Database.ts";
import * as DeviceAuthorizationStore from "./DeviceAuthorizationStore.ts";
import { tables } from "./MySqlSchema.ts";
import * as RateLimitStore from "./RateLimitStore.ts";
import * as SessionStore from "./SessionStore.ts";
import { mysqlProxyConfig } from "./testing/MySqlProxy.ts";
import * as TokenStore from "./TokenStore.ts";
import * as UserServiceStore from "./UserServiceStore.ts";

/** Records each statement; every `SELECT` answers with `rows`. */
const recording = (rows: ReadonlyArray<ReadonlyArray<unknown>>, affectedRows = 1) => {
  const sent: Array<{ readonly sql: string; readonly params: ReadonlyArray<unknown> }> = [];
  const db = drizzle(async (sql, params, method) => {
    sent.push({ sql, params });
    return method === "all"
      ? { rows: rows.map((row) => [...row]) }
      : { rows: [{ insertId: 0, affectedRows }] };
  }, mysqlProxyConfig);
  return { db, sent };
};

describe("MySQL / RateLimitStore", () => {
  it.effect("re-opens an expired window, upserts the count, then reads it back", () =>
    Effect.gen(function* () {
      const proxy = recording([["ip:1", 3, "2030-01-01 00:00:00.000", null]]);
      const count = yield* Effect.gen(function* () {
        const store = yield* Auth.RateLimit.RateLimitStore;
        return yield* store.increment("ip:1", 60);
      }).pipe(
        Effect.provide(RateLimitStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(count).toBe(3);
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "update `effect_auth_rate_limits` set `count` = ?, `reset_at` = ?, `blocked_until` = ? where ((`effect_auth_rate_limits`.`key` = ?) and (`effect_auth_rate_limits`.`reset_at` <= ?))",
        "insert into `effect_auth_rate_limits` (`key`, `count`, `reset_at`, `blocked_until`) values (?, ?, ?, ?) on duplicate key update `count` = `effect_auth_rate_limits`.`count` + 1",
        "select `key`, `count`, `reset_at`, `blocked_until` from `effect_auth_rate_limits` where `effect_auth_rate_limits`.`key` = ? limit ?",
      ]);
      expect(proxy.sent.every((statement) => !statement.sql.includes("returning"))).toBe(true);
    }),
  );

  it.effect("purgeExpired is one DELETE of the rows whose window and block have both passed", () =>
    Effect.gen(function* () {
      const proxy = recording([]);
      yield* RateLimitStore.purgeExpired(tables).pipe(
        Effect.provide(Layer.merge(databaseLayer(proxy.db), TestClock.layer())),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "delete from `effect_auth_rate_limits` where ((`effect_auth_rate_limits`.`reset_at` <= ?) and ((((`effect_auth_rate_limits`.`blocked_until` is null)) or (`effect_auth_rate_limits`.`blocked_until` <= ?))))",
      ]);
      expect(proxy.sent[0]?.params).toHaveLength(2);
    }),
  );

  it.effect(
    "purgeExpired with a limit rechecks expiry outside the derived table it picks keys through",
    () =>
      Effect.gen(function* () {
        const proxy = recording([]);
        yield* RateLimitStore.purgeExpired(tables, { limit: 500 }).pipe(
          Effect.provide(Layer.merge(databaseLayer(proxy.db), TestClock.layer())),
        );
        expect(proxy.sent.map((statement) => statement.sql)).toEqual([
          "delete from `effect_auth_rate_limits` where ((`effect_auth_rate_limits`.`reset_at` <= ?) and ((((`effect_auth_rate_limits`.`blocked_until` is null)) or (`effect_auth_rate_limits`.`blocked_until` <= ?)))) and `effect_auth_rate_limits`.`key` in (select `key` from (select `effect_auth_rate_limits`.`key` from `effect_auth_rate_limits` where ((`effect_auth_rate_limits`.`reset_at` <= ?) and ((((`effect_auth_rate_limits`.`blocked_until` is null)) or (`effect_auth_rate_limits`.`blocked_until` <= ?)))) limit 500) as `spent`)",
        ]);
        // The outer predicate rechecks expiry, so a row a concurrent increment
        // refreshed after the subquery picked it survives.
        expect(proxy.sent[0]?.params).toHaveLength(4);
      }),
  );

  it.effect(
    "purgeExpired refuses a limit that is not a positive integer, before any statement",
    () =>
      Effect.gen(function* () {
        const proxy = recording([]);
        const errors = yield* Effect.forEach(
          [0, -1, 2.5],
          (limit) =>
            Effect.flip(
              RateLimitStore.purgeExpired(tables, { limit }).pipe(
                Effect.provide(Layer.merge(databaseLayer(proxy.db), TestClock.layer())),
              ),
            ),
          { concurrency: 1 },
        );
        expect(errors.map((error) => error._tag)).toEqual(["AuthError", "AuthError", "AuthError"]);
        expect(proxy.sent).toEqual([]);
      }),
  );
});

describe("MySQL / TokenStore", () => {
  it.effect("scopes every statement to the store's purpose", () =>
    Effect.gen(function* () {
      const proxy = recording([]);
      yield* Effect.gen(function* () {
        const resets = yield* Auth.Password.PasswordResetStore;
        yield* resets.get("digest");
        yield* resets.deleteByUserId("user-1");
      }).pipe(
        Effect.provide(TokenStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(proxy.sent.map((statement) => statement.params)).toEqual([
        ["digest", "password-reset", 1],
        ["user-1", "password-reset"],
      ]);
    }),
  );
});

describe("MySQL / TokenStore consume", () => {
  const row = [
    "digest",
    "password-reset",
    "user-1",
    "a@example.com",
    "2030-01-01 00:00:00.000",
    "2030-01-01 01:00:00.000",
  ];

  it.effect("reads the row, deletes it, and hands it back on one affected row", () =>
    Effect.gen(function* () {
      const proxy = recording([row]);
      const consumed = yield* Effect.gen(function* () {
        const resets = yield* Auth.Password.PasswordResetStore;
        return yield* resets.consume("digest");
      }).pipe(
        Effect.provide(TokenStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(Option.getOrUndefined(consumed)?.token).toBe("digest");
      expect(proxy.sent.map((statement) => statement.sql.split(" ")[0])).toEqual([
        "select",
        "delete",
      ]);
      expect(proxy.sent[1]?.sql).not.toMatch(/returning/i);
    }),
  );
});

describe("MySQL / UserServiceStore", () => {
  it.effect("reads, updates and deletes the user row by id, with no RETURNING", () =>
    Effect.gen(function* () {
      const proxy = recording([]);
      const user: Auth.Types.User = {
        id: "user-1",
        name: "Ada",
        createdAt: DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"),
        updatedAt: DateTime.makeUnsafe("2026-01-02T00:00:00.000Z"),
        attributes: { team: "core" },
      };
      const read = yield* Effect.gen(function* () {
        const store = yield* Auth.User.UserServiceStore;
        const missing = yield* store.get("user-1");
        yield* store.update(user);
        yield* store.delete("user-1");

        return missing;
      }).pipe(
        Effect.provide(UserServiceStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(Option.isNone(read)).toBe(true);
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `id`, `name`, `image`, `attributes`, `created_at`, `updated_at` from `effect_auth_users` where `effect_auth_users`.`id` = ? limit ?",
        // The whole user: an absent `image` is written as NULL; never `password_hash`.
        "update `effect_auth_users` set `name` = ?, `image` = ?, `attributes` = ?, `updated_at` = ? where `effect_auth_users`.`id` = ?",
        "delete from `effect_auth_users` where `effect_auth_users`.`id` = ?",
      ]);
      expect(proxy.sent[1]?.params).toEqual([
        "Ada",
        null,
        '{"team":"core"}',
        expect.anything(),
        "user-1",
      ]);
      expect(proxy.sent[2]?.params).toEqual(["user-1"]);
    }),
  );
});

const recordUse = (proxy: ReturnType<typeof recording>, use: Auth.ApiKey.ApiKeyUse) =>
  Effect.runPromise(
    Effect.gen(function* () {
      const store = yield* Auth.ApiKey.ApiKeyStore;
      return yield* store.recordUse("key-1", use);
    }).pipe(Effect.provide(ApiKeyStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db))))),
  );

describe("MySQL / ApiKeyStore recordUse", () => {
  it.effect(
    "is one guarded UPDATE that computes remaining in SQL, then a read of the row it matched",
    () =>
      Effect.gen(function* () {
        const proxy = recording([]);
        yield* Effect.promise(() =>
          recordUse(proxy, {
            usedAt: DateTime.makeUnsafe(2000),
            refill: {
              from: DateTime.makeUnsafe(0),
              to: DateTime.makeUnsafe(60_000),
              amount: 5,
              max: 10,
            },
          }),
        );
        expect(proxy.sent.map((statement) => statement.sql)).toEqual([
          "update `effect_auth_api_keys` set `last_used_at` = ?, `remaining` = case when `effect_auth_api_keys`.`remaining` + ? > ? then ? else `effect_auth_api_keys`.`remaining` + ? end - 1, `last_refill_at` = ?, `updated_at` = ? where ((`effect_auth_api_keys`.`id` = ?) and (`effect_auth_api_keys`.`enabled` = ?) and ((((`effect_auth_api_keys`.`expires_at` is null)) or (`effect_auth_api_keys`.`expires_at` >= ?))) and ((((`effect_auth_api_keys`.`remaining` is null)) or (case when `effect_auth_api_keys`.`remaining` + ? > ? then ? else `effect_auth_api_keys`.`remaining` + ? end > 0))) and (`effect_auth_api_keys`.`last_refill_at` = ?))",
          expect.stringMatching(
            /^select .* from `effect_auth_api_keys` where `effect_auth_api_keys`\.`id` = \? limit \?$/,
          ),
        ]);
        expect(proxy.sent.every((statement) => !statement.sql.includes("returning"))).toBe(true);
      }),
  );

  it.effect("is null without a read when the UPDATE matched no row", () =>
    Effect.gen(function* () {
      const proxy = recording([], 0);
      expect(
        Option.isNone(
          yield* Effect.promise(() => recordUse(proxy, { usedAt: DateTime.makeUnsafe(2000) })),
        ),
      ).toBe(true);
      expect(proxy.sent).toHaveLength(1);
    }),
  );
});

/** A pending request's row, as a `SELECT` returns it. */
const pendingRow = [
  "device-digest",
  "user-digest",
  "cli",
  '["read"]',
  "pending",
  null,
  "2026-01-01 00:00:00.000",
  "2026-01-01 00:10:00.000",
  "2026-01-01 00:00:00.000",
  5000,
];
const runDevice = <A>(
  proxy: ReturnType<typeof recording>,
  use: (
    store: typeof Auth.DeviceAuthorization.DeviceAuthorizationStore.Service,
  ) => Effect.Effect<A, Auth.Errors.AuthError>,
) =>
  Effect.flatMap(Auth.DeviceAuthorization.DeviceAuthorizationStore, use).pipe(
    Effect.provide(
      DeviceAuthorizationStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db))),
    ),
  );

describe("MySQL / DeviceAuthorizationStore", () => {
  it.effect("settle reads the row, then makes one guarded UPDATE, with no RETURNING", () =>
    Effect.gen(function* () {
      const proxy = recording([pendingRow]);
      const settled = yield* runDevice(proxy, (store) =>
        store.settle(
          "user-digest",
          { status: "approved", userId: "user-1" },
          DateTime.makeUnsafe(0),
        ),
      );
      expect(Option.map(settled, (record) => [record.status, record.userId])).toEqual(
        Option.some(["approved", "user-1"]),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `device_code`, `user_code`, `client_id`, `scopes`, `status`, `user_id`, `created_at`, `expires_at`, `last_polled_at`, `poll_interval` from `effect_auth_device_authorizations` where `effect_auth_device_authorizations`.`user_code` = ? limit ?",
        "update `effect_auth_device_authorizations` set `status` = ?, `user_id` = ? where ((`effect_auth_device_authorizations`.`user_code` = ?) and (`effect_auth_device_authorizations`.`status` = ?) and (`effect_auth_device_authorizations`.`expires_at` >= ?))",
      ]);
    }),
  );

  it.effect("settle and claimApproval are None when the guarded write matched no row", () =>
    Effect.gen(function* () {
      const proxy = recording(
        [[...pendingRow.slice(0, 4), "approved", "user-1", ...pendingRow.slice(6)]],
        0,
      );
      const result = yield* runDevice(proxy, (store) =>
        Effect.all(
          [
            store.settle(
              "user-digest",
              { status: "denied", userId: "user-2" },
              DateTime.makeUnsafe(0),
            ),
            store.claimApproval("device-digest"),
          ],
          { concurrency: 1 },
        ),
      );
      expect(result).toEqual([Option.none(), Option.none()]);
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `device_code`, `user_code`, `client_id`, `scopes`, `status`, `user_id`, `created_at`, `expires_at`, `last_polled_at`, `poll_interval` from `effect_auth_device_authorizations` where `effect_auth_device_authorizations`.`user_code` = ? limit ?",
        "update `effect_auth_device_authorizations` set `status` = ?, `user_id` = ? where ((`effect_auth_device_authorizations`.`user_code` = ?) and (`effect_auth_device_authorizations`.`status` = ?) and (`effect_auth_device_authorizations`.`expires_at` >= ?))",
        "select `device_code`, `user_code`, `client_id`, `scopes`, `status`, `user_id`, `created_at`, `expires_at`, `last_polled_at`, `poll_interval` from `effect_auth_device_authorizations` where `effect_auth_device_authorizations`.`device_code` = ? limit ?",
        "delete from `effect_auth_device_authorizations` where ((`effect_auth_device_authorizations`.`device_code` = ?) and (`effect_auth_device_authorizations`.`status` = ?))",
      ]);
    }),
  );
});

describe("MySQL / UserServiceStore updateAttributes", () => {
  it.effect("writes a bag key under a compare-and-set on updated_at, then re-reads", () =>
    Effect.gen(function* () {
      const row = [
        "user-1",
        "Ada",
        null,
        { team: "core" },
        "2026-01-01 00:00:00.000",
        "2026-01-02 00:00:00.000",
      ];
      const proxy = recording([row]);
      yield* Effect.gen(function* () {
        const store = yield* Auth.User.UserServiceStore;
        yield* store.updateAttributes("user-1", {
          set: { banned: true },
          updatedAt: DateTime.makeUnsafe("2026-01-03T00:00:00.000Z"),
        });
      }).pipe(
        Effect.provide(UserServiceStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `id`, `name`, `image`, `attributes`, `created_at`, `updated_at` from `effect_auth_users` where `effect_auth_users`.`id` = ? limit ?",
        "update `effect_auth_users` set `attributes` = ?, `updated_at` = ? where ((`effect_auth_users`.`id` = ?) and (`effect_auth_users`.`updated_at` = ?))",
        "select `id`, `name`, `image`, `attributes`, `created_at`, `updated_at` from `effect_auth_users` where `effect_auth_users`.`id` = ? limit ?",
      ]);
      expect(proxy.sent[1]?.params[0]).toBe('{"team":"core","banned":true}');
    }),
  );
});

/** What mysql2 rejects an insert of a taken key with, as far as the store cares. */
class DuplicateEntry extends Schema.TaggedError<
  DuplicateEntry,
  { readonly brand: unique symbol }
>()("DuplicateEntry", {}) {}

/** A server whose insert fails as a duplicate key, and whose `SELECT` answers `rows`. */
const duplicate = (rows: ReadonlyArray<ReadonlyArray<unknown>>) => {
  const sent: Array<string> = [];
  const db = drizzle(async (sql, _params, method) => {
    sent.push(sql);
    if (sql.startsWith("insert")) throw new DuplicateEntry();
    return method === "all" ? { rows: rows.map((row) => [...row]) } : { rows: [] };
  }, mysqlProxyConfig);
  return { db, sent };
};

describe("MySQL / AuditStore", () => {
  const record: Auth.AuditLog.AuditRecord = {
    sequence: 7,
    occurredAt: 1_900_000_000_000,
    event: "authn_login_success",
    level: "info",
    fields: { userId: "u-1" },
    previousDigest: "a".repeat(64),
    digest: "b".repeat(64),
  };

  const append = (db: Parameters<typeof databaseLayer>[0]) =>
    Effect.runPromiseExit(
      Auth.AuditLog.AuditStore.use((store) => store.append(record)).pipe(
        Effect.provide(AuditStore.layer(tables).pipe(Layer.provide(databaseLayer(db)))),
      ),
    );

  it.effect("appends with a plain insert, then reads its sequence back only when it fails", () =>
    Effect.gen(function* () {
      const written = recording([]);
      expect(yield* Effect.promise(() => append(written.db))).toEqual(Exit.succeed(true));
      expect(written.sent.map((statement) => statement.sql)).toEqual([
        "insert into `effect_auth_audit_records` (`sequence`, `occurred_at`, `event`, `level`, `fields`, `previous_digest`, `digest`) values (?, ?, ?, ?, ?, ?, ?)",
      ]);

      const taken = duplicate([[7]]);
      expect(yield* Effect.promise(() => append(taken.db))).toEqual(Exit.succeed(false));
      expect(taken.sent[1]).toBe(
        "select `sequence` from `effect_auth_audit_records` where `effect_auth_audit_records`.`sequence` = ? limit ?",
      );

      const refused = yield* Effect.promise(() => append(duplicate([]).db));
      assert(Exit.isFailure(refused));
      expect(Cause.findErrorOption(refused.cause)).toMatchObject(
        Option.some({ _tag: "AuthError" }),
      );
    }),
  );

  it.effect("pages records in sequence order", () =>
    Effect.gen(function* () {
      const proxy = recording([]);
      yield* Auth.AuditLog.AuditStore.use((store) => store.records(10, 500)).pipe(
        Effect.provide(AuditStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `sequence`, `occurred_at`, `event`, `level`, `fields`, `previous_digest`, `digest` from `effect_auth_audit_records` where `effect_auth_audit_records`.`sequence` > ? order by `effect_auth_audit_records`.`sequence` asc limit ?",
      ]);
    }),
  );
});

/**
 * drizzle's mysql-proxy has no transactions: this handle runs the body on the
 * proxy itself, so the statements a server would receive inside one show.
 */
const inTransaction = (db: ReturnType<typeof recording>["db"]): typeof db =>
  Object.assign(Object.create(db), {
    transaction: <T>(body: (tx: typeof db) => T): T => body(db),
  });

const limitedSession = (id: string, createdAt: number): Auth.Types.Session => ({
  id,
  userId: "u-1",
  expiresAt: DateTime.makeUnsafe(createdAt + 60_000),
  createdAt: DateTime.makeUnsafe(createdAt),
  lastActivityAt: DateTime.makeUnsafe(createdAt),
  attributes: {},
});

describe("MySQL / SessionStore.createWithinLimit", () => {
  it.effect("locks the user's row, lists, evicts the oldest and inserts", () =>
    Effect.gen(function* () {
      const proxy = recording([
        [
          "s-old",
          "u-1",
          "2030-01-01 00:01:00.000",
          "2030-01-01 00:00:00.000",
          "2030-01-01 00:00:00.000",
          {},
        ],
      ]);
      const now = DateTime.toEpochMillis(DateTime.makeUnsafe("2030-01-01T00:00:30.000Z"));
      const outcome = yield* Effect.gen(function* () {
        const store = yield* Auth.SessionStore.SessionStore;
        const createWithinLimit = store.createWithinLimit;
        if (createWithinLimit === undefined) return Option.none();
        return yield* createWithinLimit(limitedSession("s-new", now), {
          max: 1,
          policy: "evictOldest",
          counts: () => true,
          now: DateTime.makeUnsafe(now),
        });
      }).pipe(
        Effect.provide(
          SessionStore.layer(tables).pipe(Layer.provide(databaseLayer(inTransaction(proxy.db)))),
        ),
      );
      expect(Option.map(outcome, (evicted) => evicted.map((state) => state.id))).toEqual(
        Option.some(["s-old"]),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "update `effect_auth_users` set `updated_at` = `effect_auth_users`.`updated_at` where `effect_auth_users`.`id` = ?",
        "select `id`, `user_id`, `expires_at`, `created_at`, `last_activity_at`, `attributes` from `effect_auth_sessions` where `effect_auth_sessions`.`user_id` = ? order by `effect_auth_sessions`.`created_at` asc",
        "delete from `effect_auth_sessions` where `effect_auth_sessions`.`id` in (?)",
        "insert into `effect_auth_sessions` (`id`, `user_id`, `expires_at`, `created_at`, `last_activity_at`, `attributes`) values (?, ?, ?, ?, ?, ?)",
      ]);
    }),
  );
});

describe("MySQL / SessionStore.setAttributes", () => {
  it.effect("compares the bag's stored text byte for byte, then re-reads", () =>
    Effect.gen(function* () {
      const at = "2030-01-01 00:00:00.000";
      const proxy = recording([["s-1", "u-1", at, at, at, { a: 1 }, '{"a": 1}']]);
      yield* Effect.gen(function* () {
        const store = yield* Auth.SessionStore.SessionStore;
        yield* store.setAttributes("s-1", { set: { b: 2 } });
      }).pipe(
        Effect.provide(SessionStore.layer(tables).pipe(Layer.provide(databaseLayer(proxy.db)))),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `id`, `user_id`, `expires_at`, `created_at`, `last_activity_at`, `attributes`, coalesce(cast(`attributes` as char), '') from `effect_auth_sessions` where `effect_auth_sessions`.`id` = ? limit ?",
        "update `effect_auth_sessions` set `attributes` = ? where ((`effect_auth_sessions`.`id` = ?) and (cast(coalesce(cast(`effect_auth_sessions`.`attributes` as char), '') as binary) = cast(? as binary)))",
        "select `id`, `user_id`, `expires_at`, `created_at`, `last_activity_at`, `attributes` from `effect_auth_sessions` where `effect_auth_sessions`.`id` = ? limit ?",
      ]);
      expect(proxy.sent[1]?.params).toEqual(['{"a":1,"b":2}', "s-1", '{"a": 1}']);
    }),
  );
});

const withActivity = <A>(
  db: ReturnType<typeof recording>["db"],
  use: (
    store: typeof Auth.AccountActivityStore.AccountActivityStore.Service,
  ) => Effect.Effect<A, Auth.Errors.AuthError>,
) =>
  Auth.AccountActivityStore.AccountActivityStore.use(use).pipe(
    Effect.provide(AccountActivityStore.layer(tables).pipe(Layer.provide(databaseLayer(db)))),
  );

describe("MySQL / AccountActivityStore", () => {
  it.effect("records a sign-in as one upsert that keeps the later instant", () =>
    Effect.gen(function* () {
      const proxy = recording([]);
      yield* withActivity(proxy.db, (store) =>
        store.recordSignIn("u-1", DateTime.makeUnsafe("2030-01-01T00:00:00.000Z")),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "insert into `effect_auth_account_activity` (`user_id`, `last_sign_in_at`) values (?, ?) on duplicate key update `last_sign_in_at` = case when `effect_auth_account_activity`.`last_sign_in_at` < ? then ? else `effect_auth_account_activity`.`last_sign_in_at` end",
      ]);
      // The instant is encoded as the `datetime(3)` column encodes it.
      expect(proxy.sent[0]?.params).toEqual([
        "u-1",
        "2030-01-01 00:00:00.000",
        "2030-01-01 00:00:00.000",
        "2030-01-01 00:00:00.000",
      ]);
    }),
  );

  it.effect("lists idle users through two subqueries, then reads their sign-ins", () =>
    Effect.gen(function* () {
      const proxy = recording([["u-1", "2030-01-01 00:00:00.000"]]);
      yield* withActivity(proxy.db, (store) =>
        store.listIdle({
          before: DateTime.makeUnsafe("2030-01-02T00:00:00.000Z"),
          limit: 10,
        }),
      );
      expect(proxy.sent.map((statement) => statement.sql)).toEqual([
        "select `id` from `effect_auth_users` where ((`effect_auth_users`.`id` > ?) and (((`effect_auth_users`.`id` in (select `effect_auth_account_activity`.`user_id` from `effect_auth_account_activity` where `effect_auth_account_activity`.`last_sign_in_at` < ?)) or (((`effect_auth_users`.`created_at` < ?) and (`effect_auth_users`.`id` not in (select `effect_auth_account_activity`.`user_id` from `effect_auth_account_activity`))))))) order by `effect_auth_users`.`id` asc limit ?",
        "select `user_id`, `last_sign_in_at` from `effect_auth_account_activity` where `effect_auth_account_activity`.`user_id` in (?)",
      ]);
    }),
  );
});
