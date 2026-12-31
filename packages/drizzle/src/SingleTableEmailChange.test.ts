/**
 * Email change and account deletion through `AccountManagementService` over the
 * single-table `IdentifierStore` (PGlite), on a nullable `email` column and on a
 * NOT NULL one.
 *
 * The store holds one email per user, so core's confirm goes through
 * `IdentifierStore.replace`, which rewrites the row's address in one `UPDATE`:
 * the change completes on both shapes, and a NOT NULL row is never left `NULL`.
 * When the new address is taken, by a claim the confirm-time check saw or by
 * one that lands between that check and the write, the change fails, the
 * previous address stays in place and verified, and only the first case
 * consumes the token.
 *
 * Account deletion is the other flow the NOT NULL shape has to get right: the
 * store leaves the address to the user row, and the application's user writer
 * hard-deletes that row, which takes the address with it.
 */

import { createHash } from "node:crypto";
import type { PGlite } from "@electric-sql/pglite";
import { eq } from "drizzle-orm";
import { boolean, pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";
import { drizzle } from "drizzle-orm/pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import { afterAll, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { databaseLayer } from "./Database.ts";
import {
  defineUsers,
  layer as singleTableLayer,
  type SingleTableUsers,
} from "./SingleTableIdentifierStore.ts";
import {
  USER,
  USER_CREATED_AT,
  USER_CREATED_DATE,
} from "@thomasfosterau/effect-auth-adapter-testing/IdentifierStoreContract";
import { migratedPglite, truncate } from "./testing/PgliteTemplate.ts";

/** The key the service stores an account token under. */
const digest = (token: string): string => createHash("sha256").update(token).digest("hex");

const appUsers = pgTable("app_users_email_change", {
  userId: uuid("id").primaryKey(),
  email: text("email").unique(),
  emailVerified: boolean("email_verified").notNull().default(false),
  createdAt: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
});

/** The same users table with `email` NOT NULL. */
const strictUsers = pgTable("app_users_email_change_strict", {
  userId: uuid("id").primaryKey(),
  email: text("email").notNull().unique(),
  emailVerified: boolean("email_verified").notNull().default(false),
  createdAt: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
});

const mapping = defineUsers({
  table: appUsers,
  columns: { id: "userId", email: "email", emailVerified: "emailVerified", createdAt: "createdAt" },
});

const strictMapping = defineUsers({
  table: strictUsers,
  columns: { id: "userId", email: "email", emailVerified: "emailVerified", createdAt: "createdAt" },
});

const OLD = "ada@example.com";
const NEW = "ada-new@example.com";
const GRACE = "grace@example.com";

let client: PGlite;

beforeAll(async () => {
  client = await migratedPglite();
  await client.exec(`
    CREATE TABLE IF NOT EXISTS app_users_email_change (
      id uuid PRIMARY KEY,
      email text UNIQUE,
      email_verified boolean NOT NULL DEFAULT false,
      created_at timestamptz NOT NULL
    );
    CREATE TABLE IF NOT EXISTS app_users_email_change_strict (
      id uuid PRIMARY KEY,
      email text NOT NULL UNIQUE,
      email_verified boolean NOT NULL DEFAULT false,
      created_at timestamptz NOT NULL
    );
  `);
});

afterAll(async () => {
  await client?.close();
});

beforeEach(async () => {
  await truncate(client, ["app_users_email_change", "app_users_email_change_strict"]);
});

const readRow = async (userId: string) => {
  const rows = await drizzle({ client })
    .select({ email: appUsers.email, emailVerified: appUsers.emailVerified })
    .from(appUsers)
    .where(eq(appUsers.userId, userId))
    .limit(1);
  return rows[0] ?? null;
};

const readStrictRow = async (userId: string) => {
  const rows = await drizzle({ client })
    .select({ email: strictUsers.email, emailVerified: strictUsers.emailVerified })
    .from(strictUsers)
    .where(eq(strictUsers.userId, userId))
    .limit(1);
  return rows[0] ?? null;
};

const deleteStrictRow = async (userId: string) => {
  await drizzle({ client }).delete(strictUsers).where(eq(strictUsers.userId, userId));
};

const makeUser = (id: string): Auth.Types.User => {
  const now = DateTime.makeUnsafe(USER_CREATED_AT);
  return { id, createdAt: now, updatedAt: now, attributes: {} };
};

/**
 * An `AccountManagementService` over the single-table store on this file's
 * database. `deleteRow` is what the application's user writer does when it
 * deletes a user, which `UserServiceStore.delete` stands for here. `wrap`, when
 * given, wraps the identifier store, to stage a concurrent write.
 */
const makeHarness = (
  users: SingleTableUsers,
  deleteRow: (userId: string) => Promise<void>,
  wrap?: (
    store: typeof Auth.Identifier.IdentifierStore.Service,
  ) => typeof Auth.Identifier.IdentifierStore.Service,
) => {
  const userMap = MutableHashMap.fromIterable<string, Auth.Types.User>([
    [USER.ada, makeUser(USER.ada)],
    [USER.grace, makeUser(USER.grace)],
  ]);
  const tokens = MutableHashMap.empty<string, Auth.AccountManagement.AccountToken>();

  const userStore: typeof Auth.User.UserServiceStore.Service = {
    get: (userId) => Effect.sync(() => MutableHashMap.get(userMap, userId)),
    update: (user) =>
      Effect.sync(() => {
        MutableHashMap.set(userMap, user.id, user);
        return user;
      }),
    ...Testing.memoryUserUpdates(userMap),
    delete: (userId) =>
      Effect.orDie(
        Effect.tryPromise({
          try: async () => {
            MutableHashMap.remove(userMap, userId);
            await deleteRow(userId);
          },
          catch: (cause) => new Auth.Errors.AuthError({ message: "test setup failed", cause }),
        }),
      ),
  };

  const tokenStore: typeof Auth.AccountManagement.AccountManagementStore.Service = {
    create: (token) =>
      Effect.sync(() => {
        MutableHashMap.set(tokens, token.token, token);
        return token;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(tokens, token)),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(tokens, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(tokens, (rec, target) => {
          if (rec.userId === userId) MutableHashMap.remove(tokens, target);
        });
      }),
  };

  // Minimal SessionService: only `invalidateUserSessions` is reached.
  const sessions: typeof Auth.SessionService.SessionService.Service = {
    createSession: () => Effect.die("unused"),
    validateSession: () => Effect.die("unused"),
    invalidateSession: () => Effect.die("unused"),
    invalidateUserSessions: () => Effect.void,
    listSessions: () => Effect.succeed([]),
    revokeOtherSessions: () => Effect.void,
    revokeSessionById: () => Effect.succeed(false),
    setSessionAttributes: () => Effect.die("unused"),
  };

  // The send cap is off, so the limiter's store is never reached.
  const rateLimits: typeof Auth.RateLimit.RateLimitStore.Service = {
    get: () => Effect.die("unused"),
    set: () => Effect.die("unused"),
    increment: () => Effect.die("unused"),
    delete: () => Effect.die("unused"),
    takeToken: () => Effect.die("unused"),
  };

  const layer = Auth.AccountManagement.AccountManagementService.layer({
    sendChangeEmailVerification: () => Effect.void,
    sendEmailChangeNotice: () => Effect.void,
    sendDeleteAccountVerification: () => Effect.void,
    recipientSendLimit: false,
  }).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Layer.succeed(Auth.User.UserServiceStore)(userStore),
        Layer.succeed(Auth.AccountManagement.AccountManagementStore)(tokenStore),
        Layer.succeed(Auth.SessionService.SessionService)(sessions),
        Layer.succeed(Auth.RateLimit.RateLimitStore)(rateLimits),
        Layer.effect(
          Auth.Identifier.IdentifierStore,
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;

            return wrap === undefined ? store : wrap(store);
          }),
        ).pipe(
          Layer.provide(
            singleTableLayer(users).pipe(Layer.provide(databaseLayer(drizzle({ client })))),
          ),
        ),
      ),
    ),
  );

  return {
    run: <A, E>(
      transform: (
        svc: typeof Auth.AccountManagement.AccountManagementService.Service,
      ) => Effect.Effect<A, E>,
    ): Promise<A> =>
      Effect.runPromise(
        Effect.gen(function* () {
          const svc = yield* Auth.AccountManagement.AccountManagementService;
          return yield* transform(svc);
        }).pipe(Effect.provide(layer)),
      ),
    tokens,
  };
};

/** The store has no password, so the request re-authenticates by a session signed in just now. */
const signedIn = (userId: string) => {
  const now = DateTime.nowUnsafe();
  return {
    session: {
      id: `session-${userId}`,
      userId,
      createdAt: now,
      lastActivityAt: now,
      expiresAt: DateTime.add(now, { days: 1 }),
      attributes: {},
    },
  };
};

describe("single-table IdentifierStore: email change", () => {
  describe("nullable email", () => {
    beforeEach(async () => {
      await drizzle({ client })
        .insert(appUsers)
        .values([
          { userId: USER.ada, email: OLD, emailVerified: true, createdAt: USER_CREATED_DATE },
          { userId: USER.grace, createdAt: USER_CREATED_DATE },
        ]);
    });

    it.effect(
      "changes the address in place: the row holds the new address, verified, and the token is consumed",
      () =>
        Effect.gen(function* () {
          const harness = makeHarness(mapping, async () => {});
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );

          const { user } = yield* Effect.promise(() =>
            harness.run((svc) => svc.confirmEmailChange(token, USER.ada)),
          );

          expect(user.id).toBe(USER.ada);
          expect(yield* Effect.promise(() => readRow(USER.ada))).toEqual({
            email: NEW,
            emailVerified: true,
          });
          expect(yield* Effect.promise(() => readRow(USER.grace))).toEqual({
            email: null,
            emailVerified: false,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(false);
        }),
    );

    it.effect(
      "an address another user claims between the confirm-time check and the write fails with AccountTokenError; the previous address and the token stay",
      () =>
        Effect.gen(function* () {
          // Grace takes the new address just before the store writes it, so only the
          // unique index can refuse it.
          const harness = makeHarness(
            mapping,
            async () => {},
            (store) => ({
              ...store,
              replace: (from, to) =>
                Effect.orDie(
                  Effect.tryPromise({
                    try: () =>
                      drizzle({ client })
                        .update(appUsers)
                        .set({ email: NEW, emailVerified: true })
                        .where(eq(appUsers.userId, USER.grace)),
                    catch: (cause) =>
                      new Auth.Errors.AuthError({ message: "test setup failed", cause }),
                  }),
                ).pipe(Effect.andThen(store.replace(from, to))),
            }),
          );
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );

          const err = yield* Effect.promise(() =>
            harness.run((svc) => Effect.flip(svc.confirmEmailChange(token, USER.ada))),
          );

          expect(err).toBeInstanceOf(Auth.AccountManagement.AccountTokenError);
          expect(err.message).toBe("Email already in use");
          expect(yield* Effect.promise(() => readRow(USER.ada))).toEqual({
            email: OLD,
            emailVerified: true,
          });
          expect(yield* Effect.promise(() => readRow(USER.grace))).toEqual({
            email: NEW,
            emailVerified: true,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(true);
        }),
    );

    it.effect(
      "a row a concurrent write already moved to the new address, unverified, ends verified, and the token is consumed",
      () =>
        Effect.gen(function* () {
          // A concurrent writer moves Ada's row to the new address, unverified, just
          // before the store writes: the guarded UPDATE matches nothing, and the
          // store reports the row as it stands.
          const harness = makeHarness(
            mapping,
            async () => {},
            (store) => ({
              ...store,
              replace: (from, to) =>
                Effect.orDie(
                  Effect.tryPromise({
                    try: () =>
                      drizzle({ client })
                        .update(appUsers)
                        .set({ email: NEW, emailVerified: false })
                        .where(eq(appUsers.userId, USER.ada)),
                    catch: (cause) =>
                      new Auth.Errors.AuthError({ message: "test setup failed", cause }),
                  }),
                ).pipe(Effect.andThen(store.replace(from, to))),
            }),
          );
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );

          const { user } = yield* Effect.promise(() =>
            harness.run((svc) => svc.confirmEmailChange(token, USER.ada)),
          );

          expect(user.id).toBe(USER.ada);
          expect(yield* Effect.promise(() => readRow(USER.ada))).toEqual({
            email: NEW,
            emailVerified: true,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(false);
        }),
    );

    it.effect(
      "an address another user claims after the change is requested fails with AccountTokenError and the previous address stays",
      () =>
        Effect.gen(function* () {
          const harness = makeHarness(mapping, async () => {});
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );
          yield* Effect.promise(() =>
            drizzle({ client })
              .update(appUsers)
              .set({ email: NEW, emailVerified: true })
              .where(eq(appUsers.userId, USER.grace)),
          );

          const err = yield* Effect.promise(() =>
            harness.run((svc) => Effect.flip(svc.confirmEmailChange(token, USER.ada))),
          );

          expect(err).toBeInstanceOf(Auth.AccountManagement.AccountTokenError);
          expect(err.message).toBe("Email already in use");
          expect(yield* Effect.promise(() => readRow(USER.ada))).toEqual({
            email: OLD,
            emailVerified: true,
          });
        }),
    );
  });

  describe("NOT NULL email", () => {
    beforeEach(async () => {
      await drizzle({ client })
        .insert(strictUsers)
        .values([
          { userId: USER.ada, email: OLD, emailVerified: true, createdAt: USER_CREATED_DATE },
          { userId: USER.grace, email: GRACE, createdAt: USER_CREATED_DATE },
        ]);
    });

    it.effect(
      "changes the address in place without ever writing NULL, and consumes the token",
      () =>
        Effect.gen(function* () {
          const harness = makeHarness(strictMapping, deleteStrictRow);
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );

          const { user } = yield* Effect.promise(() =>
            harness.run((svc) => svc.confirmEmailChange(token, USER.ada)),
          );

          expect(user.id).toBe(USER.ada);
          expect(yield* Effect.promise(() => readStrictRow(USER.ada))).toEqual({
            email: NEW,
            emailVerified: true,
          });
          expect(yield* Effect.promise(() => readStrictRow(USER.grace))).toEqual({
            email: GRACE,
            emailVerified: false,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(false);
        }),
    );

    it.effect(
      "an address another user claims between the confirm-time check and the write fails with AccountTokenError; the previous address and the token stay",
      () =>
        Effect.gen(function* () {
          const harness = makeHarness(strictMapping, deleteStrictRow, (store) => ({
            ...store,
            replace: (from, to) =>
              Effect.orDie(
                Effect.tryPromise({
                  try: () =>
                    drizzle({ client })
                      .update(strictUsers)
                      .set({ email: NEW })
                      .where(eq(strictUsers.userId, USER.grace)),
                  catch: (cause) =>
                    new Auth.Errors.AuthError({ message: "test setup failed", cause }),
                }),
              ).pipe(Effect.andThen(store.replace(from, to))),
          }));
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );

          const err = yield* Effect.promise(() =>
            harness.run((svc) => Effect.flip(svc.confirmEmailChange(token, USER.ada))),
          );

          expect(err).toBeInstanceOf(Auth.AccountManagement.AccountTokenError);
          expect(err.message).toBe("Email already in use");
          expect(yield* Effect.promise(() => readStrictRow(USER.ada))).toEqual({
            email: OLD,
            emailVerified: true,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(true);
        }),
    );

    it.effect(
      "a row a concurrent write already moved to the new address, unverified, ends verified, and the token is consumed",
      () =>
        Effect.gen(function* () {
          // A concurrent writer moves Ada's row to the new address, unverified, just
          // before the store writes: the guarded UPDATE matches nothing, and the
          // store reports the row as it stands.
          const harness = makeHarness(strictMapping, deleteStrictRow, (store) => ({
            ...store,
            replace: (from, to) =>
              Effect.orDie(
                Effect.tryPromise({
                  try: () =>
                    drizzle({ client })
                      .update(strictUsers)
                      .set({ email: NEW, emailVerified: false })
                      .where(eq(strictUsers.userId, USER.ada)),
                  catch: (cause) =>
                    new Auth.Errors.AuthError({ message: "test setup failed", cause }),
                }),
              ).pipe(Effect.andThen(store.replace(from, to))),
          }));
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestEmailChange(USER.ada, NEW, signedIn(USER.ada))),
          );

          const { user } = yield* Effect.promise(() =>
            harness.run((svc) => svc.confirmEmailChange(token, USER.ada)),
          );

          expect(user.id).toBe(USER.ada);
          expect(yield* Effect.promise(() => readStrictRow(USER.ada))).toEqual({
            email: NEW,
            emailVerified: true,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(false);
        }),
    );

    it.effect(
      "account deletion completes: the user row and its address go, the token is consumed, and the other user is untouched",
      () =>
        Effect.gen(function* () {
          const harness = makeHarness(strictMapping, deleteStrictRow);
          const { token } = yield* Effect.promise(() =>
            harness.run((svc) => svc.requestAccountDeletion(USER.ada)),
          );

          const deleted = yield* Effect.promise(() =>
            harness.run((svc) => svc.confirmAccountDeletion(token)),
          );

          expect(deleted).toEqual({ userId: USER.ada });
          expect(yield* Effect.promise(() => readStrictRow(USER.ada))).toBeNull();
          expect(yield* Effect.promise(() => readStrictRow(USER.grace))).toEqual({
            email: GRACE,
            emailVerified: false,
          });
          expect(MutableHashMap.has(harness.tokens, digest(token))).toBe(false);
        }),
    );
  });
});
