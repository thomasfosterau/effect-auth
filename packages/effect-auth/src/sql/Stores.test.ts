import { afterAll, assert, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Order from "effect/Order";
import * as Stream from "effect/Stream";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { SecureRandom } from "effect/crypto";
import { SqlClient, SqlConnection, SqlError, Statement } from "effect/sql";
import { Reactivity } from "effect/reactivity";
import * as TestClock from "effect/testing/TestClock";
import Database from "better-sqlite3";
import { types, type PGlite } from "@electric-sql/pglite";
import * as PgliteClient from "@effect/sql-pglite/PgliteClient";
import * as Auth from "../index.ts";
import * as Testing from "../testing/index.ts";
import { zeroCrypto } from "../testing/Passwordless.ts";
import { migrate, schemaStatements } from "./Schema.ts";
import * as Sql from "./Stores.ts";
import { layer } from "./Stores.ts";
import { migratedPglite } from "./testing/PgliteTemplate.ts";
import { purgeUser, userPurgeStores } from "../UserPurge.ts";
import { definedKeys } from "../DefinedKeys.ts";

// ---------------------------------------------------------------------------
// Minimal test-only SqlClient over better-sqlite3.
//
// This is a real `SqlClient` built with `SqlClient.make` from
// effect/sql — the same construction path a production driver uses —
// backed by an in-memory SQLite database, so the stores are exercised through
// the genuine tagged-template/compiler pipeline.
// ---------------------------------------------------------------------------

/** The failure the broken test connection reports. */
class SimulatedFailure extends Schema.TaggedError<
  SimulatedFailure,
  { readonly brand: unique symbol }
>()("SimulatedFailure", {
  message: Schema.String,
}) {}

const driverError = (cause: unknown): SqlError.SqlError =>
  new SqlError.SqlError({
    reason: new SqlError.UnknownError({
      cause,
      message: Predicate.isError(cause) ? cause.message : "sqlite error",
    }),
  });

const makeConnection = (db: Database.Database): SqlConnection.Connection => {
  const runStatement = (
    sqlText: string,
    params: ReadonlyArray<unknown>,
  ): Effect.Effect<ReadonlyArray<any>, SqlError.SqlError> =>
    Effect.try({
      try: () => {
        const statement = db.prepare(sqlText);
        if (statement.reader) {
          return statement.all(...params);
        }
        statement.run(...params);
        return [];
      },
      catch: driverError,
    });

  const runValues = (
    sqlText: string,
    params: ReadonlyArray<unknown>,
  ): Effect.Effect<ReadonlyArray<ReadonlyArray<unknown>>, SqlError.SqlError> =>
    Effect.try({
      try: () => {
        // In raw mode each row is the array of its column values.
        const statement = db.prepare<Array<unknown>, ReadonlyArray<unknown>>(sqlText);
        if (statement.reader) {
          return statement.raw(true).all(...params);
        }
        statement.run(...params);
        return [];
      },
      catch: driverError,
    });

  return {
    execute: (sqlText, params, transformRows) =>
      runStatement(sqlText, params).pipe(
        Effect.map((rows) => (transformRows ? transformRows(rows) : rows)),
      ),
    executeRaw: (sqlText, params) => runStatement(sqlText, params),
    executeStream: (sqlText, params, transformRows) =>
      Stream.fromArrayEffect(
        runStatement(sqlText, params).pipe(
          Effect.map((rows) => (transformRows ? transformRows(rows) : rows)),
        ),
      ),
    executeValues: runValues,
    // better-sqlite3 has no separate unprepared path — every statement goes
    // through `db.prepare` — so the unprepared variants reuse the same
    // execution as their prepared counterparts.
    executeValuesUnprepared: runValues,
    executeUnprepared: (sqlText, params, transformRows) =>
      runStatement(sqlText, params).pipe(
        Effect.map((rows) => (transformRows ? transformRows(rows) : rows)),
      ),
  };
};

/** Fresh in-memory SqlClient layer per invocation so tests are isolated. */
const sqlClientLayer = (): Layer.Layer<SqlClient.SqlClient> =>
  Layer.effect(
    SqlClient.SqlClient,
    Effect.gen(function* () {
      const db = new Database(":memory:");
      const connection = makeConnection(db);
      return yield* SqlClient.make({
        acquirer: Effect.succeed(connection),
        compiler: Statement.makeCompilerSqlite(),
        driver: "better-sqlite3",
        spanAttributes: [],
      });
    }),
  ).pipe(Layer.provide(Reactivity.layer));

// ---------------------------------------------------------------------------
// Engines
//
// The same store contract runs over two real SQL engines, so every case below
// is checked on both: SQLite (better-sqlite3, a fresh in-memory database per
// test) and PostgreSQL (PGlite, Postgres compiled to WASM, one instance per
// file, opened from a migrated template and emptied before each test). Each
// engine supplies a real `SqlClient` built through effect/sql's own
// construction path, so the stores run through the genuine tagged-template and
// compiler pipeline.
// ---------------------------------------------------------------------------

/** Every store layer, with the domain claims store `layer` leaves out. */
const storesLayer = Layer.mergeAll(
  layer,
  Sql.OrganizationDomainStoreLayer,
  Sql.DualAuthorizationStoreLayer,
);

/** Services a store test may need from the context, beyond the store layers. */
type StoreServices = Layer.Success<typeof storesLayer> | SqlClient.SqlClient;

/** One SQL engine the store contract runs against. */
interface StoreEngine {
  /** Suite title. */
  readonly name: string;
  /** Statement compiler for the engine's dialect. */
  readonly compiler: Statement.Compiler;
  /** Registers the engine's per-file hooks; called inside the suite's `describe`. */
  readonly hooks: () => void;
  /** A `SqlClient` over a database holding only the auth schema, with no rows. */
  readonly client: () => Layer.Layer<SqlClient.SqlClient, SqlError.SqlError>;
  /** Names of the `auth_` tables, sorted. */
  readonly tableNames: Effect.Effect<ReadonlyArray<string>, SqlError.SqlError, SqlClient.SqlClient>;
  /** Declared column types of a table in upper case, keyed by column name. */
  readonly columnTypes: (
    table: string,
  ) => Effect.Effect<Record<string, string>, SqlError.SqlError, SqlClient.SqlClient>;
}

const sqlite: StoreEngine = {
  name: "SQLite (better-sqlite3)",
  compiler: Statement.makeCompilerSqlite(),
  hooks: () => {},
  client: sqlClientLayer,
  tableNames: Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const rows = yield* sql<{ name: string }>`
      SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'auth_%' ORDER BY name`;

    return rows.map((row) => row.name);
  }),
  columnTypes: (table) =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      const rows = yield* sql<{
        readonly name: string;
        readonly type: string;
      }>`PRAGMA table_info(${sql.literal(table)})`;

      return Record.fromEntries(rows.map((row) => [row.name, row.type.toUpperCase()]));
    }),
};

// ---------------------------------------------------------------------------
// PostgreSQL over PGlite. The instance is opened in the suite's `beforeAll`
// from the run's migrated template (see testing/PgliteTemplate.setup.ts), so a
// boot skips initdb and the migrations and stays well inside the hook timeout.
// ---------------------------------------------------------------------------

/** An email verification for `userId` created at `createdAt`, live for a day. */
const verificationAt = (
  token: string,
  userId: string,
  createdAt: number,
): Auth.Email.EmailVerification => ({
  token,
  userId,
  email: `${userId}@example.com`,
  createdAt: DateTime.makeUnsafe(createdAt),
  expiresAt: DateTime.makeUnsafe(createdAt + 86_400_000),
});

/** The auth tables, in schema order, read from the DDL the stores ship with. */
const authTables: ReadonlyArray<string> = schemaStatements.flatMap((statement) => {
  const name = /^CREATE TABLE IF NOT EXISTS (\w+)/.exec(statement)?.[1];
  return name === undefined ? [] : [name];
});

/**
 * PostgreSQL over PGlite. `int8` is how the engine reads a `BIGINT` column
 * back: PGlite's own parser gives a `number`, but `@effect/sql-pg` returns a
 * `bigint` and node-postgres a decimal string, and the stores must read all
 * three, so the contract runs once per shape.
 */
const pgliteEngine = (name: string, int8?: (text: string) => bigint | string): StoreEngine => {
  let database = Option.none<PGlite>();
  const openDatabase = (): PGlite => {
    assert(Option.isSome(database), "the PGlite database is opened in the suite's beforeAll");
    return database.value;
  };
  return {
    name,
    compiler: PgliteClient.makeCompiler(),
    hooks: () => {
      beforeAll(async () => {
        database = Option.some(
          await migratedPglite(int8 === undefined ? undefined : { [types.INT8]: int8 }),
        );
      });
      beforeEach(async () => {
        await openDatabase().exec(`TRUNCATE ${authTables.map((table) => `"${table}"`).join(", ")}`);
      });
      afterAll(async () => {
        if (Option.isSome(database)) await database.value.close();
        database = Option.none();
      });
    },
    client: () => PgliteClient.layer({ liveClient: openDatabase() }),
    tableNames: Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      const rows = yield* sql<{ name: string }>`
        SELECT table_name AS name FROM information_schema.tables
        WHERE table_schema = current_schema() AND left(table_name, 5) = 'auth_'
        ORDER BY table_name`;

      return rows.map((row) => row.name);
    }),
    columnTypes: (table) =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient;
        const rows = yield* sql<{ readonly name: string; readonly type: string }>`
          SELECT column_name AS name, data_type AS type FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = ${table}`;

        return Record.fromEntries(rows.map((row) => [row.name, row.type.toUpperCase()]));
      }),
  };
};

const postgres = pgliteEngine("PostgreSQL (PGlite)");
/** `int8` as `@effect/sql-pg` returns it. */
const postgresBigint = pgliteEngine("PostgreSQL (PGlite, int8 as bigint)", (text) =>
  globalThis.BigInt(text),
);
/** `int8` as node-postgres (`pg`) returns it. */
const postgresString = pgliteEngine("PostgreSQL (PGlite, int8 as string)", (text) => text);

const makeUser = (email: string) =>
  Effect.gen(function* () {
    const store = yield* Auth.Email.EmailPasswordStore;
    const identifiers = yield* Auth.Identifier.IdentifierStore;
    const { user } = yield* store.createUser({ name: "Test User", attributes: { plan: "pro" } });
    yield* identifiers.create(
      Auth.Identifier.makeIdentifier({
        userId: user.id,
        type: "email",
        value: email,
        now: DateTime.nowUnsafe(),
      }),
    );

    return user;
  });

// ---------------------------------------------------------------------------
// The store contract
// ---------------------------------------------------------------------------

/** A purge that deleted nothing. */
const nothingPurged: Sql.PurgeExpiredResult = {
  sessions: 0,
  oauthStates: 0,
  webauthnChallenges: 0,
  pendingMultiFactor: 0,
  emailVerifications: 0,
  passwordResets: 0,
  magicLinks: 0,
  emailOtps: 0,
  emailOtpFailures: 0,
  rateLimits: 0,
  accountLockouts: 0,
};

const verification = (token: string, userId: string): Auth.Email.EmailVerification => ({
  token,
  userId,
  email: `${userId}@example.com`,
  createdAt: DateTime.nowUnsafe(),
  expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 86_400_000 }),
});

const reset = (token: string, userId: string): Auth.Password.PasswordResetToken => ({
  token,
  userId,
  email: `${userId}@example.com`,
  createdAt: DateTime.nowUnsafe(),
  expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 3_600_000 }),
});

const magicLink = (token: string, email: string): Auth.MagicLink.MagicLinkToken => ({
  token,
  email,
  createdAt: DateTime.nowUnsafe(),
  expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 300_000 }),
});

const at = (ms: number) => DateTime.makeUnsafe(ms);

/** A live session for the joined-read case. */
const joinedReadSession = (id: string, userId: string): Auth.Types.Session => ({
  id,
  userId,
  expiresAt: at(9_000_000_000_000),
  createdAt: at(3_000),
  lastActivityAt: at(4_000),
  attributes: { authenticationMethods: ["password"] },
});

const lockoutOptions = (now: number) => ({ maxAttempts: 2, lockoutDurationMs: 60_000, now });

const simulatedFailure = () => driverError(new SimulatedFailure({ message: "simulated failure" }));

const userEmail = (userId: string, value: string, verified = false) =>
  Auth.Identifier.makeIdentifier({
    userId,
    type: "email",
    value,
    verified,
    now: DateTime.nowUnsafe(),
  });

/** The tag of the error `effect` fails with. */
const failureTag = <A>(effect: Effect.Effect<A, Auth.Errors.AuthError>) =>
  Effect.map(Effect.flip(effect), (error) => error._tag);

const storeContract = (engine: StoreEngine): void => {
  /** Run an effect against a migrated database with every store layer. */
  const run = <A, E>(effect: Effect.Effect<A, E, StoreServices>): Promise<A> =>
    Effect.runPromise(
      Effect.gen(function* () {
        yield* migrate;
        return yield* effect;
      }).pipe(Effect.provide(storesLayer.pipe(Layer.provideMerge(engine.client())))),
    );

  describe(`@thomasfosterau/effect-auth/sql stores over ${engine.name}`, () => {
    engine.hooks();

    it.effect("draws a new user's id from the SecureRandom provided where the store is built", () =>
      Effect.gen(function* () {
        const { user } = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Sql.makeEmailPasswordStore.pipe(
                Effect.provideService(SecureRandom.SecureRandom, zeroCrypto),
              );
              return yield* store.createUser({});
            }),
          ),
        );
        expect(user.id).toBe("00000000-0000-4000-8000-000000000000");
      }),
    );

    it.effect("migrate is idempotent and creates every auth_ table", () =>
      Effect.gen(function* () {
        const tables = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              yield* migrate; // second run: every statement is IF NOT EXISTS
              return yield* engine.tableNames;
            }),
          ),
        );
        expect(tables).toEqual([
          "auth_account_activity",
          "auth_account_lockout_attempts",
          "auth_account_lockouts",
          "auth_api_keys",
          "auth_audit_checkpoints",
          "auth_audit_records",
          "auth_dual_authorization_approvals",
          "auth_dual_authorizations",
          "auth_email_otp_failures",
          "auth_email_otps",
          "auth_email_verifications",
          "auth_identifiers",
          "auth_magic_links",
          "auth_multi_factor",
          "auth_oauth_accounts",
          "auth_oauth_state_links",
          "auth_oauth_states",
          "auth_organization_domains",
          "auth_organization_invitations",
          "auth_organization_members",
          "auth_organization_roles",
          "auth_organizations",
          "auth_password_resets",
          "auth_pending_multi_factor",
          "auth_pending_multi_factor_attempts",
          "auth_rate_limits",
          "auth_role_permissions",
          "auth_sessions",
          "auth_team_members",
          "auth_teams",
          "auth_user_roles",
          "auth_users",
          "auth_webauthn_challenge_ceremonies",
          "auth_webauthn_challenges",
          "auth_webauthn_credential_attestations",
          "auth_webauthn_credential_flags",
          "auth_webauthn_credential_prf",
          "auth_webauthn_credentials",
        ]);
        expect(schemaStatements.length).toBeGreaterThan(0);
      }),
    );

    it.effect("SessionStore roundtrips sessions with instant and attribute codecs", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.SessionStore.SessionStore;
              const now = yield* DateTime.now;
              const session: Auth.Types.Session = {
                id: "sess-1",
                userId: "user-1",
                expiresAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 60_000),
                createdAt: now,
                lastActivityAt: now,
                attributes: { device: "laptop" },
              };
              yield* store.create(session);
              yield* store.create({ ...session, id: "sess-2" });
              yield* store.create({ ...session, id: "sess-3", userId: "user-2" });
              const foundLoaded = yield* store.get("sess-1");
              assert(Option.isSome(foundLoaded), "the session was created");
              const loaded = foundLoaded.value;
              const updated = yield* store.update({
                ...loaded,
                lastActivityAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 1000),
                attributes: { device: "phone" },
              });
              const listed = yield* store.listByUserId("user-1");
              yield* store.delete("sess-2");
              yield* store.deleteByUserId("user-1");
              const missing = yield* store.get("sess-1");
              const other = yield* store.listByUserId("user-2");

              return { loaded, updated, listed, missing, other };
            }),
          ),
        );
        expect(result.loaded.attributes).toEqual({ device: "laptop" });
        expect(result.loaded.expiresAt).toSatisfy(DateTime.isDateTime);
        expect(result.updated.attributes).toEqual({ device: "phone" });
        expect(
          Array.sort(
            result.listed.map((state) => state.id),
            Order.String,
          ),
        ).toEqual(["sess-1", "sess-2"]);
        expect(Option.isNone(result.missing)).toBe(true);
        expect(result.other).toHaveLength(1);
      }),
    );

    it.effect(
      "EmailPasswordStore + UserStore share auth_users (booleans as 0/1, attributes as JSON)",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const emailPassword = yield* Auth.Email.EmailPasswordStore;
                const identifiers = yield* Auth.Identifier.IdentifierStore;
                const users = yield* Auth.UserStore.UserStore;
                const created = yield* makeUser("a@example.com");
                const byEmail = yield* identifiers.getByValue("email", "a@example.com");
                const missingEmail = yield* identifiers.getByValue("email", "nobody@example.com");
                yield* emailPassword.setPasswordHash(created.id, "hash-1");
                const hash = yield* emailPassword.getPasswordHash(created.id);
                const loaded = yield* users.get(created.id);
                const missing = yield* users.get("nope");
                yield* emailPassword.clearPasswordHash(created.id);
                const cleared = yield* emailPassword.getPasswordHash(created.id);

                return { created, byEmail, missingEmail, hash, loaded, missing, cleared };
              }),
            ),
          );
          expect(Option.getOrUndefined(result.byEmail)?.userId).toBe(result.created.id);
          expect(Option.getOrUndefined(result.byEmail)?.verified).toBe(false);
          expect(Option.getOrUndefined(result.loaded)?.attributes).toEqual({ plan: "pro" });
          expect(Option.getOrUndefined(result.loaded)?.name).toBe("Test User");
          expect(Option.isNone(result.missingEmail)).toBe(true);
          expect(result.hash).toEqual(Option.some("hash-1"));
          expect(Option.isNone(result.cleared)).toBe(true);
          expect(Option.getOrUndefined(result.loaded)?.createdAt).toSatisfy(DateTime.isDateTime);
          expect(Option.isNone(result.missing)).toBe(true);
        }),
    );

    it.effect("UserServiceStore updates and deletes users", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.User.UserServiceStore;
              const created = yield* makeUser("b@example.com");
              const updated = yield* store.update({
                ...created,
                name: "Renamed",
                image: "https://example.com/x.png",
                updatedAt: yield* DateTime.now,
              });
              const loaded = yield* store.get(created.id);
              yield* store.delete(created.id);
              const gone = yield* store.get(created.id);

              return { updated, loaded, gone };
            }),
          ),
        );
        expect(Option.getOrUndefined(result.loaded)?.name).toBe("Renamed");
        expect(Option.getOrUndefined(result.loaded)?.image).toBe("https://example.com/x.png");
        expect(Option.isNone(result.gone)).toBe(true);
      }),
    );

    it.effect(
      "UserServiceStore.delete removes the user's role rows with the user, and only theirs",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const sql = yield* SqlClient.SqlClient;
                const store = yield* Auth.User.UserServiceStore;
                const gone = yield* makeUser("roles-gone@example.com");
                const kept = yield* makeUser("roles-kept@example.com");
                yield* sql`INSERT INTO auth_user_roles (user_id, role) VALUES (${gone.id}, 'admin')`;
                yield* sql`INSERT INTO auth_user_roles (user_id, role) VALUES (${gone.id}, 'editor')`;
                yield* sql`INSERT INTO auth_user_roles (user_id, role) VALUES (${kept.id}, 'admin')`;
                yield* store.delete(gone.id);

                const roles = (userId: string) =>
                  sql<{ role: string }>`SELECT role FROM auth_user_roles WHERE user_id = ${userId}`;
                return { gone: yield* roles(gone.id), kept: yield* roles(kept.id) };
              }),
            ),
          );
          expect(result.gone).toEqual([]);
          expect(result.kept).toEqual([{ role: "admin" }]);
        }),
    );

    it.effect(
      "the user purge joins an ambient sql.withTransaction, so a failing step rolls it all back",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const sql = yield* SqlClient.SqlClient;
                const user = yield* makeUser("purge-tx@example.com");
                const apiKeys = yield* Auth.ApiKey.ApiKeyStore;
                const sessions = yield* Auth.SessionStore.SessionStore;
                const identifiers = yield* Auth.Identifier.IdentifierStore;
                const now = yield* DateTime.now;
                yield* apiKeys.create({
                  id: crypto.randomUUID(),
                  start: "abc123",
                  keyHash: crypto.randomUUID(),
                  userId: user.id,
                  enabled: true,
                  metadata: {},
                  createdAt: now,
                  updatedAt: now,
                });
                yield* (yield* Auth.MultiFactor.MultiFactorStore).upsert({
                  userId: user.id,
                  secret: "JBSWY3DPEHPK3PXP",
                  backupCodes: [],
                  verified: true,
                  createdAt: now,
                });
                const purge = purgeUser(
                  {
                    ...(yield* userPurgeStores),
                    identifiers: Option.some(identifiers),
                    revokeSessions: sessions.deleteByUserId,
                    deleteUser: () =>
                      Effect.fail(new Auth.Errors.AuthError({ message: "user delete failed" })),
                  },
                  user.id,
                );
                const failure = yield* Effect.flip(sql.withTransaction(purge));

                return {
                  failure: failure.message,
                  keys: (yield* apiKeys.listByUserId(user.id)).length,
                  multiFactor: yield* (yield* Auth.MultiFactor.MultiFactorStore).get(user.id),
                  identifiers: (yield* identifiers.listByUser(user.id)).length,
                };
              }),
            ),
          );
          expect(result.failure).toBe("user delete failed");
          expect(result.keys).toBe(1);
          expect(Option.isNone(result.multiFactor)).toBe(false);
          expect(result.identifiers).toBe(1);
        }),
    );

    it.effect(
      "the organization tables' unique indexes refuse a second slug, membership, role name and team membership",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const organizations = yield* Auth.Organization.OrganizationStore;
                const members = yield* Auth.Organization.MemberStore;
                const teams = yield* Auth.Organization.TeamStore;
                const now = yield* DateTime.now;
                const organization = yield* organizations.createOrganization({
                  id: crypto.randomUUID(),
                  name: "Acme",
                  slug: "acme",
                  metadata: {},
                  createdAt: now,
                });
                const member = {
                  id: crypto.randomUUID(),
                  organizationId: organization.id,
                  userId: "user-1",
                  role: "owner",
                  createdAt: now,
                };
                yield* members.createMember(member);
                const team = yield* teams.createTeam({
                  id: crypto.randomUUID(),
                  organizationId: organization.id,
                  name: "Core",
                  createdAt: now,
                  updatedAt: now,
                });
                const teamMember = {
                  id: crypto.randomUUID(),
                  teamId: team.id,
                  userId: "user-1",
                  createdAt: now,
                };
                yield* teams.addTeamMember(teamMember);

                return {
                  slug: yield* failureTag(
                    organizations.createOrganization({ ...organization, id: crypto.randomUUID() }),
                  ),
                  member: yield* failureTag(
                    members.createMember({ ...member, id: crypto.randomUUID() }),
                  ),
                  teamMember: yield* failureTag(
                    teams.addTeamMember({ ...teamMember, id: crypto.randomUUID() }),
                  ),
                  members: yield* members.countMembersByOrganization(organization.id),
                };
              }),
            ),
          );
          expect(result).toEqual({
            slug: "AuthError",
            member: "AuthError",
            teamMember: "AuthError",
            members: 1,
          });
        }),
    );

    it.effect("upsertOrgRole keeps the stored id and creation time of a replaced definition", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const orgRoles = yield* Auth.Organization.OrgRoleStore;
              const first = yield* orgRoles.upsertOrgRole({
                id: "role-1",
                organizationId: "org-1",
                role: "auditor",
                permissions: ["team:create"],
                createdAt: DateTime.makeUnsafe(1000),
                updatedAt: DateTime.makeUnsafe(1000),
              });
              const replaced = yield* orgRoles.upsertOrgRole({
                id: "role-2",
                organizationId: "org-1",
                role: "auditor",
                permissions: [],
                createdAt: DateTime.makeUnsafe(2000),
                updatedAt: DateTime.makeUnsafe(2000),
              });

              return { first, replaced, roles: yield* orgRoles.listOrgRoles("org-1") };
            }),
          ),
        );
        const expected = {
          id: "role-1",
          organizationId: "org-1",
          role: "auditor",
          permissions: [],
          createdAt: DateTime.makeUnsafe(1000),
          updatedAt: DateTime.makeUnsafe(2000),
        };
        expect(result.replaced).toEqual(expected);
        expect(result.roles).toEqual([expected]);
      }),
    );

    it.effect(
      "domain claims: one per organization and domain, at most one verified per domain, released with their organization",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const domains = yield* Auth.Organization.OrganizationDomainStore;
                const organizations = yield* Auth.Organization.OrganizationStore;
                const now = yield* DateTime.now;
                const claim = (
                  organizationId: string,
                  verificationState: "pending" | "verified",
                ) => ({
                  id: crypto.randomUUID(),
                  organizationId,
                  domain: "acme.test",
                  verificationState,
                  verificationStrategy: "dns" as const,
                  verificationToken: crypto.randomUUID(),
                  createdAt: now,
                });
                // Two organizations' pending claims coexist: a pending claim squats nothing.
                const pending = yield* domains.create(claim("org-1", "pending"));
                yield* domains.create(claim("org-2", "pending"));
                const verified = yield* domains.create(claim("org-3", "verified"));

                return {
                  sameOrganization: yield* failureTag(domains.create(claim("org-1", "pending"))),
                  secondVerified: yield* failureTag(
                    domains.update({ ...pending, verificationState: "verified" }),
                  ),
                  claims: (yield* domains.listByDomain("acme.test")).length,
                  released: yield* organizations
                    .deleteOrganization("org-3")
                    .pipe(Effect.andThen(domains.getById(verified.id))),
                };
              }),
            ),
          );
          expect(result.sameOrganization).toBe("AuthError");
          expect(result.secondVerified).toBe("AuthError");
          expect(result.claims).toBe(3);
          expect(Option.isNone(result.released)).toBe(true);
        }),
    );

    it.effect(
      "the user purge deletes the user's organization and team memberships and keeps the organization",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const organizations = yield* Auth.Organization.OrganizationStore;
                const members = yield* Auth.Organization.MemberStore;
                const teams = yield* Auth.Organization.TeamStore;
                const user = yield* makeUser("purge-member@example.com");
                const owner = yield* makeUser("purge-owner@example.com");
                const now = yield* DateTime.now;
                const organization = yield* organizations.createOrganization({
                  id: crypto.randomUUID(),
                  name: "Acme",
                  slug: "acme-purge",
                  metadata: {},
                  createdAt: now,
                });
                yield* members.createMember({
                  id: crypto.randomUUID(),
                  organizationId: organization.id,
                  userId: owner.id,
                  role: "owner",
                  createdAt: now,
                });
                yield* members.createMember({
                  id: crypto.randomUUID(),
                  organizationId: organization.id,
                  userId: user.id,
                  role: "member",
                  createdAt: now,
                });
                const team = yield* teams.createTeam({
                  id: crypto.randomUUID(),
                  organizationId: organization.id,
                  name: "Core",
                  createdAt: now,
                  updatedAt: now,
                });
                yield* teams.addTeamMember({
                  id: crypto.randomUUID(),
                  teamId: team.id,
                  userId: user.id,
                  createdAt: now,
                });
                const users = yield* Auth.User.UserServiceStore;
                yield* purgeUser(
                  {
                    ...(yield* userPurgeStores),
                    identifiers: Option.some(yield* Auth.Identifier.IdentifierStore),
                    revokeSessions: (yield* Auth.SessionStore.SessionStore).deleteByUserId,
                    deleteUser: users.delete,
                  },
                  user.id,
                );

                return {
                  memberships: yield* members.listMembersByUser(user.id),
                  teams: yield* teams.listTeamsForMember(organization.id, user.id),
                  remaining: yield* members.countMembersByOrganization(organization.id),
                };
              }),
            ),
          );
          expect(result).toEqual({ memberships: [], teams: [], remaining: 1 });
        }),
    );

    it.effect("PasswordResetUserStore sets password hashes by user", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.Password.PasswordResetUserStore;
              const emailPassword = yield* Auth.Email.EmailPasswordStore;
              const created = yield* makeUser("c@example.com");
              yield* store.setPasswordHash(created.id, "reset-hash");
              const hash = yield* emailPassword.getPasswordHash(created.id);

              return { hash };
            }),
          ),
        );
        expect(result.hash).toEqual(Option.some("reset-hash"));
      }),
    );

    it.effect("RBAC entity resolver projects auth_user_roles as Role parents", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              const resolver = yield* Sql.makeRbacEntityResolver;
              yield* sql`INSERT INTO auth_user_roles (user_id, role) VALUES ('user-1', 'admin')`;
              yield* sql`INSERT INTO auth_user_roles (user_id, role) VALUES ('user-1', 'editor')`;
              const resolved = yield* resolver.resolve([
                Auth.Entity.ref("User", "user-1"),
                Auth.Entity.ref("User", "user-2"),
                Auth.Entity.ref("Widget", "w-1"),
              ]);

              return { slice: Auth.Entity.slice(resolved), resolved };
            }),
          ),
        );
        const { slice, resolved } = result;
        // Only `User::` references are answered; the Widget is omitted.
        expect(
          Array.sort(
            resolved.map((entity) => entity.ref.id),
            Order.String,
          ),
        ).toEqual(["user-1", "user-2"]);
        expect(
          Auth.Entity.entityIn(
            slice,
            Auth.Entity.ref("User", "user-1"),
            Auth.Rbac.roleRef("admin"),
          ),
        ).toBe(true);
        expect(
          Auth.Entity.entityIn(
            slice,
            Auth.Entity.ref("User", "user-1"),
            Auth.Rbac.roleRef("viewer"),
          ),
        ).toBe(false);
        expect(
          Auth.Entity.entityIn(
            slice,
            Auth.Entity.ref("User", "user-2"),
            Auth.Rbac.roleRef("admin"),
          ),
        ).toBe(false);
      }),
    );

    it.effect("RBAC policies compile auth_role_permissions into declarative permits", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              yield* sql`INSERT INTO auth_user_roles (user_id, role) VALUES ('user-1', 'admin')`;
              yield* sql`INSERT INTO auth_role_permissions (role, resource, action) VALUES ('admin', 'posts', 'delete')`;
              const policies = yield* Sql.readRbacPolicies;
              const resolver = yield* Sql.makeRbacEntityResolver;
              const slice = Auth.Entity.slice(
                yield* resolver.resolve([Auth.Entity.ref("User", "user-1")]),
              );

              const decide = (userId: string, action: string) =>
                Auth.Policy.decide<never, never>(
                  policies,
                  Auth.Policy.request({
                    principal: Auth.Entity.ref("User", userId),
                    action: Auth.Entity.ref("Action", action),
                    resource: Auth.Entity.ref("posts", "post-1"),
                  }),
                  slice,
                );
              return {
                policies,
                allowed: (yield* decide("user-1", "delete")).allowed,
                otherAction: (yield* decide("user-1", "read")).allowed,
                otherUser: (yield* decide("user-2", "delete")).allowed,
              };
            }),
          ),
        );
        expect(result.policies.map((policy) => policy.id)).toEqual(["rbac:admin:posts:delete"]);
        expect(result.allowed).toBe(true);
        expect(result.otherAction).toBe(false);
        expect(result.otherUser).toBe(false);
      }),
    );

    it.effect("RateLimitStore incrementUnlessBlocked counts, skips a block and reopens", () =>
      Effect.gen(function* () {
        const now = 1_700_000_000_000;
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.RateLimit.RateLimitStore;
              const increment = store.incrementUnlessBlocked;
              if (increment === undefined) return yield* Effect.die("not implemented");
              const first = yield* increment("u", 60, now);
              const second = yield* increment("u", 60, now + 1);
              yield* store.set(
                "u",
                { key: "u", count: 5, resetAt: now + 60_000, blockedUntil: now + 120_000 },
                120,
              );
              const blocked = yield* increment("u", 60, now + 90_000);
              const reopened = yield* increment("u", 60, now + 120_000);

              return { first, second, blocked, reopened };
            }),
          ),
        );
        expect(result.first).toEqual({ key: "u", count: 1, resetAt: now + 60_000 });
        expect(result.second).toEqual({ key: "u", count: 2, resetAt: now + 60_000 });
        expect(result.blocked).toEqual({
          key: "u",
          count: 5,
          resetAt: now + 60_000,
          blockedUntil: now + 120_000,
        });
        expect(result.reopened).toEqual({ key: "u", count: 1, resetAt: now + 180_000 });
      }),
    );

    it.effect("SessionUserReader reads a session with its user in one statement", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              const reader = yield* Sql.makeSessionUserReader;
              const sessions = yield* Auth.SessionStore.SessionStore;
              yield* sql`INSERT INTO auth_users (id, name, image, password_hash, attributes, created_at, updated_at)
                VALUES (${"joined-user"}, ${"Ada"}, ${null}, ${"$argon2id$secret"}, ${'{"role":"admin"}'}, ${1_000}, ${2_000})`;
              yield* sessions.create(joinedReadSession("joined-session", "joined-user"));
              yield* sessions.create(joinedReadSession("orphan-session", "no-such-user"));

              return {
                joined: yield* reader.get("joined-session"),
                orphan: yield* reader.get("orphan-session"),
                missing: yield* reader.get("no-such-session"),
                stored: yield* sessions.get("joined-session"),
              };
            }),
          ),
        );
        expect(Option.map(result.joined, ({ session }) => session)).toEqual(result.stored);
        expect(Option.flatMap(result.joined, ({ user }) => user)).toEqual(
          Option.some({
            id: "joined-user",
            name: "Ada",
            attributes: { role: "admin" },
            createdAt: at(1_000),
            updatedAt: at(2_000),
          }),
        );
        expect(Option.map(result.orphan, ({ user }) => user)).toEqual(Option.some(Option.none()));
        expect(Option.isNone(result.missing)).toBe(true);
      }),
    );

    it.effect("RateLimitStore get/set/increment/delete (atomic upsert)", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.RateLimit.RateLimitStore;
              const before = yield* store.get("k");
              const first = yield* store.increment("k", 60);
              const second = yield* store.increment("k", 60);
              yield* store.set(
                "k",
                {
                  key: "k",
                  count: 9,
                  resetAt: (yield* Clock.currentTimeMillis) + 60_000,
                  blockedUntil: (yield* Clock.currentTimeMillis) + 120_000,
                },
                60,
              );
              const afterSet = yield* store.get("k");
              // set() on a fresh key inserts (upsert path).
              yield* store.set(
                "fresh",
                { key: "fresh", count: 3, resetAt: (yield* Clock.currentTimeMillis) + 60_000 },
                60,
              );
              const freshSet = yield* store.get("fresh");
              // Expired window restarts the counter.
              yield* store.set(
                "k",
                { key: "k", count: 9, resetAt: (yield* Clock.currentTimeMillis) - 1 },
                60,
              );
              const restarted = yield* store.increment("k", 60);
              yield* store.delete("k");
              const deleted = yield* store.get("k");

              return { before, first, second, afterSet, freshSet, restarted, deleted };
            }),
          ),
        );
        expect(Option.isNone(result.before)).toBe(true);
        expect(result.first).toBe(1);
        expect(result.second).toBe(2);
        expect(Option.getOrUndefined(result.afterSet)?.count).toBe(9);
        expect(Option.getOrUndefined(result.afterSet)?.blockedUntil).toBeDefined();
        expect(Option.getOrUndefined(result.freshSet)?.count).toBe(3);
        expect(result.restarted).toBe(1);
        expect(Option.isNone(result.deleted)).toBe(true);
      }),
    );

    it.effect("EmailVerificationStore roundtrips and deletes by user id", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.Email.EmailVerificationStore;
              yield* store.create(verification("ev-1", "user-1"));
              yield* store.create(verification("ev-2", "user-1"));
              yield* store.create(verification("ev-3", "user-2"));
              const loaded = yield* store.get("ev-1");
              yield* store.delete("ev-1");
              const deleted = yield* store.get("ev-1");
              yield* store.deleteByUserId("user-1");
              const two = yield* store.get("ev-2");
              const three = yield* store.get("ev-3");

              return { loaded, deleted, two, three };
            }),
          ),
        );
        expect(Option.getOrUndefined(result.loaded)?.userId).toBe("user-1");
        expect(Option.isNone(result.deleted)).toBe(true);
        expect(Option.isNone(result.two)).toBe(true);
        expect(Option.getOrUndefined(result.three)?.userId).toBe("user-2");
      }),
    );

    it.effect("EmailVerificationStore reads a user's newest verification, and null for none", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.Email.EmailVerificationStore;
              yield* store.create(verificationAt("ev-old", "user-1", 1_000));
              yield* store.create(verificationAt("ev-new", "user-1", 3_000));
              yield* store.create(verificationAt("ev-mid", "user-1", 2_000));
              yield* store.create(verificationAt("ev-other", "user-2", 9_000));

              return {
                latest: yield* store.getLatestByUserId("user-1"),
                none: yield* store.getLatestByUserId("user-3"),
              };
            }),
          ),
        );
        expect(Option.getOrUndefined(result.latest)?.token).toBe("ev-new");
        expect(Option.isNone(result.none)).toBe(true);
      }),
    );

    it.effect("ChallengeStore roundtrips challenge bytes (base64 TEXT)", () =>
      Effect.gen(function* () {
        const bytes = new Uint8Array([0, 1, 2, 250, 255]);
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.MultiFactor.ChallengeStore;
              yield* store.create({
                challenge: bytes,
                ceremony: "registration",
                expiresAt: DateTime.makeUnsafe((yield* Clock.currentTimeMillis) + 60_000),
                userId: "user-1",
              });
              // create replaces an existing row for the same challenge
              yield* store.create({
                challenge: bytes,
                ceremony: "authentication",
                expiresAt: DateTime.makeUnsafe((yield* Clock.currentTimeMillis) + 90_000),
              });
              const loaded = yield* store.get(bytes);
              yield* store.delete(bytes);
              const missing = yield* store.get(bytes);

              return { loaded, missing };
            }),
          ),
        );
        expect(
          globalThis.Array.from(Option.getOrUndefined(result.loaded)?.challenge ?? []),
        ).toEqual([0, 1, 2, 250, 255]);
        expect(Option.getOrUndefined(result.loaded)?.ceremony).toBe("authentication");
        expect(Option.getOrUndefined(result.loaded)?.userId).toBeUndefined();
        expect(Option.isNone(result.missing)).toBe(true);
      }),
    );

    it.effect("ChallengeStore reads a challenge with no known ceremony as missing", () =>
      Effect.gen(function* () {
        // A row written before `auth_webauthn_challenge_ceremonies` existed, and
        // one whose ceremony the core does not know: neither ceremony redeems them.
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              const store = yield* Auth.MultiFactor.ChallengeStore;
              const expiresAt = (yield* Clock.currentTimeMillis) + 60_000;
              yield* sql`INSERT INTO auth_webauthn_challenges (challenge, expires_at, user_id)
            VALUES ('AQID', ${expiresAt}, 'victim'), ('BAUG', ${expiresAt}, NULL)`;
              yield* sql`INSERT INTO auth_webauthn_challenge_ceremonies (challenge, ceremony)
            VALUES ('BAUG', 'login')`;

              return [
                yield* store.get(new Uint8Array([1, 2, 3])),
                yield* store.get(new Uint8Array([4, 5, 6])),
              ];
            }),
          ),
        );
        expect(result.map(Option.isNone)).toEqual([true, true]);
      }),
    );

    it.effect("CredentialStore roundtrips credentials incl. transports and getByCredentialId", () =>
      Effect.gen(function* () {
        const credential: Auth.MultiFactor.WebAuthnCredential = {
          id: "cred-1",
          userId: "user-1",
          publicKey: new Uint8Array([9, 8, 7]),
          algorithm: -7,
          counter: 0,
          createdAt: yield* DateTime.now,
          name: "MacBook",
          transports: ["internal", "hybrid"],
        };
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.MultiFactor.CredentialStore;
              yield* store.create(credential);
              const loaded = yield* store.get("cred-1");
              const byCredentialId = yield* store.getByCredentialId("cred-1");
              yield* store.update({ ...credential, counter: 5 });
              const updated = yield* store.get("cred-1");
              const byUser = yield* store.listByUserId("user-1");
              yield* store.delete("cred-1");
              const missing = yield* store.get("cred-1");

              return { loaded, byCredentialId, updated, byUser, missing };
            }),
          ),
        );
        expect(
          globalThis.Array.from(Option.getOrUndefined(result.loaded)?.publicKey ?? []),
        ).toEqual([9, 8, 7]);
        expect(Option.getOrUndefined(result.loaded)?.transports).toEqual(["internal", "hybrid"]);
        expect(Option.getOrUndefined(result.loaded)?.name).toBe("MacBook");
        expect(Option.getOrUndefined(result.byCredentialId)?.id).toBe("cred-1");
        expect(Option.getOrUndefined(result.updated)?.counter).toBe(5);
        expect(result.byUser).toHaveLength(1);
        expect(Option.isNone(result.missing)).toBe(true);
      }),
    );

    it.effect(
      "CredentialStore reads a credential stored before its flags as having none, and update records them",
      () =>
        Effect.gen(function* () {
          // A row written before `auth_webauthn_credential_flags` existed.
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const sql = yield* SqlClient.SqlClient;
                const store = yield* Auth.MultiFactor.CredentialStore;
                yield* sql`INSERT INTO auth_webauthn_credentials (id, user_id, public_key, algorithm, counter, created_at, name, transports)
            VALUES ('legacy-cred', 'user-1', 'CQgH', -7, 3, 0, NULL, NULL)`;
                const legacy = yield* store.get("legacy-cred");
                if (Option.isNone(legacy)) return { legacy: undefined, updated: undefined };
                yield* store.update({
                  ...legacy.value,
                  counter: 4,
                  backupEligible: true,
                  backupState: false,
                });

                return {
                  legacy: legacy.value,
                  updated: Option.getOrUndefined(yield* store.get("legacy-cred")),
                };
              }),
            ),
          );
          expect(result.legacy).toBeDefined();
          expect(result.legacy).not.toHaveProperty("backupEligible");
          expect(result.legacy).not.toHaveProperty("backupState");
          expect(result.legacy).not.toHaveProperty("aaguid");
          expect(result.updated?.counter).toBe(4);
          expect(result.updated?.backupEligible).toBe(true);
          expect(result.updated?.backupState).toBe(false);
          expect(result.updated).not.toHaveProperty("aaguid");
        }),
    );

    it.effect("OAuthStateStore roundtrips states incl. nonce", () =>
      Effect.gen(function* () {
        const state: Auth.OAuth.OAuthState = {
          state: "st-1",
          provider: "google",
          codeVerifier: "cv",
          nonce: "n-1",
          returnTo: "/home",
          createdAt: yield* DateTime.now,
          expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 600_000 }),
        };
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.OAuth.OAuthStateStore;
              yield* store.create(state);
              // create replaces an existing row for the same state
              yield* store.create({ ...state, returnTo: "/dashboard" });
              const loaded = yield* store.consume("st-1");
              const missing = yield* store.consume("st-1");

              return { loaded, missing };
            }),
          ),
        );
        expect(result.loaded).toEqual(Option.some({ ...state, returnTo: "/dashboard" }));
        expect(Option.isNone(result.missing)).toBe(true);
      }),
    );

    it.effect("OAuthStateStore keeps a link state's user, and a replaced state loses it", () =>
      Effect.gen(function* () {
        const now = DateTime.toEpochMillis(yield* DateTime.now);
        const state: Auth.OAuth.OAuthState = {
          state: "st-link",
          provider: "github",
          linkUserId: "user-1",
          createdAt: DateTime.makeUnsafe(now),
          expiresAt: DateTime.makeUnsafe(now + 600_000),
        };
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.OAuth.OAuthStateStore;
              yield* store.create(state);
              const link = yield* store.consume("st-link");
              yield* store.create(state);
              const { linkUserId: _, ...signIn } = state;
              yield* store.create(signIn);
              const replaced = yield* store.consume("st-link");

              return { link, replaced, signIn };
            }),
          ),
        );
        expect(result.link).toEqual(Option.some(state));
        expect(result.replaced).toEqual(Option.some(result.signIn));
      }),
    );

    it.effect("OAuthStateStore.consume hands a state to one of several concurrent callers", () =>
      Effect.gen(function* () {
        const now = DateTime.toEpochMillis(yield* DateTime.now);
        const state: Auth.OAuth.OAuthState = {
          state: "st-race",
          provider: "google",
          createdAt: DateTime.makeUnsafe(now),
          expiresAt: DateTime.makeUnsafe(now + 600_000),
        };
        const results = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.OAuth.OAuthStateStore;
              yield* store.create(state);
              return yield* Effect.all(
                Array.makeBy(4, () => store.consume("st-race")),
                { concurrency: "unbounded" },
              );
            }),
          ),
        );
        expect(Array.getSomes(results)).toEqual([state]);
      }),
    );

    it.effect("OAuthAccountStore creates, updates, links, unlinks and reports hasPassword", () =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;
        const account: Auth.OAuth.OAuthAccount = {
          id: "acc-1",
          userId: "user-1",
          provider: "github",
          providerId: "gh-123",
          email: "gh@example.com",
          accessToken: "token-1",
          refreshToken: "refresh-1",
          expiresAt: DateTime.add(now, { milliseconds: 3_600_000 }),
          createdAt: now,
          updatedAt: now,
        };
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.OAuth.OAuthAccountStore;
              yield* store.create(account);
              const loaded = yield* store.get("github", "gh-123");
              yield* store.update({
                ...account,
                accessToken: "token-2",
                updatedAt: DateTime.add(now, { milliseconds: 1 }),
              });
              const updated = yield* store.get("github", "gh-123");
              yield* store.unlinkFromUser("user-1", "github");
              yield* store.create({ ...account, userId: "" });
              yield* store.linkToUser("user-2", account);
              const linked = yield* store.getByUserId("user-2");
              yield* store.unlinkFromUser("user-2", "github");
              const afterUnlink = yield* store.get("github", "gh-123");
              yield* store.create(account);
              yield* store.delete("github", "gh-123");
              const deleted = yield* store.get("github", "gh-123");

              const emailPassword = yield* Auth.Email.EmailPasswordStore;
              const user = yield* makeUser("haspw@example.com");
              assert(store.hasPassword !== undefined, "the SQL store implements hasPassword");
              const noPassword = yield* store.hasPassword(user.id);
              yield* emailPassword.setPasswordHash(user.id, "hash");
              const withPassword = yield* store.hasPassword(user.id);

              return { loaded, updated, linked, afterUnlink, deleted, noPassword, withPassword };
            }),
          ),
        );
        expect(Option.getOrUndefined(result.loaded)?.accessToken).toBe("token-1");
        expect(Option.getOrUndefined(result.loaded)?.refreshToken).toBe("refresh-1");
        expect(Option.getOrUndefined(result.updated)?.accessToken).toBe("token-2");
        expect(result.linked).toHaveLength(1);
        expect(result.linked[0]?.userId).toBe("user-2");
        expect(Option.isNone(result.afterUnlink)).toBe(true);
        expect(Option.isNone(result.deleted)).toBe(true);
        expect(result.noPassword).toBe(false);
        expect(result.withPassword).toBe(true);
      }),
    );

    it.effect("OAuthUserStore creates, resolves and updates users", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.OAuth.OAuthUserStore;
              const { user: created } = yield* store.createUser({
                name: "OAuth User",
                image: "https://example.com/pic.png",
              });
              const loaded = yield* store.getUser(created.id);
              const missing = yield* Effect.flip(store.getUser("nope"));
              assert(store.updateUser !== undefined, "the SQL store implements updateUser");
              const renamed = yield* store.updateUser(created.id, { name: "Renamed" });

              return { created, loaded, missing, renamed };
            }),
          ),
        );
        expect(result.loaded.name).toBe("OAuth User");
        expect(result.loaded.image).toBe("https://example.com/pic.png");
        expect(result.missing._tag).toBe("UserNotFoundError");
        expect(result.renamed.name).toBe("Renamed");
        expect(result.renamed.image).toBe("https://example.com/pic.png");
      }),
    );

    it.effect("PasswordResetStore roundtrips and deletes by user id", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.Password.PasswordResetStore;
              yield* store.create(reset("pr-1", "user-1"));
              yield* store.create(reset("pr-2", "user-1"));
              yield* store.create(reset("pr-3", "user-2"));
              const loaded = yield* store.get("pr-1");
              yield* store.delete("pr-1");
              yield* store.deleteByUserId("user-1");
              const two = yield* store.get("pr-2");
              const three = yield* store.get("pr-3");

              return { loaded, two, three };
            }),
          ),
        );
        expect(Option.getOrUndefined(result.loaded)?.token).toBe("pr-1");
        expect(Option.isNone(result.two)).toBe(true);
        expect(Option.getOrUndefined(result.three)?.userId).toBe("user-2");
      }),
    );

    it.effect("MagicLinkStore roundtrips and deletes by email", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.MagicLink.MagicLinkStore;
              const userStore = yield* Auth.MagicLink.MagicLinkUserStore;
              yield* store.create(magicLink("ml-1", "a@example.com"));
              yield* store.create(magicLink("ml-2", "a@example.com"));
              yield* store.create(magicLink("ml-3", "b@example.com"));
              const loaded = yield* store.get("ml-1");
              yield* store.delete("ml-1");
              yield* store.deleteByEmail("a@example.com");
              const two = yield* store.get("ml-2");
              const three = yield* store.get("ml-3");
              const { user } = yield* userStore.createUser({ name: "Magic User" });

              return { loaded, two, three, user };
            }),
          ),
        );
        expect(Option.getOrUndefined(result.loaded)?.email).toBe("a@example.com");
        expect(Option.isNone(result.two)).toBe(true);
        expect(Option.getOrUndefined(result.three)?.email).toBe("b@example.com");
        expect(result.user.name).toBe("Magic User");
      }),
    );

    it.effect("EmailOtpStore upserts per email+purpose and increments attempts", () =>
      Effect.gen(function* () {
        const record: Auth.Email.EmailOtpRecord = {
          email: "otp@example.com",
          otpHash: "hash",
          purpose: "sign-in",
          attempts: 0,
          createdAt: yield* DateTime.now,
          expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 300_000 }),
        };
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.Email.EmailOtpStore;
              const userStore = yield* Auth.Email.EmailOtpUserStore;
              yield* store.upsert(record);
              yield* store.upsert({ ...record, purpose: "forget-password", otpHash: "other" });
              const attempts1 = yield* store.incrementAttempts("otp@example.com", "sign-in");
              const attempts2 = yield* store.incrementAttempts("otp@example.com", "sign-in");
              yield* store.upsert({ ...record, otpHash: "new-hash" });
              const replaced = yield* store.get("otp@example.com", "sign-in");
              const other = yield* store.get("otp@example.com", "forget-password");
              yield* store.delete("otp@example.com", "sign-in");
              const deleted = yield* store.get("otp@example.com", "sign-in");
              const missingIncrement = yield* store.incrementAttempts("otp@example.com", "sign-in");
              const { user } = yield* userStore.createUser({ name: "OTP User" });

              return { attempts1, attempts2, replaced, other, deleted, missingIncrement, user };
            }),
          ),
        );
        expect(result.attempts1).toEqual(Option.some(1));
        expect(result.attempts2).toEqual(Option.some(2));
        expect(Option.getOrUndefined(result.replaced)?.otpHash).toBe("new-hash");
        expect(Option.getOrUndefined(result.replaced)?.attempts).toBe(0);
        expect(Option.getOrUndefined(result.other)?.otpHash).toBe("other");
        expect(Option.isNone(result.deleted)).toBe(true);
        // A pair with no code counts nothing.
        expect(Option.isNone(result.missingIncrement)).toBe(true);
        expect(result.user.name).toBe("OTP User");
      }),
    );

    it.effect("purgeExpired deletes expired magic links and email OTPs and keeps live ones", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const now = yield* Clock.currentTimeMillis;
              const links = yield* Auth.MagicLink.MagicLinkStore;
              const otps = yield* Auth.Email.EmailOtpStore;
              const link = (token: string, expiresAt: number): Auth.MagicLink.MagicLinkToken => ({
                token,
                email: `${token}@example.com`,
                createdAt: DateTime.makeUnsafe(now - 600_000),
                expiresAt: DateTime.makeUnsafe(expiresAt),
              });
              const otp = (email: string, expiresAt: number): Auth.Email.EmailOtpRecord => ({
                email,
                otpHash: "hash",
                purpose: "sign-in",
                attempts: 0,
                createdAt: DateTime.makeUnsafe(now - 600_000),
                expiresAt: DateTime.makeUnsafe(expiresAt),
              });
              yield* links.create(link("stale-1", now - 60_000));
              yield* links.create(link("stale-2", now - 1));
              yield* links.create(link("live", now + 300_000));
              yield* otps.upsert(otp("stale@example.com", now - 60_000));
              yield* otps.upsert(otp("live@example.com", now + 300_000));
              const purged = yield* Sql.purgeExpired;
              const again = yield* Sql.purgeExpired;

              return {
                purged,
                again,
                stale: yield* links.get("stale-1"),
                live: yield* links.get("live"),
                staleOtp: yield* otps.get("stale@example.com", "sign-in"),
                liveOtp: yield* otps.get("live@example.com", "sign-in"),
              };
            }),
          ),
        );
        expect(result.purged).toEqual({ ...nothingPurged, magicLinks: 2, emailOtps: 1 });
        expect(result.again).toEqual({ ...nothingPurged });
        expect(Option.isNone(result.stale)).toBe(true);
        expect(Option.getOrUndefined(result.live)?.token).toBe("live");
        expect(Option.isNone(result.staleOtp)).toBe(true);
        expect(Option.getOrUndefined(result.liveOtp)?.email).toBe("live@example.com");
      }),
    );

    it.effect(
      "purgeExpired keeps a row that expires exactly now, which the services still accept",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* TestClock.setTime(1_000_000);
                yield* (yield* Auth.MagicLink.MagicLinkStore).create({
                  token: "edge",
                  email: "edge@example.com",
                  createdAt: DateTime.makeUnsafe(0),
                  expiresAt: DateTime.makeUnsafe(1_000_000),
                });
                yield* (yield* Auth.Email.EmailOtpStore).upsert({
                  email: "edge@example.com",
                  otpHash: "hash",
                  purpose: "sign-in",
                  attempts: 0,
                  createdAt: DateTime.makeUnsafe(0),
                  expiresAt: DateTime.makeUnsafe(1_000_000),
                });
                return yield* Sql.purgeExpired;
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result).toEqual({ ...nothingPurged });
        }),
    );

    it.effect(
      "purgeExpired deletes rate-limit rows whose window and block have both passed, and keeps open or blocked ones",
      () =>
        Effect.gen(function* () {
          const now = 1_000_000;
          const entries: ReadonlyArray<Auth.RateLimit.RateLimitEntry> = [
            { key: "purge-stale", count: 3, resetAt: now - 60_000 },
            { key: "purge-stale-block", count: 9, resetAt: now - 60_000, blockedUntil: now - 1 },
            { key: "purge-edge", count: 1, resetAt: now, blockedUntil: now },
            { key: "purge-open", count: 2, resetAt: now + 1 },
            { key: "purge-blocked", count: 9, resetAt: now - 60_000, blockedUntil: now + 1 },
          ];
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* TestClock.setTime(now);
                const store = yield* Auth.RateLimit.RateLimitStore;
                yield* Effect.forEach(entries, (entry) => store.set(entry.key, entry, 60), {
                  concurrency: 1,
                  discard: true,
                });
                const purged = yield* Sql.purgeExpired;
                const again = yield* Sql.purgeExpired;
                const left = yield* Effect.forEach(entries, (entry) => store.get(entry.key), {
                  concurrency: 1,
                });

                return { purged, again, left };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.purged).toEqual({ ...nothingPurged, rateLimits: 3 });
          expect(result.again).toEqual({ ...nothingPurged });
          expect(result.left.map(Option.getOrNull)).toEqual([
            null,
            null,
            null,
            entries[3],
            entries[4],
          ]);
        }),
    );

    it.effect(
      "purgeExpiredWith({ limit }) deletes at most limit rows per table per call, and repeated calls drain every expired row",
      () =>
        Effect.gen(function* () {
          const now = 1_000_000;
          const stale = Array.makeBy(5, (index): Auth.RateLimit.RateLimitEntry => ({
            key: `bounded-stale-${index}`,
            count: 1,
            resetAt: now - 60_000,
            ...definedKeys({ blockedUntil: index % 2 !== 0 ? now - 1 : undefined }),
          }));
          const kept: ReadonlyArray<Auth.RateLimit.RateLimitEntry> = [
            { key: "bounded-open", count: 2, resetAt: now + 1 },
            { key: "bounded-blocked", count: 9, resetAt: now - 60_000, blockedUntil: now + 1 },
          ];
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* TestClock.setTime(now);
                const store = yield* Auth.RateLimit.RateLimitStore;
                const links = yield* Auth.MagicLink.MagicLinkStore;
                const otps = yield* Auth.Email.EmailOtpStore;
                yield* Effect.forEach(
                  [...stale, ...kept],
                  (entry) => store.set(entry.key, entry, 60),
                  {
                    concurrency: 1,
                    discard: true,
                  },
                );
                yield* Effect.forEach(
                  Array.range(0, 2),
                  (index) =>
                    links.create({
                      token: `bounded-link-${index}`,
                      email: `link-${index}@example.com`,
                      createdAt: DateTime.makeUnsafe(0),
                      expiresAt: DateTime.makeUnsafe(now - 1),
                    }),
                  { concurrency: 1, discard: true },
                );
                // Two purposes for one address: the OTP key is (email, purpose).
                yield* Effect.forEach(
                  ["sign-in", "forget-password", "email-verification"] as const,
                  (purpose) =>
                    otps.upsert({
                      email: "bounded@example.com",
                      otpHash: "hash",
                      purpose,
                      attempts: 0,
                      createdAt: DateTime.makeUnsafe(0),
                      expiresAt: DateTime.makeUnsafe(now - 1),
                    }),
                  { concurrency: 1, discard: true },
                );
                const ticks = yield* Effect.forEach(
                  Array.range(1, 4),
                  () => Sql.purgeExpiredWith({ limit: 2 }),
                  { concurrency: 1 },
                );
                const left = yield* Effect.forEach(
                  [...stale, ...kept],
                  (entry) => store.get(entry.key),
                  {
                    concurrency: 1,
                  },
                );

                return { ticks, left };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.ticks).toEqual([
            { ...nothingPurged, magicLinks: 2, emailOtps: 2, rateLimits: 2 },
            { ...nothingPurged, magicLinks: 1, emailOtps: 1, rateLimits: 2 },
            { ...nothingPurged, rateLimits: 1 },
            { ...nothingPurged },
          ]);
          expect(result.left.map(Option.getOrNull)).toEqual([...stale.map(() => null), ...kept]);
        }),
    );

    it.effect(
      "purgeExpiredWith() with no limit is purgeExpired, and a limit that is not a positive integer fails",
      () =>
        Effect.gen(function* () {
          const now = 1_000_000;
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* TestClock.setTime(now);
                const store = yield* Auth.RateLimit.RateLimitStore;
                yield* Effect.forEach(
                  Array.range(0, 4),
                  (index) =>
                    store.set(
                      `unbounded-${index}`,
                      { key: `unbounded-${index}`, count: 1, resetAt: now - 1 },
                      60,
                    ),
                  { concurrency: 1, discard: true },
                );
                const unbounded = yield* Sql.purgeExpiredWith();
                const refused = yield* Effect.forEach(
                  [0, -1, 1.5, Number.NaN],
                  (limit) => Effect.flip(Sql.purgeExpiredWith({ limit })),
                  { concurrency: 1 },
                );

                return { unbounded, refused: refused.map((error) => error._tag) };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.unbounded).toEqual({ ...nothingPurged, rateLimits: 5 });
          expect(result.refused).toEqual(["AuthError", "AuthError", "AuthError", "AuthError"]);
        }),
    );

    it.effect(
      "purgeExpired deletes every expired token, state, challenge and session, and keeps live ones",
      () =>
        Effect.gen(function* () {
          const now = 1_000_000;
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* TestClock.setTime(now);
                const sessions = yield* Auth.SessionStore.SessionStore;
                const states = yield* Auth.OAuth.OAuthStateStore;
                const challenges = yield* Auth.MultiFactor.ChallengeStore;
                const pending = yield* Auth.MultiFactor.PendingMultiFactorStore;
                const verifications = yield* Auth.Email.EmailVerificationStore;
                const resets = yield* Auth.Password.PasswordResetStore;
                yield* Effect.forEach(
                  [
                    ["stale", now - 1],
                    ["edge", now],
                    ["live", now + 60_000],
                  ] as const,
                  ([id, expiresAt]) =>
                    Effect.gen(function* () {
                      yield* sessions.create({
                        id: `sess-${id}`,
                        userId: "u",
                        expiresAt: at(expiresAt),
                        createdAt: at(0),
                        lastActivityAt: at(0),
                        attributes: {},
                      });
                      yield* states.create({
                        state: `state-${id}`,
                        provider: "p",
                        createdAt: DateTime.makeUnsafe(0),
                        expiresAt: DateTime.makeUnsafe(expiresAt),
                      });
                      yield* challenges.create({
                        challenge: new TextEncoder().encode(`challenge-${id}`),
                        ceremony: "authentication",
                        expiresAt: DateTime.makeUnsafe(expiresAt),
                      });
                      yield* pending.create({
                        token: `pending-${id}`,
                        userId: "u",
                        createdAt: DateTime.makeUnsafe(0),
                        expiresAt: DateTime.makeUnsafe(expiresAt),
                      });
                      yield* pending.recordFailedAttempt(`pending-${id}`);
                      yield* verifications.create({
                        token: `verify-${id}`,
                        userId: "u",
                        email: "a@example.com",
                        createdAt: DateTime.makeUnsafe(0),
                        expiresAt: DateTime.makeUnsafe(expiresAt),
                      });
                      yield* resets.create({
                        token: `reset-${id}`,
                        userId: "u",
                        email: "a@example.com",
                        createdAt: DateTime.makeUnsafe(0),
                        expiresAt: DateTime.makeUnsafe(expiresAt),
                      });
                    }),
                  { concurrency: 1, discard: true },
                );
                const purged = yield* Sql.purgeExpired;
                const sql = yield* SqlClient.SqlClient;
                const companions = yield* sql<{ readonly n: number | string | bigint }>`
            SELECT (SELECT COUNT(*) FROM auth_webauthn_challenge_ceremonies)
              + (SELECT COUNT(*) FROM auth_pending_multi_factor_attempts) AS n`;

                return {
                  purged,
                  again: yield* Sql.purgeExpired,
                  staleSession: yield* sessions.get("sess-stale"),
                  edgeSession: yield* sessions.get("sess-edge"),
                  liveState: yield* states.consume("state-live"),
                  staleChallenge: yield* challenges.get(
                    new TextEncoder().encode("challenge-stale"),
                  ),
                  edgeChallenge: yield* challenges.get(new TextEncoder().encode("challenge-edge")),
                  stalePending: yield* pending.get("pending-stale"),
                  companions: Number(companions[0]?.n),
                };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.purged).toEqual({
            ...nothingPurged,
            sessions: 1,
            oauthStates: 1,
            webauthnChallenges: 1,
            pendingMultiFactor: 1,
            emailVerifications: 1,
            passwordResets: 1,
          });
          expect(result.again).toEqual(nothingPurged);
          expect(Option.isNone(result.staleSession)).toBe(true);
          expect(Option.getOrUndefined(result.edgeSession)?.id).toBe("sess-edge");
          expect(Option.getOrUndefined(result.liveState)?.state).toBe("state-live");
          expect(Option.isNone(result.staleChallenge)).toBe(true);
          expect(Option.getOrUndefined(result.edgeChallenge)?.ceremony).toBe("authentication");
          expect(Option.isNone(result.stalePending)).toBe(true);
          // The purged challenge's ceremony and the purged challenge's attempt
          // count went with them: two of each kind are left.
          expect(result.companions).toBe(4);
        }),
    );

    it.effect(
      "purgeExpired drops an OTP failure budget only once its latest wrong code is older than the retention",
      () =>
        Effect.gen(function* () {
          const now = 10 * 24 * 60 * 60 * 1000;
          const hour = 60 * 60 * 1000;
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* TestClock.setTime(now);
                const otps = yield* Auth.Email.EmailOtpStore;
                yield* otps.recordFailure(
                  "old@example.com",
                  "sign-in",
                  DateTime.makeUnsafe(now - 26 * hour),
                );
                yield* otps.recordFailure(
                  "recent@example.com",
                  "sign-in",
                  DateTime.makeUnsafe(now - 24 * hour),
                );
                yield* otps.recordFailure(
                  "short@example.com",
                  "sign-in",
                  DateTime.makeUnsafe(now - 2 * hour),
                );
                const byDefault = yield* Sql.purgeExpired;
                const shorter = yield* Sql.purgeExpiredWith({ otpFailureRetention: "1 hour" });

                return {
                  byDefault,
                  shorter,
                  old: yield* otps.getFailures("old@example.com", "sign-in"),
                  recent: yield* otps.getFailures("recent@example.com", "sign-in"),
                };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.byDefault).toEqual({ ...nothingPurged, emailOtpFailures: 1 });
          expect(result.shorter).toEqual({ ...nothingPurged, emailOtpFailures: 2 });
          expect(Option.isNone(result.old)).toBe(true);
          expect(Option.isNone(result.recent)).toBe(true);
        }),
    );

    it.effect(
      "purgeExpired drops an ended lock and an idle counter, and keeps an active lock and a recent counter",
      () =>
        Effect.gen(function* () {
          const day = 24 * 60 * 60 * 1000;
          const start = 10 * day;
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const lockouts = yield* Auth.Plugins.AccountLockoutStore;
                yield* TestClock.setTime(start);
                // Idle: one failure, then nothing for over a day.
                yield* lockouts.registerAttempt("idle", lockoutOptions(start));
                // Ended: locked at the start, the lock long over.
                yield* lockouts.registerAttempt("ended", lockoutOptions(start));
                yield* lockouts.registerAttempt("ended", lockoutOptions(start));
                const now = start + day + 1;
                yield* TestClock.setTime(now);
                // Active: locked just now.
                yield* lockouts.registerAttempt("active", lockoutOptions(now));
                yield* lockouts.registerAttempt("active", lockoutOptions(now));
                // Recent: one failure just now.
                yield* lockouts.registerAttempt("recent", lockoutOptions(now));
                const purged = yield* Sql.purgeExpired;
                const left = yield* Effect.forEach(
                  ["idle", "ended", "active", "recent"],
                  (key) => lockouts.get(key),
                  { concurrency: 1 },
                );
                const sql = yield* SqlClient.SqlClient;
                const attempts = yield* sql<{
                  readonly key: string;
                }>`SELECT key FROM auth_account_lockout_attempts ORDER BY key`;

                return { purged, left, attempts: attempts.map((row) => row.key) };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.purged).toEqual({ ...nothingPurged, accountLockouts: 2 });
          expect(
            result.left.map((record) => Option.getOrUndefined(record)?.failures ?? null),
          ).toEqual([null, null, 2, 1]);
          expect(result.attempts).toEqual(["active", "recent"]);
        }),
    );

    it.effect(
      "purgeExpired gives a lockout row with no recorded attempt time one, and judges it from then",
      () =>
        Effect.gen(function* () {
          const day = 24 * 60 * 60 * 1000;
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const sql = yield* SqlClient.SqlClient;
                yield* TestClock.setTime(day);
                yield* sql`INSERT INTO auth_account_lockouts (key, failures, locked_until) VALUES ('legacy', 3, NULL)`;
                const first = yield* Sql.purgeExpired;
                yield* TestClock.setTime(2 * day + 1);
                const second = yield* Sql.purgeExpired;

                return { first, second };
              }).pipe(Effect.provide(TestClock.layer())),
            ),
          );
          expect(result.first).toEqual(nothingPurged);
          expect(result.second).toEqual({ ...nothingPurged, accountLockouts: 1 });
        }),
    );

    it.effect("purgeExpiredWith refuses a negative or infinite retention", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.forEach(
              [{ otpFailureRetention: -1 }, { accountLockoutRetention: "Infinity" as const }],
              (options) => Effect.flip(Sql.purgeExpiredWith(options)),
              { concurrency: 1 },
            ),
          ),
        );
        expect(result.map((error) => error._tag)).toEqual(["AuthError", "AuthError"]);
      }),
    );

    it.effect("MultiFactorStore and PendingMultiFactorStore roundtrip incl. lastUsedCounter", () =>
      Effect.gen(function* () {
        const record: Auth.MultiFactor.MultiFactorRecord = {
          userId: "user-1",
          secret: "JBSWY3DPEHPK3PXP",
          backupCodes: ["h1", "h2", "h3"],
          verified: false,
          createdAt: yield* DateTime.now,
        };
        const pending: Auth.MultiFactor.PendingMultiFactor = {
          token: "p2f-1",
          userId: "user-1",
          expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 300_000 }),
          createdAt: yield* DateTime.now,
        };
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.MultiFactor.MultiFactorStore;
              const pendingStore = yield* Auth.MultiFactor.PendingMultiFactorStore;
              const before = yield* store.get("user-1");
              yield* store.upsert(record);
              const created = yield* store.get("user-1");
              yield* store.upsert({
                ...record,
                verified: true,
                backupCodes: ["h2", "h3"],
                lastUsedCounter: 42,
              });
              const updated = yield* store.get("user-1");
              yield* store.delete("user-1");
              const deleted = yield* store.get("user-1");

              yield* pendingStore.create(pending);
              const loadedPending = yield* pendingStore.get("p2f-1");
              const attempts = [
                yield* pendingStore.recordFailedAttempt("p2f-1"),
                yield* pendingStore.recordFailedAttempt("p2f-1"),
                yield* pendingStore.recordFailedAttempt("p2f-1"),
              ];
              const unknownAttempt = yield* Effect.flip(
                pendingStore.recordFailedAttempt("p2f-none"),
              );
              yield* pendingStore.delete("p2f-1");
              const deletedPending = yield* pendingStore.get("p2f-1");
              const attemptAfterDelete = yield* Effect.flip(
                pendingStore.recordFailedAttempt("p2f-1"),
              );
              // A challenge recreated under the same token starts its count over.
              yield* pendingStore.create(pending);
              const recreatedAttempt = yield* pendingStore.recordFailedAttempt("p2f-1");
              yield* pendingStore.delete("p2f-1");

              return {
                before,
                created,
                updated,
                deleted,
                loadedPending,
                deletedPending,
                attempts,
                unknownAttempt,
                attemptAfterDelete,
                recreatedAttempt,
              };
            }),
          ),
        );
        expect(Option.isNone(result.before)).toBe(true);
        expect(Option.getOrUndefined(result.created)?.verified).toBe(false);
        expect(Option.getOrUndefined(result.created)?.backupCodes).toEqual(["h1", "h2", "h3"]);
        expect(Option.getOrUndefined(result.created)?.lastUsedCounter).toBeUndefined();
        expect(Option.getOrUndefined(result.updated)?.verified).toBe(true);
        expect(Option.getOrUndefined(result.updated)?.backupCodes).toEqual(["h2", "h3"]);
        expect(Option.getOrUndefined(result.updated)?.lastUsedCounter).toBe(42);
        expect(Option.isNone(result.deleted)).toBe(true);
        expect(result.loadedPending).toEqual(Option.some(pending));
        expect(result.attempts).toEqual([1, 2, 3]);
        expect(result.unknownAttempt).toBeInstanceOf(Auth.Errors.AuthError);
        expect(result.attemptAfterDelete).toBeInstanceOf(Auth.Errors.AuthError);
        expect(result.recreatedAttempt).toBe(1);
        expect(Option.isNone(result.deletedPending)).toBe(true);
      }),
    );

    it.effect("schema declares BIGINT for all epoch-ms timestamp columns", () =>
      Effect.gen(function* () {
        // Verifies the DDL uses BIGINT (not INTEGER) for every column that stores
        // epoch-milliseconds, ensuring Postgres adopters don't get int4
        // overflow on values like Date.now() (~1.75e12).
        const timestampColumns = {
          auth_users: ["created_at", "updated_at"],
          auth_sessions: ["expires_at", "created_at", "last_activity_at"],
          auth_rate_limits: ["reset_at", "blocked_until"],
          auth_email_verifications: ["created_at", "expires_at"],
          auth_webauthn_challenges: ["expires_at"],
          auth_webauthn_credentials: ["created_at"],
          auth_oauth_states: ["created_at", "expires_at"],
          auth_oauth_accounts: ["expires_at", "created_at", "updated_at"],
          auth_password_resets: ["created_at", "expires_at"],
          auth_magic_links: ["created_at", "expires_at"],
          auth_email_otps: ["created_at", "expires_at"],
          auth_multi_factor: ["created_at"],
          auth_pending_multi_factor: ["expires_at", "created_at"],
          auth_identifiers: ["verified_at", "created_at"],
          auth_api_keys: [
            "expires_at",
            "last_used_at",
            "refill_interval",
            "last_refill_at",
            "rate_limit_window_ms",
            "created_at",
            "updated_at",
          ],
        };

        yield* Effect.promise(() =>
          run(
            Effect.forEach(
              Record.toEntries(timestampColumns),
              ([table, columns]) =>
                engine.columnTypes(table).pipe(
                  Effect.map((typeByCol) => {
                    Array.forEach(columns, (col) => {
                      expect(typeByCol[col], `${table}.${col}`).toBe("BIGINT");
                    });
                  }),
                ),
              { concurrency: 1, discard: true },
            ),
          ),
        );
      }),
    );

    it.effect("BIGINT timestamps beyond int4 max round-trip correctly", () =>
      Effect.gen(function* () {
        // int4 max is 2_147_483_647; epoch-ms for 2040 is ~2.2e12, well beyond it.
        const FAR_FUTURE_MS = 2_200_000_000_000; // ~2039-09
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sessionStore = yield* Auth.SessionStore.SessionStore;
              const session: Auth.Types.Session = {
                id: "bigint-test",
                userId: "user-bigint",
                expiresAt: DateTime.makeUnsafe(FAR_FUTURE_MS),
                createdAt: DateTime.makeUnsafe(FAR_FUTURE_MS - 1000),
                lastActivityAt: DateTime.makeUnsafe(FAR_FUTURE_MS - 500),
                attributes: {},
              };
              yield* sessionStore.create(session);
              return yield* sessionStore.get("bigint-test");
            }),
          ),
        );
        expect(Option.map(result, (state) => DateTime.toEpochMillis(state.expiresAt))).toEqual(
          Option.some(FAR_FUTURE_MS),
        );
        expect(Option.map(result, (state) => DateTime.toEpochMillis(state.createdAt))).toEqual(
          Option.some(FAR_FUTURE_MS - 1000),
        );
        expect(Option.map(result, (state) => DateTime.toEpochMillis(state.lastActivityAt))).toEqual(
          Option.some(FAR_FUTURE_MS - 500),
        );
      }),
    );

    it.effect(
      "IdentifierStore roundtrips create/getByValue/listByUser/setVerified/delete/deleteByUser",
      () =>
        Effect.gen(function* () {
          const now = DateTime.makeUnsafe("2026-07-04T00:00:00.000Z");
          const emailId: Auth.Identifier.Identifier = {
            id: "ident-email",
            userId: "user-ident",
            type: "email",
            value: "alice@example.com",
            verified: false,
            createdAt: now,
          };
          const usernameId: Auth.Identifier.Identifier = {
            id: "ident-username",
            userId: "user-ident",
            type: "username",
            value: "alice",
            verified: true,
            verifiedAt: now,
            createdAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 1000),
          };
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.Identifier.IdentifierStore;
                yield* store.create(emailId);
                yield* store.create(usernameId);
                const byEmail = yield* store.getByValue("email", "alice@example.com");
                const missing = yield* store.getByValue("email", "nobody@example.com");
                const listed = yield* store.listByUser("user-ident");
                const emptyList = yield* store.listByUser("no-such-user");
                const verifiedAt = DateTime.makeUnsafe("2026-07-04T12:00:00.000Z");
                const verified = yield* store.setVerified("ident-email", verifiedAt);
                const verifiedMissing = yield* store.setVerified("no-such-id", verifiedAt);
                const afterVerify = yield* store.getByValue("email", "alice@example.com");
                yield* store.delete("ident-username");
                const afterDelete = yield* store.getByValue("username", "alice");
                yield* store.deleteByUser("user-ident");
                const afterDeleteUser = yield* store.listByUser("user-ident");

                return {
                  byEmail,
                  missing,
                  listed,
                  emptyList,
                  verified,
                  verifiedMissing,
                  afterVerify,
                  afterDelete,
                  afterDeleteUser,
                };
              }),
            ),
          );
          expect(Option.getOrUndefined(result.byEmail)?.id).toBe("ident-email");
          expect(Option.getOrUndefined(result.byEmail)?.verified).toBe(false);
          expect(Option.getOrUndefined(result.byEmail)?.createdAt).toSatisfy(DateTime.isDateTime);
          expect(Option.isNone(result.missing)).toBe(true);
          expect(result.listed.map((item) => item.id)).toEqual(["ident-email", "ident-username"]);
          expect(result.emptyList).toEqual([]);
          expect(Option.getOrUndefined(result.verified)?.verified).toBe(true);
          expect(Option.getOrUndefined(result.verified)?.verifiedAt).toSatisfy(DateTime.isDateTime);
          expect(Option.isNone(result.verifiedMissing)).toBe(true);
          expect(Option.getOrUndefined(result.afterVerify)?.verified).toBe(true);
          expect(Option.isNone(result.afterDelete)).toBe(true);
          expect(result.afterDeleteUser).toHaveLength(0);
        }),
    );

    it.effect(
      "IdentifierStore.replace swaps a user's identifier in one transaction, and keeps it on any refusal",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.Identifier.IdentifierStore;
                const ada = yield* store.create(userEmail("user-ada", "ada@example.com", true));
                yield* store.create(userEmail("user-grace", "grace@example.com"));

                const foundReplaced = yield* store.replace(
                  ada,
                  userEmail("user-ada", "ada-new@example.com", true),
                );
                assert(Option.isSome(foundReplaced), "the first replace succeeds");
                const replaced = foundReplaced.value;
                const afterReplace = {
                  listed: yield* store.listByUser("user-ada"),
                  old: yield* store.getByValue("email", "ada@example.com"),
                };

                // A value another user holds: the INSERT is refused by the unique
                // index and the transaction rolls back, so the user keeps their address.
                const takenRaw = yield* Effect.flip(
                  store.replace(replaced, userEmail("user-ada", "grace@example.com")),
                );
                const taken = yield* Effect.flip(
                  Auth.Identifier.replaceIdentifier(
                    store,
                    replaced,
                    userEmail("user-ada", "grace@example.com"),
                  ),
                );
                // `from` is no longer held: null, and nothing is written.
                const stale = yield* store.replace(
                  ada,
                  userEmail("user-ada", "ada-other@example.com"),
                );
                const staleTyped = yield* Effect.flip(
                  Auth.Identifier.replaceIdentifier(
                    store,
                    ada,
                    userEmail("user-ada", "ada-other@example.com"),
                  ),
                );
                // Another user's replacement, or one reusing `from`'s id, is refused outright.
                const wrongUser = yield* Effect.flip(
                  store.replace(replaced, userEmail("user-grace", "x@example.com")),
                );
                const sameId = yield* Effect.flip(
                  store.replace(replaced, {
                    ...userEmail("user-ada", "y@example.com"),
                    id: replaced.id,
                  }),
                );

                return {
                  replaced,
                  afterReplace,
                  takenRaw,
                  taken,
                  stale,
                  staleTyped,
                  wrongUser,
                  sameId,
                  listed: yield* store.listByUser("user-ada"),
                  grace: yield* store.getByValue("email", "grace@example.com"),
                  other: yield* store.getByValue("email", "ada-other@example.com"),
                };
              }),
            ),
          );
          expect(result.replaced.value).toBe("ada-new@example.com");
          expect(Option.isNone(result.afterReplace.old)).toBe(true);
          expect(result.afterReplace.listed.map((item) => [item.value, item.verified])).toEqual([
            ["ada-new@example.com", true],
          ]);
          expect(result.takenRaw._tag).toBe("AuthError");
          expect(result.taken._tag).toBe("IdentifierTakenError");
          expect(Option.isNone(result.stale)).toBe(true);
          expect(result.staleTyped._tag).toBe("IdentifierNotFoundError");
          expect(result.wrongUser._tag).toBe("AuthError");
          expect(result.sameId._tag).toBe("AuthError");
          expect(result.sameId.message).toContain("with its own id");
          expect(result.listed.map((item) => item.value)).toEqual(["ada-new@example.com"]);
          expect(Option.getOrUndefined(result.grace)?.userId).toBe("user-grace");
          expect(Option.isNone(result.other)).toBe(true);
        }),
    );

    it.effect(
      "IdentifierStore.replace releases `from` with a compare-and-swap: of two replaces of one `from`, the second resolves to null",
      () =>
        Effect.gen(function* () {
          // The second replace runs after the first has committed, which is what a
          // concurrent second sees on PostgreSQL once the first's row lock is
          // released: its INSERT lands, its guarded DELETE matches nothing, and the
          // claim is taken back.
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.Identifier.IdentifierStore;
                const ada = yield* store.create(email("ada@example.com"));
                const foundFirst = yield* store.replace(ada, email("ada-a@example.com"));
                assert(Option.isSome(foundFirst), "the first replace succeeds");
                const first = foundFirst.value;
                const second = yield* store.replace(ada, email("ada-b@example.com"));
                // A double submit of the same change: the second claim is refused by
                // the unique index (this user already holds the value), and
                // replaceIdentifier reports that `from` is gone.
                const again = yield* Effect.flip(
                  Auth.Identifier.replaceIdentifier(store, ada, email("ada-a@example.com")),
                );
                // The guard is the whole record, not just the id: the held row with a
                // value it no longer has is not released.
                const staleValue = yield* store.replace(
                  { ...first, value: "ada@example.com" },
                  email("ada-c@example.com"),
                );

                return {
                  first,
                  second,
                  again,
                  staleValue,
                  listed: yield* store.listByUser("user-ada"),
                  b: yield* store.getByValue("email", "ada-b@example.com"),
                };
              }),
            ),
          );
          expect(result.first.value).toBe("ada-a@example.com");
          expect(Option.isNone(result.second)).toBe(true);
          expect(result.again._tag).toBe("IdentifierNotFoundError");
          expect(Option.isNone(result.staleValue)).toBe(true);
          expect(result.listed.map((item) => item.value)).toEqual(["ada-a@example.com"]);
          expect(Option.isNone(result.b)).toBe(true);
        }),
    );

    it.effect(
      "ApiKeyStore roundtrips full records incl. permissions/metadata/refill/rateLimit",
      () =>
        Effect.gen(function* () {
          const now = yield* DateTime.now;
          const apiKey: Auth.ApiKey.ApiKey = {
            id: "key-1",
            name: "CI deploy key",
            prefix: "ak_",
            start: "abcdef",
            keyHash: "hash-1",
            userId: "user-1",
            enabled: true,
            expiresAt: DateTime.add(now, { milliseconds: 3_600_000 }),
            permissions: { posts: ["read", "write"] },
            metadata: { plan: "pro" },
            remaining: 10,
            refillAmount: 5,
            refillInterval: 60_000,
            refillMax: 10,
            lastRefillAt: now,
            rateLimit: { maxRequests: 100, windowMs: 60_000 },
            createdAt: now,
            updatedAt: now,
          };
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.ApiKey.ApiKeyStore;
                yield* store.create(apiKey);
                yield* store.create({ ...apiKey, id: "key-2", keyHash: "hash-2" });
                yield* store.create({
                  ...apiKey,
                  id: "key-3",
                  userId: "user-2",
                  keyHash: "hash-3",
                });
                const loaded = yield* store.get("key-1");
                const byHash = yield* store.getByHash("hash-1");
                const missingHash = yield* store.getByHash("no-such-hash");
                const updated = yield* store.update("key-1", {
                  enabled: false,
                  remaining: 9,
                  updatedAt: DateTime.add(now, { milliseconds: 1000 }),
                });
                const afterUpdate = yield* store.get("key-1");
                const byUser = yield* store.listByUserId("user-1");
                yield* store.delete("key-2");
                const deleted = yield* store.get("key-2");

                return { loaded, byHash, missingHash, updated, afterUpdate, byUser, deleted };
              }),
            ),
          );
          expect(Option.getOrUndefined(result.loaded)?.name).toBe("CI deploy key");
          expect(Option.getOrUndefined(result.loaded)?.permissions).toEqual({
            posts: ["read", "write"],
          });
          expect(Option.getOrUndefined(result.loaded)?.metadata).toEqual({ plan: "pro" });
          expect(Option.getOrUndefined(result.loaded)?.rateLimit).toEqual({
            maxRequests: 100,
            windowMs: 60_000,
          });
          expect(Option.getOrUndefined(result.loaded)?.refillAmount).toBe(5);
          expect(Option.getOrUndefined(result.byHash)?.id).toBe("key-1");
          expect(Option.isNone(result.missingHash)).toBe(true);
          expect(Option.getOrUndefined(result.updated)?.enabled).toBe(false);
          expect(Option.getOrUndefined(result.afterUpdate)?.enabled).toBe(false);
          expect(Option.getOrUndefined(result.afterUpdate)?.remaining).toBe(9);
          expect(Option.getOrUndefined(result.afterUpdate)?.updatedAt).toEqual(
            DateTime.add(now, { milliseconds: 1000 }),
          );
          expect(result.byUser).toHaveLength(2);
          expect(Option.isNone(result.deleted)).toBe(true);
        }),
    );

    it.effect(
      "ApiKeyStore treats minimal records (no permissions/metadata/refill/rateLimit) as absent, not null",
      () =>
        Effect.gen(function* () {
          const now = yield* DateTime.now;
          const minimal: Auth.ApiKey.ApiKey = {
            id: "key-min",
            start: "ghijkl",
            keyHash: "hash-min",
            userId: "user-1",
            enabled: true,
            metadata: {},
            createdAt: now,
            updatedAt: now,
          };
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.ApiKey.ApiKeyStore;
                yield* store.create(minimal);
                return yield* store.get("key-min");
              }),
            ),
          );
          expect(Option.getOrUndefined(result)?.name).toBeUndefined();
          expect(Option.getOrUndefined(result)?.prefix).toBeUndefined();
          expect(Option.getOrUndefined(result)?.expiresAt).toBeUndefined();
          expect(Option.getOrUndefined(result)?.permissions).toBeUndefined();
          expect(Option.getOrUndefined(result)?.metadata).toEqual({});
          expect(Option.getOrUndefined(result)?.remaining).toBeUndefined();
          expect(Option.getOrUndefined(result)?.rateLimit).toBeUndefined();
        }),
    );

    it.effect("ApiKeyStore surfaces malformed JSON permissions as AuthError not defect", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              const now = yield* Clock.currentTimeMillis;
              yield* sql`INSERT INTO auth_api_keys (id, name, prefix, start, key_hash, user_id, enabled, expires_at, last_used_at, permissions, metadata, remaining, refill_amount, refill_interval, refill_max, last_refill_at, rate_limit_max_requests, rate_limit_window_ms, created_at, updated_at)
            VALUES (${"key-corrupt"}, ${null}, ${null}, ${"abcdef"}, ${"hash-corrupt"}, ${"user-1"}, ${1}, ${null}, ${null}, ${"INVALID_JSON"}, ${"{}"}, ${null}, ${null}, ${null}, ${null}, ${null}, ${null}, ${null}, ${now}, ${now})`;
              const store = yield* Auth.ApiKey.ApiKeyStore;
              return yield* Effect.flip(store.get("key-corrupt"));
            }),
          ),
        );
        expect(result._tag).toBe("AuthError");
        expect(result.cause).toBeDefined();
      }),
    );

    it.effect(
      "AdminUserStore lists/paginates/searches users by earliest email and manages passwords",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.Admin.AdminUserStore;
                const emailPassword = yield* Auth.Email.EmailPasswordStore;
                const alice = yield* makeUser("alice@example.com");
                const bob = yield* makeUser("bob@example.com");
                const { user: created } = yield* store.createUser({
                  name: "Carol",
                  attributes: { role: "admin" },
                });

                const all = yield* store.listUsers({});
                const page = yield* store.listUsers({ limit: 2, offset: 1 });
                const searched = yield* store.listUsers({ searchEmail: "example.com" });
                const searchedNarrow = yield* store.listUsers({ searchEmail: "alice" });

                yield* store.setPasswordHash(created.id, "admin-hash");
                const hash = yield* emailPassword.getPasswordHash(created.id);

                return { alice, bob, created, all, page, searched, searchedNarrow, hash };
              }),
            ),
          );
          expect(result.all.total).toBe(3);
          // No email identifier sorts first (empty string), so the admin-created
          // user (no identifier claimed) leads the ascending email sort.
          expect(result.all.users[0]?.id).toBe(result.created.id);
          expect(result.all.users.map((user) => user.id)).toEqual([
            result.created.id,
            result.alice.id,
            result.bob.id,
          ]);
          expect(result.page.total).toBe(3);
          expect(result.page.users.map((user) => user.id)).toEqual([
            result.alice.id,
            result.bob.id,
          ]);
          expect(result.searched.total).toBe(2);
          expect(
            Array.sort(
              result.searched.users.map((user) => user.id),
              Order.String,
            ),
          ).toEqual(Array.sort([result.alice.id, result.bob.id], Order.String));
          expect(result.searchedNarrow.total).toBe(1);
          expect(result.searchedNarrow.users[0]?.id).toBe(result.alice.id);
          expect(result.created.name).toBe("Carol");
          expect(result.created.attributes).toEqual({ role: "admin" });
          expect(result.hash).toEqual(Option.some("admin-hash"));
        }),
    );

    it.effect(
      "AdminUserStore.listUsers matches LIKE wildcards literally and pages past an offset",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.Admin.AdminUserStore;
                const underscore = yield* makeUser("a_b@example.com");
                const plain = yield* makeUser("axb@example.com");
                const percent = yield* makeUser("c%d@example.com");

                return {
                  underscore,
                  plain,
                  percent,
                  byUnderscore: yield* store.listUsers({ searchEmail: "a_b" }),
                  byPercent: yield* store.listUsers({ searchEmail: "%" }),
                  upper: yield* store.listUsers({ searchEmail: "AXB@" }),
                  skipped: yield* store.listUsers({ offset: 2 }),
                  empty: yield* store.listUsers({ limit: 0 }),
                };
              }),
            ),
          );
          expect(result.byUnderscore.users.map((user) => user.id)).toEqual([result.underscore.id]);
          expect(result.byUnderscore.total).toBe(1);
          expect(result.byPercent.users.map((user) => user.id)).toEqual([result.percent.id]);
          expect(result.upper.users.map((user) => user.id)).toEqual([result.plain.id]);
          // a_b, axb, c%d in binary order; the offset skips the first two.
          expect(result.skipped.users.map((user) => user.id)).toEqual([result.percent.id]);
          expect(result.skipped.total).toBe(3);
          expect(result.empty).toEqual({ users: [], total: 3 });
        }),
    );

    it.effect("integration: SessionService runs over the aggregate layer", () =>
      Effect.gen(function* () {
        const config: Auth.Types.SessionConfig = {
          sessionExpiresIn: { activePeriod: 60_000, idlePeriod: 30_000 },
        };
        const program = Effect.gen(function* () {
          const user = yield* makeUser("manager@example.com");
          const manager = yield* Auth.SessionService.SessionService;
          const session = yield* manager.createSession(user.id, { ip: "127.0.0.1" });
          const validated = yield* manager.validateSession(session.token);
          yield* manager.invalidateSession(session.token);
          const invalidated = yield* Effect.flip(manager.validateSession(session.token));

          return { user, session, validated, invalidated };
        }).pipe(
          Effect.provide(
            Auth.SessionService.SessionService.layer(config).pipe(
              Layer.provideMerge(Auth.Hooks.Hooks.Default),
            ),
          ),
        );

        const result = yield* Effect.promise(() => run(program));
        expect(result.validated.user.id).toBe(result.user.id);
        expect(result.validated.session.attributes).toEqual({ ip: "127.0.0.1" });
        expect(result.invalidated._tag).toBe("SessionNotFoundError");
      }),
    );

    it.effect("store gets and RBAC reads surface AuthError (not defect) on SQL failure", () =>
      Effect.gen(function* () {
        const brokenConnection: SqlConnection.Connection = {
          execute: () => Effect.fail(simulatedFailure()),
          executeRaw: () => Effect.fail(simulatedFailure()),
          executeStream: () => Stream.fail(simulatedFailure()),
          executeValues: () => Effect.fail(simulatedFailure()),
          executeValuesUnprepared: () => Effect.fail(simulatedFailure()),
          executeUnprepared: () => Effect.fail(simulatedFailure()),
        };
        const brokenClientLayer = Layer.effect(
          SqlClient.SqlClient,
          SqlClient.make({
            acquirer: Effect.succeed(brokenConnection),
            compiler: engine.compiler,
            driver: "broken",
            spanAttributes: [],
          }),
        ).pipe(Layer.provide(Reactivity.layer));

        const result = yield* Effect.gen(function* () {
          const challenges = yield* Auth.MultiFactor.ChallengeStore;
          const credentials = yield* Auth.MultiFactor.CredentialStore;
          const rateLimits = yield* Auth.RateLimit.RateLimitStore;
          const apiKeys = yield* Auth.ApiKey.ApiKeyStore;
          const adminUsers = yield* Auth.Admin.AdminUserStore;
          const e1 = yield* Effect.flip(challenges.get(new Uint8Array([1, 2, 3])));
          const e2 = yield* Effect.flip(credentials.get("cred-id"));
          const e3 = yield* Effect.flip(rateLimits.get("key"));
          const e4 = yield* Effect.flip(apiKeys.get("key-id"));
          const e5 = yield* Effect.flip(adminUsers.listUsers({}));
          const resolver = yield* Sql.makeRbacEntityResolver;
          const e6 = yield* Effect.flip(resolver.resolve([Auth.Entity.ref("User", "user-1")]));
          const e7 = yield* Effect.flip(Sql.readRbacPolicies);

          return { e1, e2, e3, e4, e5, e6, e7 };
        }).pipe(Effect.provide(layer.pipe(Layer.provideMerge(brokenClientLayer))));

        expect(result.e1._tag).toBe("AuthError");
        expect(result.e1.cause).toBeDefined();
        expect(result.e2._tag).toBe("AuthError");
        expect(result.e3._tag).toBe("AuthError");
        expect(result.e4._tag).toBe("AuthError");
        expect(result.e5._tag).toBe("AuthError");
        expect(result.e6._tag).toBe("AuthError");
        expect(result.e7._tag).toBe("AuthError");
      }),
    );

    it.effect("decodeAttributes surfaces malformed JSON attributes as AuthError not defect", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient;
              const now = yield* Clock.currentTimeMillis;
              yield* sql`INSERT INTO auth_users (id, name, image, password_hash, attributes, created_at, updated_at)
            VALUES (${"u-corrupt"}, ${null}, ${null}, ${null}, ${"INVALID_JSON"}, ${now}, ${now})`;
              const store = yield* Auth.User.UserServiceStore;
              return yield* Effect.flip(store.get("u-corrupt"));
            }),
          ),
        );
        expect(result._tag).toBe("AuthError");
        expect(result.cause).toBeDefined();
      }),
    );

    it.effect(
      "AccountLockoutStore registerAttempt is atomic and follows the transition semantics",
      () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                const store = yield* Auth.Plugins.AccountLockoutStore;
                const now = yield* Clock.currentTimeMillis;
                const opts = { maxAttempts: 3, lockoutDurationMs: 60_000, now };

                const before = yield* store.get("lockout:a");
                const first = yield* store.registerAttempt("lockout:a", opts);
                const second = yield* store.registerAttempt("lockout:a", opts);
                const third = yield* store.registerAttempt("lockout:a", opts); // crosses threshold
                const whileLocked = yield* store.registerAttempt("lockout:a", opts); // unchanged
                // Expired lock resets the streak.
                const afterExpiry = yield* store.registerAttempt("lockout:a", {
                  ...opts,
                  now: now + 120_000,
                });
                yield* store.delete("lockout:a");
                const deleted = yield* store.get("lockout:a");

                // Concurrency: 25 parallel attempts, none lost.
                yield* Effect.all(
                  globalThis.Array.from({ length: 25 }, () =>
                    store.registerAttempt("lockout:burst", {
                      maxAttempts: 100,
                      lockoutDurationMs: 60_000,
                      now,
                    }),
                  ),
                  { concurrency: "unbounded" },
                );
                const burst = yield* store.get("lockout:burst");

                return { before, first, second, third, whileLocked, afterExpiry, deleted, burst };
              }),
            ),
          );
          expect(Option.isNone(result.before)).toBe(true);
          expect(result.first).toEqual({ failures: 1 });
          expect(result.second).toEqual({ failures: 2 });
          expect(result.third.failures).toBe(3);
          expect(result.third.lockedUntil).toBeDefined();
          expect(result.whileLocked).toEqual(result.third);
          expect(result.afterExpiry).toEqual({ failures: 1 });
          expect(Option.isNone(result.deleted)).toBe(true);
          expect(Option.getOrUndefined(result.burst)?.failures).toBe(25);
        }),
    );

    it.effect("concurrent rateLimit.increment does not undercount", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const store = yield* Auth.RateLimit.RateLimitStore;
              yield* Effect.all(
                globalThis.Array.from({ length: 20 }, () => store.increment("burst", 60)),
                { concurrency: "unbounded" },
              );
              const entry = yield* store.get("burst");

              return Option.getOrUndefined(entry)?.count;
            }),
          ),
        );
        expect(result).toBe(20);
      }),
    );

    // The core's published conformance suites (`@thomasfosterau/effect-auth/testing`),
    // over the same engine. Every case mints its own ids, so they share the database.
    const encodeAttributes = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));
    const seedUser = (user: Auth.Types.User) =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient;
        yield* sql`INSERT INTO auth_users (id, name, image, password_hash, attributes, created_at, updated_at)
          VALUES (${user.id}, ${user.name ?? null}, ${user.image ?? null}, ${null}, ${encodeAttributes(user.attributes)}, ${DateTime.toEpochMillis(user.createdAt)}, ${DateTime.toEpochMillis(user.updatedAt)})`;
      });
    it.effect(
      "AccountActivityStore keeps the later sign-in and lists idle users by id, the never-signed-in by creation",
      () =>
        Effect.gen(function* () {
          const prefix = `activity-${engine.name}-`;
          const user = (suffix: string, createdAt: number): Auth.Types.User => ({
            id: `${prefix}${suffix}`,
            createdAt: DateTime.makeUnsafe(createdAt),
            updatedAt: DateTime.makeUnsafe(createdAt),
            attributes: {},
          });
          const result = yield* Effect.promise(() =>
            run(
              Effect.gen(function* () {
                yield* Effect.forEach(
                  [user("a", 0), user("b", 0), user("c", 5_000), user("d", 0)],
                  seedUser,
                  { concurrency: 1, discard: true },
                );
                const store = yield* Auth.AccountActivityStore.AccountActivityStore;
                yield* store.recordSignIn(`${prefix}a`, DateTime.makeUnsafe(9_000));
                yield* store.recordSignIn(`${prefix}a`, DateTime.makeUnsafe(1_000));
                yield* store.recordSignIn(`${prefix}b`, DateTime.makeUnsafe(2_000));
                const last = yield* store.lastSignIn(`${prefix}a`);
                const mine = (accounts: ReadonlyArray<Auth.AccountActivityStore.IdleAccount>) =>
                  accounts
                    .filter((account) => account.userId.startsWith(prefix))
                    .map((account) => [
                      account.userId.slice(prefix.length),
                      Option.map(account.lastSignInAt, (date) => DateTime.toEpochMillis(date)),
                    ]);
                const idle = mine(
                  yield* store.listIdle({
                    before: DateTime.makeUnsafe(3_000),
                    limit: 1_000,
                  }),
                );
                const afterB = mine(
                  yield* store.listIdle({
                    before: DateTime.makeUnsafe(3_000),
                    after: `${prefix}b`,
                    limit: 1_000,
                  }),
                );
                yield* store.deleteByUserId(`${prefix}a`);
                const gone = yield* store.lastSignIn(`${prefix}a`);

                return {
                  last: Option.map(last, (date) => DateTime.toEpochMillis(date)),
                  idle,
                  afterB,
                  gone,
                };
              }),
            ),
          );
          expect(result.last).toEqual(Option.some(9_000));
          expect(result.idle).toEqual([
            ["b", Option.some(2_000)],
            ["d", Option.none()],
          ]);
          expect(result.afterB).toEqual([["d", Option.none()]]);
          expect(Option.isNone(result.gone)).toBe(true);
        }),
    );

    const suites: ReadonlyArray<Testing.ConformanceSuite<SqlError.SqlError, StoreServices>> = [
      Testing.sessionStoreConformance({ seedUser }),
      Testing.userStoreConformance({ seedUser }),
      Testing.userServiceStoreConformance({ seedUser }),
      Testing.accountActivityStoreConformance({ seedUser }),
      Testing.identifierStoreConformance({ seedUser }),
      Testing.apiKeyStoreConformance({ seedUser }),
      Testing.challengeStoreConformance(),
      Testing.emailOtpStoreConformance(),
      // The per-user deletes account deletion calls.
      Testing.oauthAccountStoreConformance({ seedUser }),
      Testing.credentialStoreConformance({ seedUser }),
      Testing.multiFactorStoreConformance({ seedUser }),
      Testing.emailVerificationStoreConformance({ seedUser }),
      Testing.passwordResetStoreConformance({ seedUser }),
      // The single-use consumes.
      Testing.magicLinkStoreConformance(),
      Testing.pendingMultiFactorStoreConformance({ seedUser }),
      // Organizations and domain claims, the tables row-level security reads.
      Testing.organizationStoreConformance({ seedUser }),
      Testing.organizationDomainStoreConformance(),
      Testing.dualAuthorizationStoreConformance(),
      Testing.tokenBucketStoreConformance(),
      Testing.auditStoreConformance(),
    ];
    Array.forEach(suites, (suite) => {
      describe(`${suite.contract} conformance`, () => {
        Array.forEach(suite.cases, (testCase) => {
          it(testCase.name, () => expect(run(testCase.run)).resolves.toBeUndefined());
        });
      });
    });
  });
};

storeContract(sqlite);
storeContract(postgres);
storeContract(postgresBigint);
storeContract(postgresString);

const email = (value: string) =>
  Auth.Identifier.makeIdentifier({
    userId: "user-ada",
    type: "email",
    value,
    verified: true,
    now: DateTime.nowUnsafe(),
  });

const replaceUnder = (trigger: string) =>
  Effect.gen(function* () {
    yield* migrate;
    const sql = yield* SqlClient.SqlClient;
    const store = yield* Auth.Identifier.IdentifierStore;
    const ada = yield* store.create(email("ada@example.com"));
    yield* sql.unsafe(trigger);
    const outcome = yield* Effect.result(store.replace(ada, email("ada-new@example.com")));
    const rows = yield* sql<{
      readonly value: string;
    }>`SELECT value FROM auth_identifiers WHERE user_id = ${"user-ada"} ORDER BY value`;

    return { outcome, values: rows.map((row) => row.value) };
  }).pipe(Effect.provide(layer.pipe(Layer.provideMerge(sqlClientLayer()))));

// ---------------------------------------------------------------------------
// IdentifierStore.replace inside its transaction (SQLite)
//
// A trigger makes one of replace's statements fail, so these cases show what
// the transaction and the statement order guarantee rather than what a
// well-behaved database happens to allow.
// ---------------------------------------------------------------------------

describe("@thomasfosterau/effect-auth/sql IdentifierStore.replace on SQLite: transaction and order", () => {
  it.effect("a failed release rolls the claim back: only the old row remains", () =>
    Effect.gen(function* () {
      const result = yield* replaceUnder(`
      CREATE TRIGGER refuse_release BEFORE DELETE ON auth_identifiers
      BEGIN SELECT RAISE(ABORT, 'release refused'); END`);
      expect(result.outcome._tag).toBe("Failure");
      expect(result.values).toEqual(["ada@example.com"]);
    }),
  );

  it.effect(
    "claims before it releases: a user is never without an identifier, even mid-transaction",
    () =>
      Effect.gen(function* () {
        // Refuses any DELETE that would leave its user holding no identifier, so a
        // release that ran before the claim would fail.
        const result = yield* replaceUnder(`
      CREATE TRIGGER keep_one BEFORE DELETE ON auth_identifiers
      WHEN NOT EXISTS (
        SELECT 1 FROM auth_identifiers WHERE user_id = OLD.user_id AND id <> OLD.id
      )
      BEGIN SELECT RAISE(ABORT, 'user left without an identifier'); END`);
        expect(result.outcome._tag).toBe("Success");
        expect(result.values).toEqual(["ada-new@example.com"]);
      }),
  );
});

/** A `SqlClient` over a migrated in-memory SQLite that records each statement's text. */
const recordingSqliteClient = (sent: Array<string>): Layer.Layer<SqlClient.SqlClient> =>
  Layer.effect(
    SqlClient.SqlClient,
    Effect.gen(function* () {
      const db = new Database(":memory:");
      Array.forEach(schemaStatements, (statement) => db.exec(statement));
      const connection = makeConnection(db);
      const recorded: SqlConnection.Connection = {
        ...connection,
        execute: (sqlText, params, transformRows) => {
          sent.push(sqlText);
          return connection.execute(sqlText, params, transformRows);
        },
      };
      return yield* SqlClient.make({
        acquirer: Effect.succeed(recorded),
        compiler: Statement.makeCompilerSqlite(),
        driver: "better-sqlite3",
        spanAttributes: [],
      });
    }),
  ).pipe(Layer.provide(Reactivity.layer));

describe("purgeExpiredWith's capped DELETE", () => {
  it.effect(
    "rechecks expiry outside the subquery, so a row refreshed after the subquery picked it survives",
    () =>
      Effect.gen(function* () {
        // A concurrent refresh between the subquery's pick and the DELETE's row
        // lock cannot be staged deterministically on one connection, so this pins
        // the statement text: under PostgreSQL READ COMMITTED the DELETE rechecks
        // only its own WHERE, which must therefore carry the expiry predicate.
        const sent: Array<string> = [];
        yield* Sql.purgeExpiredWith({ limit: 10 }).pipe(
          Effect.provide(recordingSqliteClient(sent)),
        );
        const deletes = sent.filter((statement) => statement.startsWith("DELETE"));
        expect(deletes).toContain(
          "DELETE FROM auth_magic_links WHERE (expires_at < ?) AND (token) IN (SELECT token FROM auth_magic_links WHERE expires_at < ? LIMIT ?) RETURNING token",
        );
        expect(deletes).toContain(
          "DELETE FROM auth_email_otps WHERE (expires_at < ?) AND (email, purpose) IN (SELECT email, purpose FROM auth_email_otps WHERE expires_at < ? LIMIT ?) RETURNING email, purpose",
        );
        expect(deletes).toContain(
          "DELETE FROM auth_rate_limits WHERE (reset_at <= ? AND (blocked_until IS NULL OR blocked_until <= ?)) AND (key) IN (SELECT key FROM auth_rate_limits WHERE reset_at <= ? AND (blocked_until IS NULL OR blocked_until <= ?) LIMIT ?) RETURNING key",
        );
        // Every table's capped DELETE has the same shape: the predicate outside
        // the subquery is the one inside it.
        const capped =
          /^DELETE FROM (\w+) WHERE \(([\s\S]+)\) AND \(([\w, ]+)\) IN \(SELECT \3 FROM \1 WHERE ([\s\S]+) LIMIT \?\) RETURNING \3$/;
        expect(deletes.length).toBe(15);
        const kinds = Array.map(deletes, (statement) => {
          const match = capped.exec(statement);
          return match !== null && match[2] === match[4] ? "capped" : statement;
        });
        expect(kinds).toEqual(Array.map(deletes, () => "capped"));
      }),
  );
});
