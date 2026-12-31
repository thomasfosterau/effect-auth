/**
 * `effect/sql` implementations of the store contracts, for SQLite (D1 included)
 * and PostgreSQL: a `make*Store` and `*StoreLayer` per store, and {@link layer}
 * for all of them over a `SqlClient`. MySQL is not supported; use
 * `@thomasfosterau/effect-auth-drizzle` there.
 */

import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { SecureRandom } from "effect/crypto";
import { SqlClient, SqlError, Statement } from "effect/sql";
import * as Auth from "../index.ts";
import { decodeBigintColumns } from "./Int8.ts";
import { definedKeys } from "../DefinedKeys.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";

// ---------------------------------------------------------------------------
// Codecs
// ---------------------------------------------------------------------------

const toBase64 = Schema.encodeSync(Schema.Uint8ArrayFromBase64);
/** Decodes a column this module wrote with {@link toBase64}; throws on a corrupt value. */
const fromBase64 = Schema.decodeSync(Schema.Uint8ArrayFromBase64);

const AttributesJson = Schema.fromJsonString(Auth.Types.Attributes);
const StringListJson = Schema.fromJsonString(Schema.Array(Schema.String));
const PermissionsJson = Schema.fromJsonString(
  Schema.Record(Schema.String, Schema.Array(Schema.String)),
);

const encodeAttributes = Schema.encodeSync(AttributesJson);
const decodeAttributesJson = Schema.decodeSync(AttributesJson);
const encodeStringList = Schema.encodeSync(StringListJson);
const decodeStringList = Schema.decodeSync(StringListJson);
const encodePermissions = Schema.encodeSync(PermissionsJson);
const decodePermissions = Schema.decodeSync(PermissionsJson);

const decodeAttributes = (
  text: string | null,
  label: string,
): Effect.Effect<Auth.Types.Attributes, Auth.Errors.AuthError> =>
  Effect.try({
    try: () => (text == null ? {} : decodeAttributesJson(text)),
    catch: (cause) =>
      new Auth.Errors.AuthError({ message: `${label}: attributes JSON parse failed`, cause }),
  });

const dateToMs = DateTime.toEpochMillis;
const decodeMillis = Schema.decodeUnknownEffect(Schema.DateTimeUtcFromMillis);

/**
 * A stored epoch-millis column back to an instant, decoded with
 * `Schema.DateTimeUtcFromMillis`: a value outside the `Date` range fails as an
 * `AuthError` instead of throwing.
 */
const msToDate = (ms: number, label: string): Effect.Effect<DateTime.Utc, Auth.Errors.AuthError> =>
  decodeMillis(ms).pipe(
    Effect.mapError(
      (cause) =>
        new Auth.Errors.AuthError({ message: `${label}: stored instant did not decode`, cause }),
    ),
  );

/** A stored enumeration column back to its literal; anything else fails as an `AuthError`. */
const decodeColumn =
  <A>(schema: Schema.Decoder<A>) =>
  (value: string, label: string): Effect.Effect<A, Auth.Errors.AuthError> =>
    Schema.decodeEffect(schema)(value).pipe(
      Effect.mapError(
        (cause) =>
          new Auth.Errors.AuthError({ message: `${label}: stored value did not decode`, cause }),
      ),
    );

const decodeIdentifierType = decodeColumn(Auth.Identifier.Identifier.fields.type);
const decodeEmailOtpPurpose = decodeColumn<Auth.Email.EmailOtpPurpose>(
  Schema.Literals(["sign-in", "email-verification", "forget-password"]),
);

/**
 * Map a `SqlError` (or any defect from the driver) to the `AuthError` the
 * store interfaces expose, preserving the underlying cause.
 */
const toAuthError =
  (label: string) =>
  (cause: unknown): Auth.Errors.AuthError =>
    new Auth.Errors.AuthError({ message: `sql ${label} failed`, cause });

const asVoid = <A, E>(label: string, statement: Effect.Effect<A, E>) =>
  statement.pipe(Effect.asVoid, Effect.mapError(toAuthError(label)));

/**
 * Every row a store reads, with its `BIGINT` columns read as numbers whatever
 * the driver returns for an `int8` (a `bigint` from `@effect/sql-pg`, a string
 * from node-postgres). A value that is not a safe integer fails as an
 * `AuthError`.
 */
const allRows = <A extends object>(
  label: string,
  statement: Effect.Effect<ReadonlyArray<A>, SqlError.SqlError>,
): Effect.Effect<ReadonlyArray<A>, Auth.Errors.AuthError> =>
  statement.pipe(
    Effect.mapError(toAuthError(label)),
    Effect.flatMap((rows) =>
      Effect.forEach(rows, (row) => decodeBigintColumns(row, label), { concurrency: 1 }),
    ),
  );

const firstRow = <A extends object>(
  label: string,
  statement: Effect.Effect<ReadonlyArray<A>, SqlError.SqlError>,
) => allRows(label, statement).pipe(Effect.map(Array.head));

/** Decode a row read with {@link firstRow}, keeping a miss a miss. */
const decodeRow =
  <A, B, E>(decode: (row: A) => Effect.Effect<B, E>) =>
  (row: Option.Option<A>): Effect.Effect<Option.Option<B>, E> =>
    Effect.transposeOption(Option.map(row, decode));

/**
 * Wraps an effect in a SQL transaction, mapping any transaction-level SQL
 * errors (BEGIN/COMMIT failures) to `AuthError`.
 */
const makeTx =
  (sql: SqlClient.SqlClient) =>
  <A>(
    label: string,
    effect: Effect.Effect<A, Auth.Errors.AuthError>,
  ): Effect.Effect<A, Auth.Errors.AuthError> =>
    sql
      .withTransaction(effect)
      .pipe(
        Effect.mapError((error): Auth.Errors.AuthError =>
          error instanceof Auth.Errors.AuthError
            ? error
            : new Auth.Errors.AuthError({ message: `sql ${label} failed`, cause: error }),
        ),
      );

// ---------------------------------------------------------------------------
// Shared user row (auth_users backs UserStore, UserServiceStore,
// EmailPasswordStore, PasswordResetUserStore, OAuthUserStore,
// MagicLinkUserStore and EmailOtpUserStore)
// ---------------------------------------------------------------------------

interface UserRow {
  readonly id: string;
  readonly name: string | null;
  readonly image: string | null;
  readonly password_hash: string | null;
  readonly attributes: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

const rowToUser = (
  row: Omit<UserRow, "password_hash">,
  label: string,
): Effect.Effect<Auth.Types.User, Auth.Errors.AuthError> =>
  Effect.all(
    {
      attributes: decodeAttributes(row.attributes, label),
      createdAt: msToDate(row.created_at, label),
      updatedAt: msToDate(row.updated_at, label),
    },
    { concurrency: 1 },
  ).pipe(
    Effect.map(({ attributes, createdAt, updatedAt }) => ({
      id: row.id,
      createdAt,
      updatedAt,
      attributes,
      ...definedKeys({ name: row.name ?? undefined, image: row.image ?? undefined }),
    })),
  );

/** Every `auth_users` column {@link rowToUser} reads: all but `password_hash`. */
const USER_PROFILE_COLUMNS = "id, name, image, attributes, created_at, updated_at";

/** User-facing helpers shared by every store that reads/creates users. */
const userQueries = (
  sql: SqlClient.SqlClient,
  random: typeof SecureRandom.SecureRandom.Service,
) => {
  const getById = (userId: string, label: string) =>
    firstRow(label, sql<UserRow>`SELECT * FROM auth_users WHERE id = ${userId}`);

  // Never the password hash: a profile read has no use for it.
  const findById = (userId: string, label: string) =>
    firstRow(
      label,
      sql<
        Omit<UserRow, "password_hash">
      >`SELECT ${sql.literal(USER_PROFILE_COLUMNS)} FROM auth_users WHERE id = ${userId}`,
    ).pipe(Effect.flatMap(decodeRow((result) => rowToUser(result, label))));

  const requireById = (userId: string, label: string) =>
    getById(userId, label).pipe(
      Effect.flatMap(
        Option.match({
          onNone: (): Effect.Effect<
            Auth.Types.User,
            Auth.Errors.AuthError | Auth.Errors.UserNotFoundError
          > =>
            Effect.fail(new Auth.Errors.UserNotFoundError({ message: "User not found", userId })),
          onSome: (row) => rowToUser(row, label),
        }),
      ),
    );

  const insert = (user: Auth.Types.User, label: string) =>
    asVoid(
      label,
      sql`INSERT INTO auth_users (id, name, image, password_hash, attributes, created_at, updated_at)
          VALUES (${user.id}, ${user.name ?? null}, ${user.image ?? null}, ${null}, ${encodeAttributes(user.attributes)}, ${dateToMs(user.createdAt)}, ${dateToMs(user.updatedAt)})`,
    );

  const create = (
    input: {
      readonly name?: string;
      readonly image?: string;
      readonly attributes?: Auth.Types.Attributes;
    },
    label: string,
  ): Effect.Effect<Auth.UserStore.CreateUserResult, Auth.Errors.AuthError> =>
    Effect.gen(function* () {
      const now = yield* DateTime.now;
      const user: Auth.Types.User = {
        id: yield* random.uuidV4(),
        createdAt: now,
        updatedAt: now,
        attributes: input.attributes ?? {},
        ...definedKeys({ name: input.name, image: input.image }),
      };
      // A plain INSERT with a fresh id: every success is a new user.
      yield* insert(user, label);

      return { user, created: true };
    });

  const setPasswordHash = (userId: string, hash: string, label: string) =>
    asVoid(label, sql`UPDATE auth_users SET password_hash = ${hash} WHERE id = ${userId}`);

  const clearPasswordHash = (userId: string, label: string) =>
    asVoid(label, sql`UPDATE auth_users SET password_hash = NULL WHERE id = ${userId}`);

  const hasPassword = (userId: string, label: string) =>
    getById(userId, label).pipe(Effect.map(Option.exists((row) => row.password_hash != null)));

  return {
    getById,
    findById,
    requireById,
    create,
    setPasswordHash,
    clearPasswordHash,
    hasPassword,
  };
};

/**
 * Builds a store over `userQueries`, drawing new user ids from the
 * `SecureRandom` in context where the store is built, else Web Crypto.
 */
const withUserQueries = <A>(
  build: (users: ReturnType<typeof userQueries>, sql: SqlClient.SqlClient) => A,
): Effect.Effect<A, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const random = Option.getOrElse(
      yield* Effect.serviceOption(SecureRandom.SecureRandom),
      () => PlatformCrypto.instance,
    );

    return build(userQueries(sql, random), sql);
  });

// ---------------------------------------------------------------------------
// SessionStore + UserStore
// ---------------------------------------------------------------------------

interface SessionRow {
  readonly id: string;
  readonly user_id: string;
  readonly expires_at: number;
  readonly created_at: number;
  readonly last_activity_at: number;
  readonly attributes: string | null;
}

const rowToSession = (
  row: SessionRow,
  label: string,
): Effect.Effect<Auth.Types.Session, Auth.Errors.AuthError> =>
  Effect.all(
    {
      attributes: decodeAttributes(row.attributes, label),
      expiresAt: msToDate(row.expires_at, label),
      createdAt: msToDate(row.created_at, label),
      lastActivityAt: msToDate(row.last_activity_at, label),
    },
    { concurrency: 1 },
  ).pipe(
    Effect.map(({ attributes, expiresAt, createdAt, lastActivityAt }) => ({
      id: row.id,
      userId: row.user_id,
      expiresAt,
      createdAt,
      lastActivityAt,
      attributes,
    })),
  );

/** A session row joined with its user's profile columns, the user's under `user_`. */
interface SessionUserRow extends SessionRow {
  readonly user_name: string | null;
  readonly user_image: string | null;
  readonly user_attributes: string | null;
  readonly user_created_at: number | null;
  readonly user_updated_at: number | null;
  /** The joined user's id: `null` when no user has the session's `user_id`. */
  readonly joined_user_id: string | null;
}

const joinedRowToSessionWithUser = (
  row: SessionUserRow,
  label: string,
): Effect.Effect<Auth.SessionStore.SessionWithUser, Auth.Errors.AuthError> =>
  Effect.gen(function* () {
    const sessionRow = yield* decodeBigintColumns<SessionRow>(
      {
        id: row.id,
        user_id: row.user_id,
        expires_at: row.expires_at,
        created_at: row.created_at,
        last_activity_at: row.last_activity_at,
        attributes: row.attributes,
      },
      label,
    );
    const session = yield* rowToSession(sessionRow, label);
    if (
      row.joined_user_id === null ||
      row.user_created_at === null ||
      row.user_updated_at === null
    ) {
      return { session, user: Option.none() };
    }
    // Under the table's own column names, so the timestamps decode as `BIGINT`s.
    const userRow = yield* decodeBigintColumns<Omit<UserRow, "password_hash">>(
      {
        id: row.joined_user_id,
        name: row.user_name,
        image: row.user_image,
        attributes: row.user_attributes,
        created_at: row.user_created_at,
        updated_at: row.user_updated_at,
      },
      label,
    );

    return { session, user: Option.some(yield* rowToUser(userRow, label)) };
  });

/**
 * `Auth.SessionStore.SessionUserReader` over `auth_sessions` joined with
 * `auth_users`: one statement per session validation instead of two. Never
 * part of {@link layer}; provide {@link SessionUserReaderLayer} only where
 * `UserStore` reads `auth_users` too.
 *
 * @since 0.16.0
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeSessionUserReader: Effect.Effect<
  typeof Auth.SessionStore.SessionUserReader.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => ({
  get: (sessionId) =>
    sql<SessionUserRow>`SELECT s.id, s.user_id, s.expires_at, s.created_at, s.last_activity_at, s.attributes,
        u.name AS user_name, u.image AS user_image, u.attributes AS user_attributes,
        u.created_at AS user_created_at, u.updated_at AS user_updated_at, u.id AS joined_user_id
      FROM auth_sessions s LEFT JOIN auth_users u ON u.id = s.user_id
      WHERE s.id = ${sessionId}`.pipe(
      Effect.mapError(toAuthError("sessionUser.get")),
      Effect.map(Array.head),
      Effect.flatMap(decodeRow((row) => joinedRowToSessionWithUser(row, "sessionUser.get"))),
    ),
}));

/** How many times a write to an attribute bag re-reads a row another writer changed under it. */
const ATTRIBUTE_WRITE_ATTEMPTS = 16;

/**
 * `Auth.SessionStore.SessionStore` over the `auth_sessions` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeSessionStore: Effect.Effect<
  typeof Auth.SessionStore.SessionStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const tx = makeTx(sql);
  const insert = (label: string, session: Auth.Types.Session) =>
    asVoid(
      label,
      sql`INSERT INTO auth_sessions (id, user_id, expires_at, created_at, last_activity_at, attributes)
          VALUES (${session.id}, ${session.userId}, ${dateToMs(session.expiresAt)}, ${dateToMs(session.createdAt)}, ${dateToMs(session.lastActivityAt)}, ${encodeAttributes(session.attributes)})`,
    );
  const listByUserId = (label: string, userId: string) =>
    allRows(label, sql<SessionRow>`SELECT * FROM auth_sessions WHERE user_id = ${userId}`).pipe(
      Effect.flatMap((rows) =>
        Effect.forEach(rows, (row) => rowToSession(row, label), { concurrency: 1 }),
      ),
    );
  // A compare-and-set on the bag's stored text, like `userService.updateAttributes`.
  const setAttributes = (
    sessionId: string,
    update: Auth.SessionStore.SessionAttributesUpdate,
    attempt: number,
  ): Effect.Effect<Option.Option<Auth.Types.Session>, Auth.Errors.AuthError> =>
    Effect.gen(function* () {
      const label = "session.setAttributes";
      const read = yield* firstRow(
        label,
        sql<SessionRow>`SELECT * FROM auth_sessions WHERE id = ${sessionId}`,
      );
      if (Option.isNone(read)) return Option.none();
      const current = yield* rowToSession(read.value, label);
      const next = Auth.SessionStore.applySessionAttributes(current, update);
      if (Option.isNone(next)) return Option.none();
      const written = yield* firstRow(
        label,
        sql<SessionRow>`UPDATE auth_sessions SET attributes = ${encodeAttributes(next.value.attributes)} WHERE id = ${sessionId} AND COALESCE(attributes, '') = ${read.value.attributes ?? ""} RETURNING *`,
      );
      if (Option.isSome(written)) return Option.some(yield* rowToSession(written.value, label));
      if (attempt >= ATTRIBUTE_WRITE_ATTEMPTS) {
        return yield* new Auth.Errors.AuthError({
          message: `${label} failed: the session's attributes changed under ${attempt} attempts`,
        });
      }
      return yield* setAttributes(sessionId, update, attempt + 1);
    });
  return {
    create: (session) => insert("session.create", session).pipe(Effect.as(session)),
    // The no-op write on the user's row comes first: on PostgreSQL it takes
    // the row's lock and on SQLite the database's write lock, so a second
    // sign-in for the user waits here and then reads the first one's session.
    // A user held in another store takes no lock. D1's batches are not
    // atomic across the read, so the D1 package leaves this method out.
    createWithinLimit: (session, limit) =>
      tx(
        "session.createWithinLimit",
        Effect.gen(function* () {
          yield* asVoid(
            "session.createWithinLimit.lock",
            sql`UPDATE auth_users SET updated_at = updated_at WHERE id = ${session.userId}`,
          );
          const held = yield* listByUserId("session.createWithinLimit.list", session.userId);
          const outcome = Auth.SessionStore.planSessionLimit(held, limit);
          if (Option.isSome(outcome)) {
            yield* Effect.forEach(
              outcome.value,
              (evicted) =>
                asVoid(
                  "session.createWithinLimit.evict",
                  sql`DELETE FROM auth_sessions WHERE id = ${evicted.id}`,
                ),
              { concurrency: 1, discard: true },
            );
            yield* insert("session.createWithinLimit.insert", session);
          }

          return outcome;
        }),
      ),
    get: (sessionId) =>
      firstRow(
        "session.get",
        sql<SessionRow>`SELECT * FROM auth_sessions WHERE id = ${sessionId}`,
      ).pipe(Effect.flatMap(decodeRow((sessionRow) => rowToSession(sessionRow, "session.get")))),
    update: (session) =>
      asVoid(
        "session.update",
        sql`UPDATE auth_sessions SET expires_at = ${dateToMs(session.expiresAt)}, last_activity_at = ${dateToMs(session.lastActivityAt)}, attributes = ${encodeAttributes(session.attributes)} WHERE id = ${session.id}`,
      ).pipe(Effect.as(session)),
    setAttributes: (sessionId, update) => setAttributes(sessionId, update, 1),
    touch: (sessionId, touch) =>
      firstRow(
        "session.touch",
        sql<SessionRow>`UPDATE auth_sessions SET expires_at = ${dateToMs(touch.expiresAt)}, last_activity_at = ${dateToMs(touch.lastActivityAt)}
            WHERE id = ${sessionId} AND expires_at >= ${dateToMs(touch.lastActivityAt)}
            RETURNING *`,
      ).pipe(Effect.flatMap(decodeRow((sessionRow) => rowToSession(sessionRow, "session.touch")))),
    delete: (sessionId) =>
      asVoid("session.delete", sql`DELETE FROM auth_sessions WHERE id = ${sessionId}`),
    deleteByUserId: (userId) =>
      asVoid("session.deleteByUserId", sql`DELETE FROM auth_sessions WHERE user_id = ${userId}`),
    listByUserId: (userId) => listByUserId("session.listByUserId", userId),
  } satisfies typeof Auth.SessionStore.SessionStore.Service;
});

interface IdleAccountRow {
  readonly user_id: string;
  readonly last_sign_in_at: number | null;
}

/**
 * `Auth.AccountActivityStore.AccountActivityStore` over the
 * `auth_account_activity` table, read beside `auth_users`; requires
 * `SqlClient`. `recordSignIn` is one upsert that keeps the later instant.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeAccountActivityStore: Effect.Effect<
  typeof Auth.AccountActivityStore.AccountActivityStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => ({
  recordSignIn: (userId, at) =>
    asVoid(
      "accountActivity.recordSignIn",
      sql`INSERT INTO auth_account_activity (user_id, last_sign_in_at) VALUES (${userId}, ${dateToMs(at)})
          ON CONFLICT (user_id) DO UPDATE SET last_sign_in_at = CASE
            WHEN excluded.last_sign_in_at > auth_account_activity.last_sign_in_at
            THEN excluded.last_sign_in_at
            ELSE auth_account_activity.last_sign_in_at END`,
    ),
  lastSignIn: (userId) =>
    firstRow(
      "accountActivity.lastSignIn",
      sql<{
        readonly last_sign_in_at: number;
      }>`SELECT last_sign_in_at FROM auth_account_activity WHERE user_id = ${userId}`,
    ).pipe(
      Effect.flatMap(
        decodeRow((row) => msToDate(row.last_sign_in_at, "accountActivity.lastSignIn")),
      ),
    ),
  listIdle: ({ before, after, limit }) =>
    allRows(
      "accountActivity.listIdle",
      sql<IdleAccountRow>`SELECT u.id AS user_id, a.last_sign_in_at
          FROM auth_users u LEFT JOIN auth_account_activity a ON a.user_id = u.id
          WHERE COALESCE(a.last_sign_in_at, u.created_at) < ${dateToMs(before)}
            AND u.id > ${after ?? ""}
          ORDER BY u.id
          LIMIT ${limit}`,
    ).pipe(
      Effect.flatMap((rows) =>
        Effect.forEach(
          rows,
          (row) =>
            Effect.map(
              Effect.transposeOption(
                Option.map(Option.fromNullishOr(row.last_sign_in_at), (ms) =>
                  msToDate(ms, "accountActivity.listIdle"),
                ),
              ),
              (lastSignInAt) => ({ userId: row.user_id, lastSignInAt }),
            ),
          { concurrency: 1 },
        ),
      ),
    ),
  deleteByUserId: (userId) =>
    asVoid(
      "accountActivity.deleteByUserId",
      sql`DELETE FROM auth_account_activity WHERE user_id = ${userId}`,
    ),
}));

/**
 * `Auth.UserStore.UserStore` over the `auth_users` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeUserStore: Effect.Effect<
  typeof Auth.UserStore.UserStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users) => {
  return {
    get: (userId) => users.findById(userId, "user.get"),
  } satisfies typeof Auth.UserStore.UserStore.Service;
});

// ---------------------------------------------------------------------------
// UserServiceStore
// ---------------------------------------------------------------------------

/**
 * `Auth.User.UserServiceStore` over the `auth_users` table; requires `SqlClient`.
 * `updateProfile` is one `UPDATE … RETURNING` of the named columns;
 * `updateAttributes` merges into the bag as read and writes it only while the
 * stored bag is unchanged, re-reading otherwise.
 * `delete` removes the user's `auth_user_roles` rows with the user row, in
 * one transaction: the roles are this subpath's own data about the user, and
 * no core store owns them.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeUserServiceStore: Effect.Effect<
  typeof Auth.User.UserServiceStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users, sql) => {
  const tx = makeTx(sql);
  // A compare-and-set on the bag's stored text: the merge is computed from
  // the row as read, and written only while the row still holds that text,
  // so a write that landed between the read and this one is re-read and kept.
  const updateAttributes = (
    userId: string,
    update: Auth.User.UserAttributesUpdate,
    attempt: number,
  ): Effect.Effect<Option.Option<Auth.Types.User>, Auth.Errors.AuthError> =>
    Effect.gen(function* () {
      const label = "userService.updateAttributes";
      const read = yield* users.getById(userId, label);
      if (Option.isNone(read)) return Option.none();
      const current = yield* rowToUser(read.value, label);
      const next = Auth.User.applyAttributesUpdate(current, update);
      const written = yield* firstRow(
        label,
        sql<UserRow>`UPDATE auth_users SET attributes = ${encodeAttributes(next.attributes)}, updated_at = ${dateToMs(next.updatedAt)} WHERE id = ${userId} AND COALESCE(attributes, '') = ${read.value.attributes ?? ""} RETURNING *`,
      );
      if (Option.isSome(written)) return Option.some(yield* rowToUser(written.value, label));
      if (attempt >= ATTRIBUTE_WRITE_ATTEMPTS) {
        return yield* new Auth.Errors.AuthError({
          message: `${label} failed: the user's attributes changed under ${attempt} attempts`,
        });
      }
      return yield* updateAttributes(userId, update, attempt + 1);
    });
  return {
    get: (userId) => users.findById(userId, "userService.get"),
    update: (user) =>
      asVoid(
        "userService.update",
        sql`UPDATE auth_users SET name = ${user.name ?? null}, image = ${user.image ?? null}, attributes = ${encodeAttributes(user.attributes)}, updated_at = ${dateToMs(user.updatedAt)} WHERE id = ${user.id}`,
      ).pipe(Effect.as(user)),
    updateProfile: (userId, update) =>
      firstRow(
        "userService.updateProfile",
        sql<UserRow>`UPDATE auth_users SET name = COALESCE(${update.name ?? null}, name), image = COALESCE(${update.image ?? null}, image), updated_at = ${dateToMs(update.updatedAt)} WHERE id = ${userId} RETURNING *`,
      ).pipe(Effect.flatMap(decodeRow((row) => rowToUser(row, "userService.updateProfile")))),
    updateAttributes: (userId, update) => updateAttributes(userId, update, 1),
    delete: (userId) =>
      tx(
        "userService.delete",
        Effect.andThen(
          asVoid("userService.delete", sql`DELETE FROM auth_user_roles WHERE user_id = ${userId}`),
          asVoid("userService.delete", sql`DELETE FROM auth_users WHERE id = ${userId}`),
        ),
      ),
  } satisfies typeof Auth.User.UserServiceStore.Service;
});

// ---------------------------------------------------------------------------
// EmailPasswordStore + PasswordResetUserStore (auth_users)
// ---------------------------------------------------------------------------

/**
 * `Auth.Email.EmailPasswordStore` over the `auth_users` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeEmailPasswordStore: Effect.Effect<
  typeof Auth.Email.EmailPasswordStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users) => {
  return {
    createUser: (input) => users.create(input, "emailPassword.createUser"),
    getPasswordHash: (userId) =>
      users
        .getById(userId, "emailPassword.getPasswordHash")
        .pipe(Effect.map(Option.flatMap((row) => Option.fromNullishOr(row.password_hash)))),
    setPasswordHash: (userId, hash) =>
      users.setPasswordHash(userId, hash, "emailPassword.setPasswordHash"),
    clearPasswordHash: (userId) =>
      users.clearPasswordHash(userId, "emailPassword.clearPasswordHash"),
  } satisfies typeof Auth.Email.EmailPasswordStore.Service;
});

/**
 * `Auth.Password.PasswordResetUserStore` over the `auth_users` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makePasswordResetUserStore: Effect.Effect<
  typeof Auth.Password.PasswordResetUserStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users) => {
  return {
    setPasswordHash: (userId, hash) =>
      users.setPasswordHash(userId, hash, "passwordResetUser.setPasswordHash"),
  } satisfies typeof Auth.Password.PasswordResetUserStore.Service;
});

// ---------------------------------------------------------------------------
// RBAC (fails closed: storage errors become defects, never empty grants)
// ---------------------------------------------------------------------------
//
// `auth_user_roles` and `auth_role_permissions` feed the one authorization
// kernel, in its two halves (ADR 0018): role *assignment* is entity hierarchy,
// so it becomes an `EntityResolver`; role *grants* are policy, so they become
// declarative permits. There is no `RoleStore` service and no second
// evaluation path — both halves flow into `Authorizer`/`Policy.decide`.

interface UserRoleRow {
  readonly user_id: string;
  readonly role: string;
}

/** Users per `auth_user_roles` lookup, under SQLite's default 999 bound parameters. */
const ROLE_LOOKUP_BATCH = 500;

interface RolePermissionRow {
  readonly role: string;
  readonly resource: string;
  readonly action: string;
}

/**
 * An {@link Auth.Authorizer.EntityResolver} projecting `auth_user_roles` into the entity
 * graph: `User::"<userId>"` with a `Role::"<role>"` parent per assigned role,
 * which is what `principal in Role::"admin"` decides over.
 *
 * Only `User::` references are answered; every other reference is omitted (the
 * kernel reads an absent entity as "no attributes, no parents"), so compose
 * this with an application's own resolver when policies also name domain
 * entities. The table carries no role-to-role edges, so this resolver
 * contributes no role inheritance — author that with `Auth.Rbac.entities` or
 * an application resolver.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeRbacEntityResolver: Effect.Effect<
  typeof Auth.Authorizer.EntityResolver.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  // One query per batch of users, not one per user: a decision resolves the
  // principal and every `User::` its policies name. Batches stay under
  // SQLite's bound-parameter limit.
  const rolesOf = (userIds: ReadonlyArray<string>) =>
    Effect.forEach(
      Array.chunksOf(Array.dedupe(userIds), ROLE_LOOKUP_BATCH),
      (batch) =>
        sql<UserRoleRow>`SELECT user_id, role FROM auth_user_roles WHERE user_id IN ${sql.in(batch)}`,
      { concurrency: 1 },
    ).pipe(
      Effect.map((batches) => Array.groupBy(Array.flatten(batches), (row) => row.user_id)),
      Effect.mapError(toAuthError("rbacEntityResolver.resolve")),
    );
  return {
    resolve: Effect.fn("Sql.rbacEntityResolver.resolve")(function* (
      refs: ReadonlyArray<Auth.Entity.EntityRef>,
    ) {
      // No users reads nothing: `rolesOf` runs one query per batch.
      const users = refs.filter((ref) => ref.type === Auth.Rbac.DefaultPrincipalType);
      const roles = yield* rolesOf(users.map((ref) => ref.id));

      return users.map((ref) =>
        Auth.Entity.entity(ref, {
          parents: Option.match(Record.get(roles, ref.id), {
            onNone: () => [],
            onSome: (rows) => rows.map((row) => Auth.Rbac.roleRef(row.role)),
          }),
        }),
      );
    }),
  } satisfies typeof Auth.Authorizer.EntityResolver.Service;
});

/**
 * Read `auth_role_permissions` into declarative permits — the policy half of
 * the RBAC data, compiled by {@link Auth.Rbac.policies} so the SQL rows and a
 * hand-written `Auth.Rbac` configuration produce byte-identical policies.
 *
 * Policies are read once, where they are needed: pass the result to
 * `Auth.Authorizer.Authorizer.layer({ policies })` at startup, or re-read it behind a
 * `PolicyStore` if tenant edits must apply without a restart.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const readRbacPolicies: Effect.Effect<
  ReadonlyArray<Auth.Policy.DeclarativePolicy>,
  Auth.Errors.AuthError,
  SqlClient.SqlClient
> = SqlClient.SqlClient.use((sql) =>
  sql<RolePermissionRow>`SELECT role, resource, action FROM auth_role_permissions`.pipe(
    Effect.mapError(toAuthError("readRbacPolicies")),
    Effect.map((rows) => {
      const rolePermissions = Record.map(
        Array.groupBy(rows, (row) => row.role),
        (grants) => grants.map((row) => ({ resource: row.resource, action: row.action })),
      );
      return Auth.Rbac.policies({ userRoles: {}, rolePermissions });
    }),
  ),
);

// ---------------------------------------------------------------------------
// RateLimitStore
// ---------------------------------------------------------------------------

interface RateLimitRow {
  readonly key: string;
  readonly count: number;
  readonly reset_at: number;
  readonly blocked_until: number | null;
}

const rowToRateLimit = (row: RateLimitRow): Auth.RateLimit.RateLimitEntry =>
  row.blocked_until == null
    ? { key: row.key, count: row.count, resetAt: row.reset_at }
    : { key: row.key, count: row.count, resetAt: row.reset_at, blockedUntil: row.blocked_until };

/**
 * `Auth.RateLimit.RateLimitStore` over the `auth_rate_limits` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeRateLimitStore: Effect.Effect<
  typeof Auth.RateLimit.RateLimitStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const readEntry = (key: string, label: string) =>
    firstRow(label, sql<RateLimitRow>`SELECT * FROM auth_rate_limits WHERE key = ${key}`).pipe(
      Effect.map(Option.map(rowToRateLimit)),
    );

  return {
    get: (key) => readEntry(key, "rateLimit.get"),
    // Atomic single-statement upsert: no read-modify-write race.
    set: (key, entry, _ttl) =>
      asVoid(
        "rateLimit.set",
        sql`INSERT INTO auth_rate_limits (key, count, reset_at, blocked_until)
              VALUES (${key}, ${entry.count}, ${entry.resetAt}, ${entry.blockedUntil ?? null})
              ON CONFLICT(key) DO UPDATE SET
                count = ${entry.count},
                reset_at = ${entry.resetAt},
                blocked_until = ${entry.blockedUntil ?? null}`,
      ),
    increment: (key, ttlSeconds) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis;
        const resetAt = now + ttlSeconds * 1000;
        // Single atomic upsert+increment: if the row is new or the window has
        // expired, reset count to 1; otherwise increment by 1. RETURNING
        // avoids a separate SELECT and prevents TOCTOU undercounting. The
        // right-hand side names the target table's columns explicitly:
        // unqualified, PostgreSQL reports them as ambiguous.
        const rows = yield* allRows(
          "rateLimit.increment",
          sql<{ count: number }>`
            INSERT INTO auth_rate_limits (key, count, reset_at, blocked_until)
              VALUES (${key}, 1, ${resetAt}, NULL)
              ON CONFLICT(key) DO UPDATE SET
                count = CASE WHEN ${now} >= auth_rate_limits.reset_at THEN 1 ELSE auth_rate_limits.count + 1 END,
                reset_at = CASE WHEN ${now} >= auth_rate_limits.reset_at THEN ${resetAt} ELSE auth_rate_limits.reset_at END,
                blocked_until = CASE WHEN ${now} >= auth_rate_limits.reset_at THEN NULL ELSE auth_rate_limits.blocked_until END
              RETURNING count`,
        );

        return rows[0]?.count ?? 1;
      }),
    // `increment` and the block check in one upsert: a blocked row is left
    // as it is, and every SET expression reads the row as it was.
    incrementUnlessBlocked: (key, ttlSeconds, now) => {
      const resetAt = now + ttlSeconds * 1000;
      const blocked = sql`(auth_rate_limits.blocked_until IS NOT NULL AND auth_rate_limits.blocked_until > ${now})`;
      const expired = sql`${now} >= auth_rate_limits.reset_at`;
      return firstRow(
        "rateLimit.incrementUnlessBlocked",
        sql<RateLimitRow>`
          INSERT INTO auth_rate_limits (key, count, reset_at, blocked_until)
            VALUES (${key}, 1, ${resetAt}, NULL)
            ON CONFLICT(key) DO UPDATE SET
              count = CASE WHEN ${blocked} THEN auth_rate_limits.count WHEN ${expired} THEN 1 ELSE auth_rate_limits.count + 1 END,
              reset_at = CASE WHEN ${blocked} THEN auth_rate_limits.reset_at WHEN ${expired} THEN ${resetAt} ELSE auth_rate_limits.reset_at END,
              blocked_until = CASE WHEN ${blocked} THEN auth_rate_limits.blocked_until WHEN ${expired} THEN NULL ELSE auth_rate_limits.blocked_until END
            RETURNING key, count, reset_at, blocked_until`,
      ).pipe(
        Effect.flatMap(
          Option.match({
            onNone: () =>
              Effect.fail(new Auth.Errors.AuthError({ message: "Rate limit entry not returned" })),
            onSome: (row) => Effect.succeed(rowToRateLimit(row)),
          }),
        ),
      );
    },
    delete: (key) =>
      asVoid("rateLimit.delete", sql`DELETE FROM auth_rate_limits WHERE key = ${key}`),
    // A bucket is a row of the same table under its own key: `count` holds
    // its tokens (`-1` once its latest take was refused, which `RETURNING`
    // could not otherwise tell from a take of the last token), `reset_at` its
    // `refilledAt` and `blocked_until` when it is full again, so the purge
    // drops it then. One upsert computes `takeFromBucket` over the old row
    // (every SET expression reads the row as it was), so concurrent takes
    // queue on the row and each sees the last.
    takeToken: (key, config, now) => {
      // Every number is cast, so PostgreSQL knows its type and SQLite divides
      // integers (better-sqlite3 binds a number as a REAL).
      const int = (value: number) => sql`CAST(${value} AS BIGINT)`;
      const capacity = int(config.capacity);
      const intervalMs = Auth.RateLimit.refillIntervalMillis(config);
      const interval = int(intervalMs);
      const at = int(now);
      const tokens = sql`(CASE WHEN auth_rate_limits.count < 0 THEN 0 ELSE auth_rate_limits.count END)`;
      const refills = sql`(CASE WHEN ${at} > auth_rate_limits.reset_at
        THEN (${at} - auth_rate_limits.reset_at) / ${interval} ELSE 0 END)`;
      const available = sql`(CASE WHEN ${tokens} + ${refills} >= ${capacity}
        THEN ${capacity} ELSE ${tokens} + ${refills} END)`;
      const base = sql`(auth_rate_limits.reset_at + ${refills} * ${interval})`;
      const fullFromNow = int(now + intervalMs);
      return firstRow(
        "rateLimit.takeToken",
        sql<{ count: number; reset_at: number }>`
          INSERT INTO auth_rate_limits (key, count, reset_at, blocked_until)
            VALUES (${`${key}#bucket`}, ${config.capacity - 1}, ${now}, ${now + intervalMs})
            ON CONFLICT(key) DO UPDATE SET
              count = CASE WHEN ${available} >= 1 THEN ${available} - 1 ELSE -1 END,
              reset_at = CASE WHEN ${available} >= ${capacity} THEN ${at} ELSE ${base} END,
              blocked_until = CASE
                WHEN ${available} >= ${capacity} THEN ${fullFromNow}
                WHEN ${available} >= 1 THEN ${base} + (${capacity} - ${available} + 1) * ${interval}
                ELSE ${base} + ${capacity} * ${interval} END
            RETURNING count, reset_at`,
      ).pipe(
        Effect.flatMap(
          Option.match({
            onNone: () =>
              Effect.fail(new Auth.Errors.AuthError({ message: "Token bucket not returned" })),
            onSome: (row) =>
              Effect.succeed({
                granted: row.count >= 0,
                state: { tokens: Math.max(0, row.count), refilledAt: row.reset_at },
              }),
          }),
        ),
      );
    },
  } satisfies typeof Auth.RateLimit.RateLimitStore.Service;
});

// ---------------------------------------------------------------------------
// EmailVerificationStore
// ---------------------------------------------------------------------------

interface EmailVerificationRow {
  readonly token: string;
  readonly user_id: string;
  readonly email: string;
  readonly created_at: number;
  readonly expires_at: number;
}

const rowToEmailVerification = (row: EmailVerificationRow): Auth.Email.EmailVerification => ({
  token: row.token,
  userId: row.user_id,
  email: row.email,
  createdAt: DateTime.makeUnsafe(row.created_at),
  expiresAt: DateTime.makeUnsafe(row.expires_at),
});

/**
 * `Auth.Email.EmailVerificationStore` over the `auth_email_verifications` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeEmailVerificationStore: Effect.Effect<
  typeof Auth.Email.EmailVerificationStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  return {
    create: (verification) =>
      asVoid(
        "emailVerification.create",
        sql`INSERT INTO auth_email_verifications (token, user_id, email, created_at, expires_at)
            VALUES (${verification.token}, ${verification.userId}, ${verification.email}, ${DateTime.toEpochMillis(verification.createdAt)}, ${DateTime.toEpochMillis(verification.expiresAt)})`,
      ).pipe(Effect.as(verification)),
    get: (token) =>
      firstRow(
        "emailVerification.get",
        sql<EmailVerificationRow>`SELECT * FROM auth_email_verifications WHERE token = ${token}`,
      ).pipe(Effect.map(Option.map(rowToEmailVerification))),
    // One `DELETE ... RETURNING`: of concurrent consumers of one
    // token, only the one whose delete removed the row gets it back.
    consume: (token) =>
      firstRow(
        "emailVerification.consume",
        sql<EmailVerificationRow>`DELETE FROM auth_email_verifications WHERE token = ${token} RETURNING *`,
      ).pipe(Effect.map(Option.map(rowToEmailVerification))),
    delete: (token) =>
      asVoid(
        "emailVerification.delete",
        sql`DELETE FROM auth_email_verifications WHERE token = ${token}`,
      ),
    deleteByUserId: (userId) =>
      asVoid(
        "emailVerification.deleteByUserId",
        sql`DELETE FROM auth_email_verifications WHERE user_id = ${userId}`,
      ),
    getLatestByUserId: (userId) =>
      firstRow(
        "emailVerification.getLatestByUserId",
        sql<EmailVerificationRow>`SELECT * FROM auth_email_verifications WHERE user_id = ${userId}
            ORDER BY created_at DESC LIMIT 1`,
      ).pipe(Effect.map(Option.map(rowToEmailVerification))),
  } satisfies typeof Auth.Email.EmailVerificationStore.Service;
});

// ---------------------------------------------------------------------------
// WebAuthn ChallengeStore + CredentialStore
// ---------------------------------------------------------------------------

interface ChallengeRow {
  readonly challenge: string;
  readonly ceremony: string;
  readonly expires_at: number;
  readonly user_id: string | null;
}

/** A row whose ceremony is not one the core knows reads as missing. */
const rowToChallenge = (
  row: ChallengeRow,
): Effect.Effect<Option.Option<Auth.MultiFactor.WebAuthnChallenge>, Auth.Errors.AuthError> => {
  const { ceremony } = row;
  if (!Auth.MultiFactor.isWebAuthnCeremony(ceremony)) return Effect.succeedNone;
  return Effect.try({
    try: () => {
      const challenge = fromBase64(row.challenge);
      return Option.some(
        row.user_id == null
          ? { challenge, ceremony, expiresAt: DateTime.makeUnsafe(row.expires_at) }
          : {
              challenge,
              ceremony,
              expiresAt: DateTime.makeUnsafe(row.expires_at),
              userId: row.user_id,
            },
      );
    },
    catch: (cause) => new Auth.Errors.AuthError({ message: "challenge decode failed", cause }),
  });
};

/**
 * `Auth.MultiFactor.ChallengeStore` over `auth_webauthn_challenges` and the
 * ceremony each challenge was issued for, in
 * `auth_webauthn_challenge_ceremonies`; requires `SqlClient`. A
 * challenge with no ceremony row reads as missing.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeChallengeStore: Effect.Effect<
  typeof Auth.MultiFactor.ChallengeStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const withTx = makeTx(sql);
  // The ceremony row goes first: a delete interrupted between the statements
  // leaves a challenge row that no ceremony can redeem.
  const remove = (label: string, encoded: string) =>
    Effect.gen(function* () {
      yield* asVoid(
        label,
        sql`DELETE FROM auth_webauthn_challenge_ceremonies WHERE challenge = ${encoded}`,
      );
      yield* asVoid(label, sql`DELETE FROM auth_webauthn_challenges WHERE challenge = ${encoded}`);
    });
  return {
    create: (challenge) =>
      withTx(
        "challenge.create",
        Effect.gen(function* () {
          const encoded = toBase64(challenge.challenge);
          yield* remove("challenge.create", encoded);
          yield* asVoid(
            "challenge.create",
            sql`INSERT INTO auth_webauthn_challenges (challenge, expires_at, user_id)
                  VALUES (${encoded}, ${DateTime.toEpochMillis(challenge.expiresAt)}, ${challenge.userId ?? null})`,
          );
          yield* asVoid(
            "challenge.create",
            sql`INSERT INTO auth_webauthn_challenge_ceremonies (challenge, ceremony)
                  VALUES (${encoded}, ${challenge.ceremony})`,
          );

          return challenge;
        }),
      ),
    get: (challenge) =>
      firstRow(
        "challenge.get",
        sql<ChallengeRow>`SELECT c.challenge, k.ceremony, c.expires_at, c.user_id
          FROM auth_webauthn_challenges c
          JOIN auth_webauthn_challenge_ceremonies k ON k.challenge = c.challenge
          WHERE c.challenge = ${toBase64(challenge)}`,
      ).pipe(
        Effect.flatMap(Option.match({ onNone: () => Effect.succeedNone, onSome: rowToChallenge })),
      ),
    delete: (challenge) =>
      withTx("challenge.delete", remove("challenge.delete", toBase64(challenge))),
    // The ceremony row's `DELETE ... RETURNING` is the spend: of concurrent
    // consumers one gets it, and a challenge without it reads as missing.
    consume: (challenge) =>
      withTx(
        "challenge.consume",
        Effect.gen(function* () {
          const encoded = toBase64(challenge);
          const ceremony = yield* firstRow(
            "challenge.consume",
            sql<{ readonly ceremony: string }>`DELETE FROM auth_webauthn_challenge_ceremonies
              WHERE challenge = ${encoded} RETURNING ceremony`,
          );
          const row = yield* firstRow(
            "challenge.consume",
            sql<Omit<ChallengeRow, "ceremony">>`DELETE FROM auth_webauthn_challenges
              WHERE challenge = ${encoded} RETURNING challenge, expires_at, user_id`,
          );
          if (Option.isNone(ceremony) || Option.isNone(row)) return Option.none();
          return yield* rowToChallenge({ ...row.value, ceremony: ceremony.value.ceremony });
        }),
      ),
  } satisfies typeof Auth.MultiFactor.ChallengeStore.Service;
});

interface CredentialRow {
  readonly id: string;
  readonly user_id: string;
  readonly public_key: string;
  readonly algorithm: number;
  readonly counter: number;
  readonly created_at: number;
  readonly name: string | null;
  readonly transports: string | null;
  readonly backup_eligible: number | null;
  readonly backup_state: number | null;
  readonly aaguid: string | null;
  readonly attestation_format: string | null;
  readonly attestation_trust: string | null;
  readonly prf_enabled: number | null;
}

const decodeTrustLevel = Schema.decodeUnknownSync(
  Schema.Literals(["none", "self", "unanchored", "anchored"]),
);

/** The attestation columns, read; a trust level this version does not know fails the read. */
const rowAttestation = (row: CredentialRow): Auth.MultiFactor.CredentialAttestation | undefined => {
  const { attestation_format: format, attestation_trust: trust } = row;
  if (format == null || trust == null) return undefined;
  return { format, trust: decodeTrustLevel(trust) };
};

const rowToCredential = (
  row: CredentialRow,
): Effect.Effect<Auth.MultiFactor.WebAuthnCredential, Auth.Errors.AuthError> =>
  Effect.try({
    try: () => ({
      id: row.id,
      userId: row.user_id,
      publicKey: fromBase64(row.public_key),
      algorithm: row.algorithm,
      counter: row.counter,
      createdAt: DateTime.makeUnsafe(row.created_at),
      ...definedKeys({
        name: row.name ?? undefined,
        transports: row.transports != null ? decodeStringList(row.transports) : undefined,
        backupEligible: row.backup_eligible != null ? row.backup_eligible !== 0 : undefined,
        backupState: row.backup_state != null ? row.backup_state !== 0 : undefined,
        aaguid: row.aaguid ?? undefined,
        attestation: rowAttestation(row),
        prfEnabled: row.prf_enabled != null ? row.prf_enabled !== 0 : undefined,
      }),
    }),
    catch: (cause) => new Auth.Errors.AuthError({ message: "credential decode failed", cause }),
  });

const optionalFlag = (flag: boolean | undefined): number | null =>
  flag === undefined ? null : flag ? 1 : 0;

/**
 * `Auth.MultiFactor.CredentialStore` over the `auth_webauthn_credentials`
 * table and each credential's backup flags and AAGUID, in
 * `auth_webauthn_credential_flags`; requires `SqlClient`.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeCredentialStore: Effect.Effect<
  typeof Auth.MultiFactor.CredentialStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const withTx = makeTx(sql);
  const getById = (credentialId: string, label: string) =>
    firstRow(
      label,
      sql<CredentialRow>`SELECT c.*, f.backup_eligible, f.backup_state, f.aaguid,
          a.format AS attestation_format, a.trust AS attestation_trust, p.prf_enabled
        FROM auth_webauthn_credentials c
        LEFT JOIN auth_webauthn_credential_flags f ON f.credential_id = c.id
        LEFT JOIN auth_webauthn_credential_attestations a ON a.credential_id = c.id
        LEFT JOIN auth_webauthn_credential_prf p ON p.credential_id = c.id
        WHERE c.id = ${credentialId}`,
    ).pipe(Effect.flatMap(decodeRow(rowToCredential)));
  // Upserts: a row left by a delete interrupted between its statements is
  // overwritten, never a conflict. A credential with no attestation has none
  // stored.
  const writeAttestation = (label: string, credential: Auth.MultiFactor.WebAuthnCredential) =>
    credential.attestation === undefined
      ? asVoid(
          label,
          sql`DELETE FROM auth_webauthn_credential_attestations WHERE credential_id = ${credential.id}`,
        )
      : asVoid(
          label,
          sql`INSERT INTO auth_webauthn_credential_attestations (credential_id, format, trust)
                VALUES (${credential.id}, ${credential.attestation.format}, ${credential.attestation.trust})
                ON CONFLICT (credential_id) DO UPDATE SET
                  format = excluded.format,
                  trust = excluded.trust`,
        );
  const writePrf = (label: string, credential: Auth.MultiFactor.WebAuthnCredential) =>
    credential.prfEnabled === undefined
      ? asVoid(
          label,
          sql`DELETE FROM auth_webauthn_credential_prf WHERE credential_id = ${credential.id}`,
        )
      : asVoid(
          label,
          sql`INSERT INTO auth_webauthn_credential_prf (credential_id, prf_enabled)
                VALUES (${credential.id}, ${credential.prfEnabled ? 1 : 0})
                ON CONFLICT (credential_id) DO UPDATE SET prf_enabled = excluded.prf_enabled`,
        );
  const writeFlags = (label: string, credential: Auth.MultiFactor.WebAuthnCredential) =>
    asVoid(
      label,
      sql`INSERT INTO auth_webauthn_credential_flags (credential_id, backup_eligible, backup_state, aaguid)
            VALUES (${credential.id}, ${optionalFlag(credential.backupEligible)}, ${optionalFlag(credential.backupState)}, ${credential.aaguid ?? null})
            ON CONFLICT (credential_id) DO UPDATE SET
              backup_eligible = excluded.backup_eligible,
              backup_state = excluded.backup_state,
              aaguid = excluded.aaguid`,
    ).pipe(
      Effect.andThen(writeAttestation(label, credential)),
      Effect.andThen(writePrf(label, credential)),
    );

  return {
    // The credential row goes first: a create interrupted between the
    // statements leaves a credential with its flags absent, which its next
    // sign-in records.
    create: (credential) =>
      withTx(
        "credential.create",
        Effect.gen(function* () {
          yield* asVoid(
            "credential.create",
            sql`INSERT INTO auth_webauthn_credentials (id, user_id, public_key, algorithm, counter, created_at, name, transports)
                  VALUES (${credential.id}, ${credential.userId}, ${toBase64(credential.publicKey)}, ${credential.algorithm}, ${credential.counter}, ${DateTime.toEpochMillis(credential.createdAt)}, ${credential.name ?? null}, ${credential.transports ? encodeStringList(credential.transports) : null})`,
          );
          yield* writeFlags("credential.create", credential);

          return credential;
        }),
      ),
    get: (credentialId) => getById(credentialId, "credential.get"),
    // The credential `id` IS the base64url-encoded WebAuthn credential ID, so
    // the discoverable-login lookup is the same query.
    getByCredentialId: (credentialId) => getById(credentialId, "credential.getByCredentialId"),
    // The flags row is written only for a credential that exists, so an
    // update of a deleted credential recreates nothing.
    update: (credential) =>
      withTx(
        "credential.update",
        Effect.gen(function* () {
          const updated = yield* allRows(
            "credential.update",
            sql<{ readonly id: string }>`UPDATE auth_webauthn_credentials
                  SET user_id = ${credential.userId}, public_key = ${toBase64(credential.publicKey)}, algorithm = ${credential.algorithm}, counter = ${credential.counter}, created_at = ${DateTime.toEpochMillis(credential.createdAt)}, name = ${credential.name ?? null}, transports = ${credential.transports ? encodeStringList(credential.transports) : null}
                  WHERE id = ${credential.id}
                  RETURNING id`,
          );
          if (Array.isReadonlyArrayNonEmpty(updated)) {
            yield* writeFlags("credential.update", credential);
          }

          return credential;
        }),
      ),
    rename: (credentialId, name) =>
      Effect.andThen(
        asVoid(
          "credential.rename",
          sql`UPDATE auth_webauthn_credentials SET name = ${name} WHERE id = ${credentialId}`,
        ),
        getById(credentialId, "credential.rename"),
      ),
    // The counter's compare-and-set is one `UPDATE ... WHERE ... RETURNING`
    // (the condition is `counterAdvances`); the flags follow only when it
    // landed, keeping the stored AAGUID.
    recordAuthentication: (credentialId, use) =>
      withTx(
        "credential.recordAuthentication",
        Effect.gen(function* () {
          const updated = yield* allRows(
            "credential.recordAuthentication",
            sql<{ readonly id: string }>`UPDATE auth_webauthn_credentials
                  SET counter = ${use.counter}
                  WHERE id = ${credentialId}
                    AND (counter < ${use.counter} OR (counter = 0 AND ${use.counter} = 0))
                  RETURNING id`,
          );
          if (!Array.isReadonlyArrayNonEmpty(updated)) return Option.none();
          yield* asVoid(
            "credential.recordAuthentication",
            sql`INSERT INTO auth_webauthn_credential_flags (credential_id, backup_eligible, backup_state, aaguid)
                  VALUES (${credentialId}, ${optionalFlag(use.backupEligible)}, ${optionalFlag(use.backupState)}, NULL)
                  ON CONFLICT (credential_id) DO UPDATE SET
                    backup_eligible = excluded.backup_eligible,
                    backup_state = excluded.backup_state`,
          );
          return yield* getById(credentialId, "credential.recordAuthentication");
        }),
      ),
    // The credential row goes first: a delete interrupted between the
    // statements leaves only an orphaned flags row, which a later create of
    // the same id overwrites.
    delete: (credentialId) =>
      withTx(
        "credential.delete",
        Effect.gen(function* () {
          yield* asVoid(
            "credential.delete",
            sql`DELETE FROM auth_webauthn_credentials WHERE id = ${credentialId}`,
          );
          yield* asVoid(
            "credential.delete",
            sql`DELETE FROM auth_webauthn_credential_flags WHERE credential_id = ${credentialId}`,
          );
          yield* asVoid(
            "credential.delete",
            sql`DELETE FROM auth_webauthn_credential_attestations WHERE credential_id = ${credentialId}`,
          );
          yield* asVoid(
            "credential.delete",
            sql`DELETE FROM auth_webauthn_credential_prf WHERE credential_id = ${credentialId}`,
          );
        }),
      ),
    listByUserId: (userId) =>
      allRows(
        "credential.listByUserId",
        sql<CredentialRow>`SELECT c.*, f.backup_eligible, f.backup_state, f.aaguid,
            a.format AS attestation_format, a.trust AS attestation_trust, p.prf_enabled
          FROM auth_webauthn_credentials c
          LEFT JOIN auth_webauthn_credential_flags f ON f.credential_id = c.id
          LEFT JOIN auth_webauthn_credential_attestations a ON a.credential_id = c.id
          LEFT JOIN auth_webauthn_credential_prf p ON p.credential_id = c.id
          WHERE c.user_id = ${userId}`,
      ).pipe(
        Effect.flatMap((rows) =>
          Effect.forEach(rows, (row) => rowToCredential(row), { concurrency: 1 }),
        ),
      ),
    // The flags rows go first here, since they are found through the
    // credential rows; an interrupted delete leaves credentials whose next
    // sign-in records their flags again.
    deleteByUserId: (userId) =>
      withTx(
        "credential.deleteByUserId",
        Effect.gen(function* () {
          yield* asVoid(
            "credential.deleteByUserId",
            sql`DELETE FROM auth_webauthn_credential_flags
                  WHERE credential_id IN (SELECT id FROM auth_webauthn_credentials WHERE user_id = ${userId})`,
          );
          yield* asVoid(
            "credential.deleteByUserId",
            sql`DELETE FROM auth_webauthn_credential_attestations
                  WHERE credential_id IN (SELECT id FROM auth_webauthn_credentials WHERE user_id = ${userId})`,
          );
          yield* asVoid(
            "credential.deleteByUserId",
            sql`DELETE FROM auth_webauthn_credential_prf
                  WHERE credential_id IN (SELECT id FROM auth_webauthn_credentials WHERE user_id = ${userId})`,
          );
          yield* asVoid(
            "credential.deleteByUserId",
            sql`DELETE FROM auth_webauthn_credentials WHERE user_id = ${userId}`,
          );
        }),
      ),
  } satisfies typeof Auth.MultiFactor.CredentialStore.Service;
});

// ---------------------------------------------------------------------------
// OAuthStateStore + OAuthAccountStore + OAuthUserStore
// ---------------------------------------------------------------------------

interface OAuthStateRow {
  readonly state: string;
  readonly provider: string;
  readonly code_verifier: string | null;
  readonly nonce: string | null;
  readonly return_to: string | null;
  readonly created_at: number;
  readonly expires_at: number;
}

const rowToOAuthState = (row: OAuthStateRow): Auth.OAuth.OAuthState => ({
  state: row.state,
  provider: row.provider,
  createdAt: DateTime.makeUnsafe(row.created_at),
  expiresAt: DateTime.makeUnsafe(row.expires_at),
  ...definedKeys({
    codeVerifier: row.code_verifier ?? undefined,
    nonce: row.nonce ?? undefined,
    returnTo: row.return_to ?? undefined,
  }),
});

interface OAuthStateLinkRow {
  readonly user_id: string;
}

/**
 * `Auth.OAuth.OAuthStateStore` over the `auth_oauth_states` table, with a link
 * state's user in `auth_oauth_state_links`; requires `SqlClient`.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeOAuthStateStore: Effect.Effect<
  typeof Auth.OAuth.OAuthStateStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const withTx = makeTx(sql);
  return {
    create: (state) =>
      withTx(
        "oauthState.create",
        Effect.gen(function* () {
          yield* asVoid(
            "oauthState.create",
            sql`DELETE FROM auth_oauth_states WHERE state = ${state.state}`,
          );
          yield* asVoid(
            "oauthState.create",
            sql`DELETE FROM auth_oauth_state_links WHERE state = ${state.state}`,
          );
          // The link row goes first, so the state is never live without it.
          if (state.linkUserId !== undefined) {
            yield* asVoid(
              "oauthState.create",
              sql`INSERT INTO auth_oauth_state_links (state, user_id)
                    VALUES (${state.state}, ${state.linkUserId})`,
            );
          }
          yield* asVoid(
            "oauthState.create",
            sql`INSERT INTO auth_oauth_states (state, provider, code_verifier, nonce, return_to, created_at, expires_at)
                  VALUES (${state.state}, ${state.provider}, ${state.codeVerifier ?? null}, ${state.nonce ?? null}, ${state.returnTo ?? null}, ${DateTime.toEpochMillis(state.createdAt)}, ${DateTime.toEpochMillis(state.expiresAt)})`,
          );

          return state;
        }),
      ),
    // The spend is one `DELETE ... RETURNING` statement: of two concurrent
    // callers passing the same state, only the one whose delete removed the
    // row gets it back, on SQLite, D1 and PostgreSQL alike. Only that caller
    // then takes the link row.
    consume: (state) =>
      withTx(
        "oauthState.consume",
        Effect.gen(function* () {
          const row = yield* firstRow(
            "oauthState.consume",
            sql<OAuthStateRow>`DELETE FROM auth_oauth_states WHERE state = ${state} RETURNING *`,
          );
          if (Option.isNone(row)) return Option.none();
          const link = yield* firstRow(
            "oauthState.consume",
            sql<OAuthStateLinkRow>`DELETE FROM auth_oauth_state_links WHERE state = ${state} RETURNING user_id`,
          );

          return Option.some({
            ...rowToOAuthState(row.value),
            ...(Option.isSome(link) && { linkUserId: link.value.user_id }),
          });
        }),
      ),
  } satisfies typeof Auth.OAuth.OAuthStateStore.Service;
});

interface OAuthAccountRow {
  readonly id: string;
  readonly user_id: string;
  readonly provider: string;
  readonly provider_id: string;
  readonly email: string | null;
  readonly name: string | null;
  readonly picture: string | null;
  readonly access_token: string;
  readonly refresh_token: string | null;
  readonly expires_at: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

const rowToOAuthAccount = (row: OAuthAccountRow): Auth.OAuth.OAuthAccount => ({
  id: row.id,
  userId: row.user_id,
  provider: row.provider,
  providerId: row.provider_id,
  accessToken: row.access_token,
  createdAt: DateTime.makeUnsafe(row.created_at),
  updatedAt: DateTime.makeUnsafe(row.updated_at),
  ...definedKeys({
    email: row.email ?? undefined,
    name: row.name ?? undefined,
    picture: row.picture ?? undefined,
    refreshToken: row.refresh_token ?? undefined,
    expiresAt: row.expires_at == null ? undefined : DateTime.makeUnsafe(row.expires_at),
  }),
});

/**
 * `Auth.OAuth.OAuthAccountStore` over the `auth_oauth_accounts` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeOAuthAccountStore: Effect.Effect<
  typeof Auth.OAuth.OAuthAccountStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users, sql) => {
  const read = (provider: string, providerId: string, label: string) =>
    firstRow(
      label,
      sql<OAuthAccountRow>`SELECT * FROM auth_oauth_accounts WHERE provider = ${provider} AND provider_id = ${providerId}`,
    );

  return {
    // A plain insert: the (provider, provider_id) unique index refuses a
    // second link, and the service reports it as a conflict.
    create: (account) =>
      asVoid(
        "oauthAccount.create",
        sql`INSERT INTO auth_oauth_accounts (id, user_id, provider, provider_id, email, name, picture, access_token, refresh_token, expires_at, created_at, updated_at)
            VALUES (${account.id}, ${account.userId}, ${account.provider}, ${account.providerId}, ${account.email ?? null}, ${account.name ?? null}, ${account.picture ?? null}, ${account.accessToken}, ${account.refreshToken ?? null}, ${account.expiresAt === undefined ? null : DateTime.toEpochMillis(account.expiresAt)}, ${DateTime.toEpochMillis(account.createdAt)}, ${DateTime.toEpochMillis(account.updatedAt)})`,
      ).pipe(Effect.as(account)),
    get: (provider, providerId) =>
      read(provider, providerId, "oauthAccount.get").pipe(
        Effect.map(Option.map(rowToOAuthAccount)),
      ),
    getByUserId: (userId) =>
      allRows(
        "oauthAccount.getByUserId",
        sql<OAuthAccountRow>`SELECT * FROM auth_oauth_accounts WHERE user_id = ${userId}`,
      ).pipe(Effect.map((rows) => rows.map(rowToOAuthAccount))),
    update: (account) =>
      firstRow(
        "oauthAccount.update",
        sql<OAuthAccountRow>`UPDATE auth_oauth_accounts SET
            email = ${account.email ?? null},
            name = ${account.name ?? null},
            picture = ${account.picture ?? null},
            access_token = ${account.accessToken},
            refresh_token = ${account.refreshToken ?? null},
            expires_at = ${account.expiresAt === undefined ? null : DateTime.toEpochMillis(account.expiresAt)},
            updated_at = ${DateTime.toEpochMillis(account.updatedAt)}
          WHERE id = ${account.id}
          RETURNING *`,
      ).pipe(Effect.map(Option.map(rowToOAuthAccount))),
    // Only an unlinked link (empty user_id) or one `userId` already holds
    // moves; a link another user holds is refused, never reassigned.
    linkToUser: (userId, account) =>
      firstRow(
        "oauthAccount.linkToUser",
        sql<{
          readonly id: string;
        }>`UPDATE auth_oauth_accounts SET user_id = ${userId}, updated_at = ${DateTime.toEpochMillis(account.updatedAt)}
            WHERE provider = ${account.provider} AND provider_id = ${account.providerId}
              AND (user_id = '' OR user_id = ${userId})
            RETURNING id`,
      ).pipe(
        Effect.flatMap((moved) =>
          Option.isSome(moved)
            ? Effect.void
            : read(account.provider, account.providerId, "oauthAccount.linkToUser").pipe(
                Effect.flatMap((held) =>
                  Option.isSome(held)
                    ? Effect.fail(
                        new Auth.Errors.AuthError({
                          message: "oauthAccount.linkToUser: the link belongs to another user",
                        }),
                      )
                    : Effect.void,
                ),
              ),
        ),
      ),
    unlinkFromUser: (userId, provider) =>
      asVoid(
        "oauthAccount.unlinkFromUser",
        sql`DELETE FROM auth_oauth_accounts WHERE user_id = ${userId} AND provider = ${provider}`,
      ),
    delete: (provider, providerId) =>
      asVoid(
        "oauthAccount.delete",
        sql`DELETE FROM auth_oauth_accounts WHERE provider = ${provider} AND provider_id = ${providerId}`,
      ),
    deleteByUserId: (userId) =>
      asVoid(
        "oauthAccount.deleteByUserId",
        sql`DELETE FROM auth_oauth_accounts WHERE user_id = ${userId}`,
      ),
    // Backed by auth_users.password_hash — enables the last-credential
    // unlinking guard without a separate store.
    hasPassword: (userId) => users.hasPassword(userId, "oauthAccount.hasPassword"),
  } satisfies typeof Auth.OAuth.OAuthAccountStore.Service;
});

/**
 * `Auth.OAuth.OAuthUserStore` over the `auth_users` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeOAuthUserStore: Effect.Effect<
  typeof Auth.OAuth.OAuthUserStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users, sql) => {
  return {
    getUser: (userId) => users.requireById(userId, "oauthUser.getUser"),
    createUser: (input) => users.create(input, "oauthUser.createUser"),
    // Supports `updateUserInfoOnLink`: refresh profile fields from the provider.
    updateUser: (userId, update) =>
      Effect.gen(function* () {
        yield* asVoid(
          "oauthUser.updateUser",
          sql`UPDATE auth_users SET
                name = COALESCE(${update.name ?? null}, name),
                image = COALESCE(${update.image ?? null}, image),
                updated_at = ${yield* Clock.currentTimeMillis}
              WHERE id = ${userId}`,
        );
        return yield* users
          .requireById(userId, "oauthUser.updateUser")
          .pipe(
            Effect.catchTag("UserNotFoundError", (error) =>
              Effect.fail(
                new Auth.Errors.AuthError({ message: "User not found after update", cause: error }),
              ),
            ),
          );
      }),
  } satisfies typeof Auth.OAuth.OAuthUserStore.Service;
});

// ---------------------------------------------------------------------------
// PasswordResetStore
// ---------------------------------------------------------------------------

interface PasswordResetRow {
  readonly token: string;
  readonly user_id: string;
  readonly email: string;
  readonly created_at: number;
  readonly expires_at: number;
}

const rowToPasswordReset = (row: PasswordResetRow): Auth.Password.PasswordResetToken => ({
  token: row.token,
  userId: row.user_id,
  email: row.email,
  createdAt: DateTime.makeUnsafe(row.created_at),
  expiresAt: DateTime.makeUnsafe(row.expires_at),
});

/**
 * `Auth.Password.PasswordResetStore` over the `auth_password_resets` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makePasswordResetStore: Effect.Effect<
  typeof Auth.Password.PasswordResetStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  return {
    create: (reset) =>
      asVoid(
        "passwordReset.create",
        sql`INSERT INTO auth_password_resets (token, user_id, email, created_at, expires_at)
            VALUES (${reset.token}, ${reset.userId}, ${reset.email}, ${DateTime.toEpochMillis(reset.createdAt)}, ${DateTime.toEpochMillis(reset.expiresAt)})`,
      ).pipe(Effect.as(reset)),
    get: (token) =>
      firstRow(
        "passwordReset.get",
        sql<PasswordResetRow>`SELECT * FROM auth_password_resets WHERE token = ${token}`,
      ).pipe(Effect.map(Option.map(rowToPasswordReset))),
    // One `DELETE ... RETURNING`.
    consume: (token) =>
      firstRow(
        "passwordReset.consume",
        sql<PasswordResetRow>`DELETE FROM auth_password_resets WHERE token = ${token} RETURNING *`,
      ).pipe(Effect.map(Option.map(rowToPasswordReset))),
    delete: (token) =>
      asVoid("passwordReset.delete", sql`DELETE FROM auth_password_resets WHERE token = ${token}`),
    deleteByUserId: (userId) =>
      asVoid(
        "passwordReset.deleteByUserId",
        sql`DELETE FROM auth_password_resets WHERE user_id = ${userId}`,
      ),
  } satisfies typeof Auth.Password.PasswordResetStore.Service;
});

// ---------------------------------------------------------------------------
// MagicLinkStore + MagicLinkUserStore
// ---------------------------------------------------------------------------

interface MagicLinkRow {
  readonly token: string;
  readonly email: string;
  readonly created_at: number;
  readonly expires_at: number;
}

const rowToMagicLink = (row: MagicLinkRow): Auth.MagicLink.MagicLinkToken => ({
  token: row.token,
  email: row.email,
  createdAt: DateTime.makeUnsafe(row.created_at),
  expiresAt: DateTime.makeUnsafe(row.expires_at),
});

/**
 * `Auth.MagicLink.MagicLinkStore` over the `auth_magic_links` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeMagicLinkStore: Effect.Effect<
  typeof Auth.MagicLink.MagicLinkStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  return {
    create: (token) =>
      asVoid(
        "magicLink.create",
        sql`INSERT INTO auth_magic_links (token, email, created_at, expires_at)
              VALUES (${token.token}, ${token.email}, ${DateTime.toEpochMillis(token.createdAt)}, ${DateTime.toEpochMillis(token.expiresAt)})`,
      ).pipe(Effect.as(token)),
    get: (token) =>
      firstRow(
        "magicLink.get",
        sql<MagicLinkRow>`SELECT * FROM auth_magic_links WHERE token = ${token}`,
      ).pipe(Effect.map(Option.map(rowToMagicLink))),
    getByEmail: (email) =>
      firstRow(
        "magicLink.getByEmail",
        sql<MagicLinkRow>`SELECT * FROM auth_magic_links WHERE email = ${email}`,
      ).pipe(Effect.map(Option.map(rowToMagicLink))),
    // One `DELETE ... RETURNING`.
    consume: (token) =>
      firstRow(
        "magicLink.consume",
        sql<MagicLinkRow>`DELETE FROM auth_magic_links WHERE token = ${token} RETURNING *`,
      ).pipe(Effect.map(Option.map(rowToMagicLink))),
    delete: (token) =>
      asVoid("magicLink.delete", sql`DELETE FROM auth_magic_links WHERE token = ${token}`),
    deleteByEmail: (email) =>
      asVoid("magicLink.deleteByEmail", sql`DELETE FROM auth_magic_links WHERE email = ${email}`),
  } satisfies typeof Auth.MagicLink.MagicLinkStore.Service;
});

/**
 * `Auth.MagicLink.MagicLinkUserStore` over the `auth_users` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeMagicLinkUserStore: Effect.Effect<
  typeof Auth.MagicLink.MagicLinkUserStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users) => {
  return {
    createUser: (input) => users.create(input, "magicLinkUser.createUser"),
  } satisfies typeof Auth.MagicLink.MagicLinkUserStore.Service;
});

// ---------------------------------------------------------------------------
// EmailOtpStore + EmailOtpUserStore
// ---------------------------------------------------------------------------

interface EmailOtpRow {
  readonly email: string;
  readonly purpose: string;
  readonly otp_hash: string;
  readonly attempts: number;
  readonly created_at: number;
  readonly expires_at: number;
}

const rowToEmailOtp = (
  row: EmailOtpRow,
  label: string,
): Effect.Effect<Auth.Email.EmailOtpRecord, Auth.Errors.AuthError> =>
  Effect.map(decodeEmailOtpPurpose(row.purpose, label), (purpose) => ({
    email: row.email,
    purpose,
    otpHash: row.otp_hash,
    attempts: row.attempts,
    createdAt: DateTime.makeUnsafe(row.created_at),
    expiresAt: DateTime.makeUnsafe(row.expires_at),
  }));

interface EmailOtpFailuresRow {
  readonly failures: number;
  readonly last_failure_at: number;
}

const rowToOtpFailures = (row: EmailOtpFailuresRow): Auth.Types.OtpFailures => ({
  count: row.failures,
  lastFailureAt: DateTime.makeUnsafe(row.last_failure_at),
});

/**
 * `Auth.Email.EmailOtpStore` over the `auth_email_otps` table, with each
 * pair's failure budget in `auth_email_otp_failures`; requires
 * `SqlClient`.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeEmailOtpStore: Effect.Effect<
  typeof Auth.Email.EmailOtpStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const withTx = makeTx(sql);

  const read = (email: string, purpose: Auth.Email.EmailOtpPurpose, label: string) =>
    firstRow(
      label,
      sql<EmailOtpRow>`SELECT * FROM auth_email_otps WHERE email = ${email} AND purpose = ${purpose}`,
    );

  return {
    upsert: (record) =>
      withTx(
        "emailOtp.upsert",
        Effect.gen(function* () {
          yield* asVoid(
            "emailOtp.upsert",
            sql`DELETE FROM auth_email_otps WHERE email = ${record.email} AND purpose = ${record.purpose}`,
          );
          yield* asVoid(
            "emailOtp.upsert",
            sql`INSERT INTO auth_email_otps (email, purpose, otp_hash, attempts, created_at, expires_at)
              VALUES (${record.email}, ${record.purpose}, ${record.otpHash}, ${record.attempts}, ${DateTime.toEpochMillis(record.createdAt)}, ${DateTime.toEpochMillis(record.expiresAt)})`,
          );

          return record;
        }),
      ),
    get: (email, purpose) =>
      read(email, purpose, "emailOtp.get").pipe(
        Effect.flatMap((row) =>
          Option.match(row, {
            onNone: () => Effect.succeedNone,
            onSome: (found) => Effect.asSome(rowToEmailOtp(found, "emailOtp.get")),
          }),
        ),
      ),
    delete: (email, purpose) =>
      asVoid(
        "emailOtp.delete",
        sql`DELETE FROM auth_email_otps WHERE email = ${email} AND purpose = ${purpose}`,
      ),
    // One `DELETE ... RETURNING`.
    consume: (email, purpose) =>
      firstRow(
        "emailOtp.consume",
        sql<EmailOtpRow>`DELETE FROM auth_email_otps
          WHERE email = ${email} AND purpose = ${purpose} RETURNING *`,
      ).pipe(
        Effect.flatMap((row) =>
          Option.match(row, {
            onNone: () => Effect.succeedNone,
            onSome: (found) => Effect.asSome(rowToEmailOtp(found, "emailOtp.consume")),
          }),
        ),
      ),
    incrementAttempts: (email, purpose) =>
      Effect.gen(function* () {
        // Single atomic UPDATE + RETURNING avoids a read-modify-write race.
        const rows = yield* allRows(
          "emailOtp.incrementAttempts",
          sql<{ attempts: number }>`
            UPDATE auth_email_otps
              SET attempts = attempts + 1
            WHERE email = ${email} AND purpose = ${purpose}
            RETURNING attempts`,
        );

        // No row: another request consumed or exhausted the code.
        return Option.map(Array.head(rows), (row) => row.attempts);
      }),
    getFailures: (email, purpose) =>
      firstRow(
        "emailOtp.getFailures",
        sql<EmailOtpFailuresRow>`SELECT failures, last_failure_at FROM auth_email_otp_failures
          WHERE email = ${email} AND purpose = ${purpose}`,
      ).pipe(Effect.map(Option.map(rowToOtpFailures))),
    recordFailure: (email, purpose, at) =>
      Effect.gen(function* () {
        // One upsert + RETURNING: concurrent wrong codes are all counted.
        const row = yield* firstRow(
          "emailOtp.recordFailure",
          sql<EmailOtpFailuresRow>`
            INSERT INTO auth_email_otp_failures (email, purpose, failures, last_failure_at)
              VALUES (${email}, ${purpose}, 1, ${DateTime.toEpochMillis(at)})
            ON CONFLICT (email, purpose) DO UPDATE
              SET failures = auth_email_otp_failures.failures + 1,
                  last_failure_at = excluded.last_failure_at
            RETURNING failures, last_failure_at`,
        );
        if (Option.isNone(row)) {
          return yield* new Auth.Errors.AuthError({ message: "OTP failure count not returned" });
        }

        return rowToOtpFailures(row.value);
      }),
    clearFailures: (email, purpose) =>
      asVoid(
        "emailOtp.clearFailures",
        sql`DELETE FROM auth_email_otp_failures WHERE email = ${email} AND purpose = ${purpose}`,
      ),
  } satisfies typeof Auth.Email.EmailOtpStore.Service;
});

/**
 * `Auth.Email.EmailOtpUserStore` over the `auth_users` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeEmailOtpUserStore: Effect.Effect<
  typeof Auth.Email.EmailOtpUserStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users) => {
  return {
    createUser: (input) => users.create(input, "emailOtpUser.createUser"),
  } satisfies typeof Auth.Email.EmailOtpUserStore.Service;
});

// ---------------------------------------------------------------------------
// purgeExpired
// ---------------------------------------------------------------------------

/**
 * How many expired rows one {@link purgeExpired} run deleted, per table. The
 * companion tables (OAuth link states, WebAuthn ceremonies, second-factor attempt counts,
 * lockout attempt times) lose their orphaned rows in the same run, uncounted.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export interface PurgeExpiredResult {
  /** Rows deleted from `auth_sessions`: past their `expires_at`. */
  readonly sessions: number;
  /** Rows deleted from `auth_oauth_states`. */
  readonly oauthStates: number;
  /** Rows deleted from `auth_webauthn_challenges`. */
  readonly webauthnChallenges: number;
  /** Rows deleted from `auth_pending_multi_factor`. */
  readonly pendingMultiFactor: number;
  /** Rows deleted from `auth_email_verifications`. */
  readonly emailVerifications: number;
  /** Rows deleted from `auth_password_resets`. */
  readonly passwordResets: number;
  /** Rows deleted from `auth_magic_links`. */
  readonly magicLinks: number;
  /** Rows deleted from `auth_email_otps`. */
  readonly emailOtps: number;
  /** Rows deleted from `auth_email_otp_failures`: no wrong code for `otpFailureRetention`. */
  readonly emailOtpFailures: number;
  /** Rows deleted from `auth_rate_limits`: their window and block have both passed. */
  readonly rateLimits: number;
  /** Rows deleted from `auth_account_lockouts`: a lock that has ended, or an idle counter. */
  readonly accountLockouts: number;
}

/**
 * Delete every expired row from the `./sql` stores; requires `SqlClient`.
 *
 * No store deletes these rows on its own, and most are written for
 * unauthenticated requests: an OAuth state per authorize redirect, a WebAuthn
 * challenge per begin, a rate-limit row per key counted, a lockout row per
 * identifier tried, a code or link per send (the sends that hide whether an
 * account exists write one for any address). Schedule this from the host (a
 * cron trigger on Workers, a timer on a long-lived server) so the tables stay
 * bounded. Each table is one `DELETE`, run in turn, with expiry read from the
 * `Clock`.
 *
 * A purge changes no outcome; it only reclaims the space:
 *
 * - A session, OAuth state, WebAuthn challenge, pending second factor, email
 *   verification, password reset, magic link or email OTP goes once its
 *   `expires_at` is before now; the services already refuse it, and a row
 *   whose `expires_at` equals now is still accepted, so it stays. Expired
 *   sessions are purged too: `validateSession` refuses and deletes one anyway.
 * - A rate-limit row goes once its `reset_at` is not after now and its
 *   `blocked_until` is unset or not after now: the limiter then treats the key
 *   as one it has never seen.
 * - A token bucket (a row keyed `<key>#bucket`) goes the same way, once it
 *   would be full again: a full bucket and none are the same.
 * - An account-lockout row goes once its lock has ended (the next attempt would
 *   start again from 1), or, never locked, once its key has had no attempt for
 *   `accountLockoutRetention`. A row from before attempt times were recorded
 *   gets one at its first purge and is judged from then.
 * - An email-OTP failure budget goes once its latest wrong code is
 *   `otpFailureRetention` old: past the backoff cap the delay has fully
 *   decayed, so a fresh start buys nothing a patient caller lacked.
 *
 * {@link purgeExpiredWith} is the same purge with a cap on the rows each table
 * loses per run, and the two retentions.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const purgeExpired: Effect.Effect<
  PurgeExpiredResult,
  Auth.Errors.AuthError,
  SqlClient.SqlClient
> = Effect.suspend(() => purgeExpiredWith());

/**
 * Options for {@link purgeExpiredWith}.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export interface PurgeExpiredOptions {
  /**
   * The most rows the run deletes from each table. A positive integer;
   * omitted, every expired row goes, as {@link purgeExpired} does.
   */
  readonly limit?: number;
  /**
   * How long an email-OTP failure budget outlives its latest wrong code.
   * Default 25 hours: the default backoff cap (`backoff.maxDelay`, a day) and
   * an hour's margin. Keep it at least your `maxDelay`.
   */
  readonly otpFailureRetention?: Duration.Input;
  /**
   * How long an unlocked account-lockout counter outlives its key's latest
   * attempt. Default a day. Keep it at least the plugin's `lockoutDurationMs`.
   */
  readonly accountLockoutRetention?: Duration.Input;
}

/**
 * {@link PurgeExpiredOptions.otpFailureRetention}'s default.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const DEFAULT_OTP_FAILURE_RETENTION: Duration.Duration = Duration.hours(25);
/**
 * {@link PurgeExpiredOptions.accountLockoutRetention}'s default.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const DEFAULT_ACCOUNT_LOCKOUT_RETENTION: Duration.Duration = Duration.days(1);

const retentionMillis = (
  name: string,
  fallback: Duration.Duration,
  input?: Duration.Input,
): Effect.Effect<number, Auth.Errors.AuthError> => {
  const millis = Duration.toMillis(input ?? fallback);
  return Number.isFinite(millis) && millis >= 0
    ? Effect.succeed(millis)
    : Effect.fail(
        new Auth.Errors.AuthError({
          message: `purgeExpired ${name} must be a finite, non-negative duration`,
        }),
      );
};

/**
 * {@link purgeExpired} with options; requires `SqlClient`.
 *
 * With `limit`, each table's `DELETE` takes at most `limit` of its expired
 * rows (`DELETE … WHERE <expired> AND key IN (SELECT key … WHERE <expired> LIMIT n)`, which
 * SQLite, D1 and PostgreSQL all run), so one run's work is bounded: a Workers
 * cron tick with a CPU budget calls it once per tick, or loops until every
 * count in the result is `0`. Which expired rows a capped run takes is
 * unspecified. Omitting every option is {@link purgeExpired} exactly. A `limit`
 * that is not a positive integer, or a retention that is negative or
 * infinite, fails with `AuthError` before any statement runs.
 *
 * @example
 * ```ts
 * import * as Sql from "@thomasfosterau/effect-auth/sql"
 *
 * // One bounded tick: at most 500 rows from each table.
 * const tick = Sql.purgeExpiredWith({ limit: 500 })
 * ```
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const purgeExpiredWith = (
  options?: PurgeExpiredOptions,
): Effect.Effect<PurgeExpiredResult, Auth.Errors.AuthError, SqlClient.SqlClient> => {
  const limit = options?.limit;
  if (limit !== undefined && !(Number.isSafeInteger(limit) && limit > 0)) {
    return Effect.fail(
      new Auth.Errors.AuthError({
        message: `purgeExpired limit must be a positive integer, got ${String(limit)}`,
      }),
    );
  }
  return Effect.gen(function* () {
    const otpFailureRetention = yield* retentionMillis(
      "otpFailureRetention",
      DEFAULT_OTP_FAILURE_RETENTION,
      options?.otpFailureRetention,
    );
    const accountLockoutRetention = yield* retentionMillis(
      "accountLockoutRetention",
      DEFAULT_ACCOUNT_LOCKOUT_RETENTION,
      options?.accountLockoutRetention,
    );
    const sql = yield* SqlClient.SqlClient;
    const now = yield* Clock.currentTimeMillis;
    return yield* purgeTables(sql, {
      now,
      limit: Option.fromUndefinedOr(limit),
      otpFailuresBefore: now - otpFailureRetention,
      lockoutAttemptsBefore: now - accountLockoutRetention,
    });
  });
};

/**
 * One table's purge: every row matching `expired`, or with `limit` at most
 * that many of them, chosen by `key` (a column list, so a composite key
 * compares as a row value). Returns how many rows went.
 *
 * The capped form repeats `expired` in the outer `WHERE`: under PostgreSQL's
 * READ COMMITTED a row the subquery picked can be refreshed concurrently (a
 * rate-limit window reopened, an OTP re-issued for the same address), and the
 * `DELETE` rechecks only its own `WHERE` after waiting on the row lock. Without
 * the predicate it would delete the fresh row. An `expired` that names the
 * table itself (a correlated `NOT EXISTS`) resolves to the nearest `FROM`, so
 * it reads right in both places.
 */
const purgeTable = (
  sql: SqlClient.SqlClient,
  options: {
    readonly label: string;
    readonly table: string;
    readonly key: string;
    readonly expired: Statement.Fragment;
    readonly limit: Option.Option<number>;
  },
): Effect.Effect<number, Auth.Errors.AuthError> => {
  const table = sql.literal(options.table);
  const key = sql.literal(options.key);
  const statement = Option.match(options.limit, {
    onNone: () => sql`DELETE FROM ${table} WHERE ${options.expired} RETURNING ${key}`,
    onSome: (limit) =>
      sql`DELETE FROM ${table} WHERE (${options.expired}) AND (${key}) IN (SELECT ${key} FROM ${table} WHERE ${options.expired} LIMIT ${limit}) RETURNING ${key}`,
  });
  return allRows(options.label, statement).pipe(Effect.map((rows) => rows.length));
};

/** A purge of the rows whose `expires_at` is before `now`. */
const purgeByExpiresAt = (
  sql: SqlClient.SqlClient,
  table: string,
  key: string,
  now: number,
  limit: Option.Option<number>,
) =>
  purgeTable(sql, {
    label: `purgeExpired.${table}`,
    table,
    key,
    expired: sql`expires_at < ${now}`,
    limit,
  });

/** A purge of a companion table's rows whose parent row is gone. */
const purgeOrphans = (
  sql: SqlClient.SqlClient,
  table: string,
  parent: string,
  key: string,
  limit: Option.Option<number>,
) =>
  purgeTable(sql, {
    label: `purgeExpired.${table}`,
    table,
    key,
    expired: sql`NOT EXISTS (SELECT 1 FROM ${sql.literal(parent)} p WHERE p.${sql.literal(key)} = ${sql.literal(table)}.${sql.literal(key)})`,
    limit,
  });

const purgeTables = (
  sql: SqlClient.SqlClient,
  options: {
    readonly now: number;
    readonly limit: Option.Option<number>;
    readonly otpFailuresBefore: number;
    readonly lockoutAttemptsBefore: number;
  },
): Effect.Effect<PurgeExpiredResult, Auth.Errors.AuthError> => {
  const { now, limit } = options;
  // A lockout row from before attempt times were recorded starts its idle
  // clock here, so it is judged like any other from the next purge on.
  const seedLockoutAttempts = asVoid(
    "purgeExpired.auth_account_lockout_attempts",
    sql`INSERT INTO auth_account_lockout_attempts (key, last_attempt_at)
          SELECT l.key, ${now} FROM auth_account_lockouts l
          WHERE NOT EXISTS (SELECT 1 FROM auth_account_lockout_attempts a WHERE a.key = l.key)
          ${Option.match(limit, { onNone: () => sql``, onSome: (count) => sql`LIMIT ${count}` })}
          ON CONFLICT(key) DO NOTHING`,
  );
  return Effect.gen(function* () {
    const sessions = yield* purgeByExpiresAt(sql, "auth_sessions", "id", now, limit);
    const oauthStates = yield* purgeByExpiresAt(sql, "auth_oauth_states", "state", now, limit);
    yield* purgeOrphans(sql, "auth_oauth_state_links", "auth_oauth_states", "state", limit);
    const webauthnChallenges = yield* purgeByExpiresAt(
      sql,
      "auth_webauthn_challenges",
      "challenge",
      now,
      limit,
    );
    yield* purgeOrphans(
      sql,
      "auth_webauthn_challenge_ceremonies",
      "auth_webauthn_challenges",
      "challenge",
      limit,
    );
    const pendingMultiFactor = yield* purgeByExpiresAt(
      sql,
      "auth_pending_multi_factor",
      "token",
      now,
      limit,
    );
    yield* purgeOrphans(
      sql,
      "auth_pending_multi_factor_attempts",
      "auth_pending_multi_factor",
      "token",
      limit,
    );
    const emailVerifications = yield* purgeByExpiresAt(
      sql,
      "auth_email_verifications",
      "token",
      now,
      limit,
    );
    const passwordResets = yield* purgeByExpiresAt(
      sql,
      "auth_password_resets",
      "token",
      now,
      limit,
    );
    const magicLinks = yield* purgeByExpiresAt(sql, "auth_magic_links", "token", now, limit);
    const emailOtps = yield* purgeByExpiresAt(sql, "auth_email_otps", "email, purpose", now, limit);
    const emailOtpFailures = yield* purgeTable(sql, {
      label: "purgeExpired.auth_email_otp_failures",
      table: "auth_email_otp_failures",
      key: "email, purpose",
      expired: sql`last_failure_at < ${options.otpFailuresBefore}`,
      limit,
    });
    const rateLimits = yield* purgeTable(sql, {
      label: "purgeExpired.auth_rate_limits",
      table: "auth_rate_limits",
      key: "key",
      expired: sql`reset_at <= ${now} AND (blocked_until IS NULL OR blocked_until <= ${now})`,
      limit,
    });
    yield* seedLockoutAttempts;
    const accountLockouts = yield* purgeTable(sql, {
      label: "purgeExpired.auth_account_lockouts",
      table: "auth_account_lockouts",
      key: "key",
      expired: sql`(locked_until IS NOT NULL AND locked_until <= ${now})
        OR (locked_until IS NULL AND EXISTS (SELECT 1 FROM auth_account_lockout_attempts a
          WHERE a.key = auth_account_lockouts.key AND a.last_attempt_at < ${options.lockoutAttemptsBefore}))`,
      limit,
    });
    yield* purgeOrphans(
      sql,
      "auth_account_lockout_attempts",
      "auth_account_lockouts",
      "key",
      limit,
    );

    return {
      sessions,
      oauthStates,
      webauthnChallenges,
      pendingMultiFactor,
      emailVerifications,
      passwordResets,
      magicLinks,
      emailOtps,
      emailOtpFailures,
      rateLimits,
      accountLockouts,
    } satisfies PurgeExpiredResult;
  });
};

// ---------------------------------------------------------------------------
// MultiFactorStore + PendingMultiFactorStore
// ---------------------------------------------------------------------------

interface MultiFactorRow {
  readonly user_id: string;
  readonly secret: string;
  readonly backup_codes: string;
  readonly verified: number;
  readonly created_at: number;
  readonly last_used_counter: number | null;
}

const rowToMultiFactor = (
  row: MultiFactorRow,
): Effect.Effect<Auth.MultiFactor.MultiFactorRecord, Auth.Errors.AuthError> =>
  Effect.try({
    try: () => ({
      userId: row.user_id,
      secret: row.secret,
      backupCodes: decodeStringList(row.backup_codes),
      verified: row.verified !== 0,
      createdAt: DateTime.makeUnsafe(row.created_at),
      ...definedKeys({ lastUsedCounter: row.last_used_counter ?? undefined }),
    }),
    catch: (cause) => new Auth.Errors.AuthError({ message: "multiFactor decode failed", cause }),
  });

/** How many times `useBackupCode` re-reads after losing its compare-and-set to a concurrent change. */
const backupCodeRetries = 8;

/**
 * `Auth.MultiFactor.MultiFactorStore` over the `auth_multi_factor` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeMultiFactorStore: Effect.Effect<
  typeof Auth.MultiFactor.MultiFactorStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const read = (userId: string, label: string) =>
    firstRow(label, sql<MultiFactorRow>`SELECT * FROM auth_multi_factor WHERE user_id = ${userId}`);

  return {
    get: (userId) =>
      read(userId, "multiFactor.get").pipe(Effect.flatMap(decodeRow(rowToMultiFactor))),
    // Atomic single-statement upsert keyed by the user_id primary key.
    upsert: (record) =>
      asVoid(
        "multiFactor.upsert",
        sql`INSERT INTO auth_multi_factor (user_id, secret, backup_codes, verified, created_at, last_used_counter)
              VALUES (${record.userId}, ${record.secret}, ${encodeStringList(record.backupCodes)}, ${record.verified ? 1 : 0}, ${DateTime.toEpochMillis(record.createdAt)}, ${record.lastUsedCounter ?? null})
              ON CONFLICT(user_id) DO UPDATE SET
                secret = ${record.secret},
                backup_codes = ${encodeStringList(record.backupCodes)},
                verified = ${record.verified ? 1 : 0},
                created_at = ${DateTime.toEpochMillis(record.createdAt)},
                last_used_counter = ${record.lastUsedCounter ?? null}`,
      ).pipe(Effect.as(record)),
    delete: (userId) =>
      asVoid("multiFactor.delete", sql`DELETE FROM auth_multi_factor WHERE user_id = ${userId}`),
    // One compare-and-set: the counter moves only forward, on a
    // verified record that still exists.
    useTotpCounter: (userId, counter) =>
      firstRow(
        "multiFactor.useTotpCounter",
        sql<{ user_id: string }>`UPDATE auth_multi_factor SET last_used_counter = ${counter}
            WHERE user_id = ${userId} AND verified = 1
              AND (last_used_counter IS NULL OR last_used_counter < ${counter})
            RETURNING user_id`,
      ).pipe(Effect.map(Option.isSome)),
    // A compare-and-set on the stored list: the write lands only if
    // the list is still the one read. A concurrent change (another code
    // spent) moves it, and the read is retried while the code is still there.
    useBackupCode: (userId, codeHash) => {
      const attempt = (left: number): Effect.Effect<boolean, Auth.Errors.AuthError> =>
        firstRow(
          "multiFactor.useBackupCode",
          sql<{ backup_codes: string }>`SELECT backup_codes FROM auth_multi_factor
              WHERE user_id = ${userId} AND verified = 1`,
        ).pipe(
          Effect.flatMap(
            decodeRow((row) =>
              Effect.try({
                try: () => ({
                  stored: row.backup_codes,
                  codes: decodeStringList(row.backup_codes),
                }),
                catch: (cause) =>
                  new Auth.Errors.AuthError({ message: "multiFactor decode failed", cause }),
              }),
            ),
          ),
          Effect.flatMap((current) => {
            if (Option.isNone(current) || !current.value.codes.includes(codeHash)) {
              return Effect.succeed(false);
            }
            const { stored, codes } = current.value;
            const next = encodeStringList(codes.filter((code) => code !== codeHash));
            return firstRow(
              "multiFactor.useBackupCode",
              sql<{ user_id: string }>`UPDATE auth_multi_factor SET backup_codes = ${next}
                  WHERE user_id = ${userId} AND verified = 1 AND backup_codes = ${stored}
                  RETURNING user_id`,
            ).pipe(
              Effect.flatMap((updated) =>
                Option.isSome(updated)
                  ? Effect.succeed(true)
                  : left > 0
                    ? attempt(left - 1)
                    : Effect.fail(
                        new Auth.Errors.AuthError({
                          message: "multiFactor.useBackupCode contended",
                        }),
                      ),
              ),
            );
          }),
        );
      return attempt(backupCodeRetries);
    },
    // One compare-and-set: only the unverified enrolment the code was
    // checked against.
    confirm: (userId, secret, counter) =>
      firstRow(
        "multiFactor.confirm",
        sql<{
          user_id: string;
        }>`UPDATE auth_multi_factor SET verified = 1, last_used_counter = ${counter}
            WHERE user_id = ${userId} AND verified = 0 AND secret = ${secret}
            RETURNING user_id`,
      ).pipe(Effect.map(Option.isSome)),
    replaceBackupCodes: (userId, codeHashes) =>
      firstRow(
        "multiFactor.replaceBackupCodes",
        sql<{
          user_id: string;
        }>`UPDATE auth_multi_factor SET backup_codes = ${encodeStringList(codeHashes)}
            WHERE user_id = ${userId} AND verified = 1
            RETURNING user_id`,
      ).pipe(Effect.map(Option.isSome)),
    // One compare-and-set on the sealed value the service opened.
    resealSecret: (userId, expected, secret) =>
      firstRow(
        "multiFactor.resealSecret",
        sql<{
          user_id: string;
        }>`UPDATE auth_multi_factor SET secret = ${secret}
            WHERE user_id = ${userId} AND verified = 1 AND secret = ${expected}
            RETURNING user_id`,
      ).pipe(Effect.map(Option.isSome)),
  } satisfies typeof Auth.MultiFactor.MultiFactorStore.Service;
});

interface PendingMultiFactorRow {
  readonly token: string;
  readonly user_id: string;
  readonly expires_at: number;
  readonly created_at: number;
}

const rowToPendingMultiFactor = (
  row: PendingMultiFactorRow,
): Auth.MultiFactor.PendingMultiFactor => ({
  token: row.token,
  userId: row.user_id,
  expiresAt: DateTime.makeUnsafe(row.expires_at),
  createdAt: DateTime.makeUnsafe(row.created_at),
});

/**
 * `Auth.MultiFactor.PendingMultiFactorStore` over the `auth_pending_multi_factor` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makePendingMultiFactorStore: Effect.Effect<
  typeof Auth.MultiFactor.PendingMultiFactorStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const tx = makeTx(sql);
  return {
    create: (pending) =>
      asVoid(
        "pendingMultiFactor.create",
        sql`INSERT INTO auth_pending_multi_factor (token, user_id, expires_at, created_at)
            VALUES (${pending.token}, ${pending.userId}, ${DateTime.toEpochMillis(pending.expiresAt)}, ${DateTime.toEpochMillis(pending.createdAt)})`,
      ).pipe(Effect.as(pending)),
    get: (token) =>
      firstRow(
        "pendingMultiFactor.get",
        sql<PendingMultiFactorRow>`SELECT * FROM auth_pending_multi_factor WHERE token = ${token}`,
      ).pipe(Effect.map(Option.map(rowToPendingMultiFactor))),
    // One atomic statement: count the attempt only for a challenge that
    // exists, starting at 1 and incrementing in place after that.
    recordFailedAttempt: (token) =>
      firstRow(
        "pendingMultiFactor.recordFailedAttempt",
        sql<{ attempts: number }>`INSERT INTO auth_pending_multi_factor_attempts (token, attempts)
            SELECT token, 1 FROM auth_pending_multi_factor WHERE token = ${token}
            ON CONFLICT(token) DO UPDATE SET attempts = auth_pending_multi_factor_attempts.attempts + 1
            RETURNING attempts`,
      ).pipe(
        Effect.flatMap(
          Option.match({
            onNone: () =>
              Effect.fail(
                new Auth.Errors.AuthError({ message: "Pending multi-factor challenge not found" }),
              ),
            onSome: (row) => Effect.succeed(row.attempts),
          }),
        ),
      ),
    // The challenge goes in one `DELETE ... RETURNING`, so of
    // concurrent consumers only one gets it back; its count follows, as in
    // `delete`.
    consume: (token) =>
      tx(
        "pendingMultiFactor.consume",
        Effect.tap(
          firstRow(
            "pendingMultiFactor.consume",
            sql<PendingMultiFactorRow>`DELETE FROM auth_pending_multi_factor WHERE token = ${token} RETURNING *`,
          ).pipe(Effect.map(Option.map(rowToPendingMultiFactor))),
          () =>
            asVoid(
              "pendingMultiFactor.consume",
              sql`DELETE FROM auth_pending_multi_factor_attempts WHERE token = ${token}`,
            ),
        ),
      ),
    // The challenges go first, as in `delete`.
    deleteByUserId: (userId) =>
      tx(
        "pendingMultiFactor.deleteByUserId",
        Effect.flatMap(
          allRows(
            "pendingMultiFactor.deleteByUserId",
            sql<{
              token: string;
            }>`DELETE FROM auth_pending_multi_factor WHERE user_id = ${userId} RETURNING token`,
          ),
          (rows) =>
            Effect.forEach(
              rows,
              (row) =>
                asVoid(
                  "pendingMultiFactor.deleteByUserId",
                  sql`DELETE FROM auth_pending_multi_factor_attempts WHERE token = ${row.token}`,
                ),
              { concurrency: 1, discard: true },
            ),
        ),
      ),
    // The challenge goes first: interrupted in between (D1 has no
    // transactions), the leftover is an orphaned count, never a live
    // challenge whose count was reset.
    delete: (token) =>
      tx(
        "pendingMultiFactor.delete",
        Effect.andThen(
          asVoid(
            "pendingMultiFactor.delete",
            sql`DELETE FROM auth_pending_multi_factor WHERE token = ${token}`,
          ),
          asVoid(
            "pendingMultiFactor.delete",
            sql`DELETE FROM auth_pending_multi_factor_attempts WHERE token = ${token}`,
          ),
        ),
      ),
  } satisfies typeof Auth.MultiFactor.PendingMultiFactorStore.Service;
});

// ---------------------------------------------------------------------------
// IdentifierStore
// ---------------------------------------------------------------------------

interface IdentifierRow {
  readonly id: string;
  readonly user_id: string;
  readonly type: string;
  readonly value: string;
  readonly verified: number;
  readonly verified_at: number | null;
  readonly created_at: number;
}

const rowToIdentifier = (
  row: IdentifierRow,
  label: string,
): Effect.Effect<Auth.Identifier.Identifier, Auth.Errors.AuthError> =>
  Effect.all(
    {
      verifiedAt:
        row.verified_at != null
          ? Effect.asSome(msToDate(row.verified_at, label))
          : Effect.succeedNone,
      createdAt: msToDate(row.created_at, label),
      type: decodeIdentifierType(row.type, label),
    },
    { concurrency: 1 },
  ).pipe(
    Effect.map(({ verifiedAt, createdAt, type }) => ({
      id: row.id,
      userId: row.user_id,
      type,
      value: row.value,
      verified: row.verified !== 0,
      ...definedKeys({ verifiedAt: Option.isSome(verifiedAt) ? verifiedAt.value : undefined }),
      createdAt,
    })),
  );

/**
 * `Auth.Identifier.IdentifierStore` over the `auth_identifiers` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeIdentifierStore: Effect.Effect<
  typeof Auth.Identifier.IdentifierStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const withTx = makeTx(sql);

  const insert = (identifier: Auth.Identifier.Identifier, label: string) =>
    asVoid(
      label,
      sql`INSERT INTO auth_identifiers (id, user_id, type, value, verified, verified_at, created_at)
          VALUES (${identifier.id}, ${identifier.userId}, ${identifier.type}, ${identifier.value}, ${identifier.verified ? 1 : 0}, ${identifier.verifiedAt != null ? dateToMs(identifier.verifiedAt) : null}, ${dateToMs(identifier.createdAt)})`,
    ).pipe(Effect.as(identifier));

  return {
    getByValue: (type, value) =>
      firstRow(
        "identifier.getByValue",
        sql<IdentifierRow>`SELECT * FROM auth_identifiers WHERE type = ${type} AND value = ${value}`,
      ).pipe(Effect.flatMap(decodeRow((row) => rowToIdentifier(row, "identifier.getByValue")))),

    listByUser: (userId) =>
      allRows(
        "identifier.listByUser",
        sql<IdentifierRow>`SELECT * FROM auth_identifiers WHERE user_id = ${userId} ORDER BY created_at ASC`,
      ).pipe(
        Effect.flatMap((rows) =>
          Effect.forEach(rows, (row) => rowToIdentifier(row, "identifier.listByUser"), {
            concurrency: 1,
          }),
        ),
      ),

    create: (identifier) => insert(identifier, "identifier.create"),

    // Claim, then release, in one transaction. A `to` another user holds fails
    // the INSERT on the `(type, value)` unique index and rolls back, so `from`
    // stays. The release is a compare-and-swap: the DELETE matches `from` by id,
    // user, type and value, so a `from` that is gone (another replace released
    // it first) deletes nothing, the claim is removed again and the call
    // resolves to `None`. On PostgreSQL a concurrent second DELETE waits for the
    // first to commit and then matches nothing (at PostgreSQL's default READ
    // COMMITTED isolation; stricter levels fail with a serialization error,
    // surfaced as `AuthError`), so of two replaces of one `from` one succeeds.
    // D1 has no transactions: the statements autocommit in the same order, so
    // a failure between them leaves both rows, never neither, and the removal
    // of a stale claim is a statement of its own.
    replace: (from, to) => {
      const invalid = Auth.Identifier.replaceInputError(from, to);
      if (Option.isSome(invalid)) return Effect.fail(invalid.value);
      return withTx(
        "identifier.replace",
        Effect.gen(function* () {
          yield* insert(to, "identifier.replace");
          const released = yield* allRows(
            "identifier.replace",
            sql<{
              readonly id: string;
            }>`DELETE FROM auth_identifiers WHERE id = ${from.id} AND user_id = ${from.userId} AND type = ${from.type} AND value = ${from.value} RETURNING id`,
          );
          if (Array.isReadonlyArrayNonEmpty(released)) return Option.some(to);
          // `from` was not held: take the claim back. A DELETE rather than a
          // ROLLBACK, so D1, where a ROLLBACK does nothing, ends unchanged too.
          yield* asVoid(
            "identifier.replace.undo",
            sql`DELETE FROM auth_identifiers WHERE id = ${to.id}`,
          );

          return Option.none();
        }),
      );
    },

    setVerified: (id, verifiedAt) =>
      Effect.gen(function* () {
        yield* asVoid(
          "identifier.setVerified",
          sql`UPDATE auth_identifiers SET verified = 1, verified_at = ${dateToMs(verifiedAt)} WHERE id = ${id}`,
        );
        return yield* firstRow(
          "identifier.setVerified",
          sql<IdentifierRow>`SELECT * FROM auth_identifiers WHERE id = ${id}`,
        ).pipe(Effect.flatMap(decodeRow((row) => rowToIdentifier(row, "identifier.setVerified"))));
      }),

    delete: (id) => asVoid("identifier.delete", sql`DELETE FROM auth_identifiers WHERE id = ${id}`),

    deleteByUser: (userId) =>
      asVoid(
        "identifier.deleteByUser",
        sql`DELETE FROM auth_identifiers WHERE user_id = ${userId}`,
      ),
  } satisfies typeof Auth.Identifier.IdentifierStore.Service;
});

// ---------------------------------------------------------------------------
// AccountLockoutStore
// ---------------------------------------------------------------------------

interface AccountLockoutRow {
  readonly key: string;
  readonly failures: number;
  readonly locked_until: number | null;
}

const rowToLockout = (row: AccountLockoutRow): Auth.Plugins.AccountLockoutRecord =>
  row.locked_until == null
    ? { failures: row.failures }
    : { failures: row.failures, lockedUntil: row.locked_until };

/**
 * `Auth.Plugins.AccountLockoutStore` over the `auth_account_lockouts` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeAccountLockoutStore: Effect.Effect<
  typeof Auth.Plugins.AccountLockoutStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  return {
    get: (key) =>
      firstRow(
        "accountLockout.get",
        sql<AccountLockoutRow>`SELECT * FROM auth_account_lockouts WHERE key = ${key}`,
      ).pipe(Effect.map(Option.map(rowToLockout))),
    // The whole transition is one statement, so concurrent attempts can't
    // lose increments: an active lock is returned unchanged; an expired lock
    // (or missing row) resets to 1; otherwise increment; crossing the
    // threshold sets locked_until.
    registerAttempt: (key, { maxAttempts, lockoutDurationMs, now }) =>
      Effect.gen(function* () {
        const lockedUntil = now + lockoutDurationMs;
        const rows = yield* allRows(
          "accountLockout.registerAttempt",
          sql<AccountLockoutRow>`
            INSERT INTO auth_account_lockouts (key, failures, locked_until)
              VALUES (${key}, 1, ${1 >= maxAttempts ? lockedUntil : null})
              ON CONFLICT(key) DO UPDATE SET
                failures = CASE
                  WHEN auth_account_lockouts.locked_until IS NOT NULL AND auth_account_lockouts.locked_until > ${now} THEN auth_account_lockouts.failures
                  WHEN auth_account_lockouts.locked_until IS NOT NULL AND auth_account_lockouts.locked_until <= ${now} THEN 1
                  ELSE auth_account_lockouts.failures + 1 END,
                locked_until = CASE
                  WHEN auth_account_lockouts.locked_until IS NOT NULL AND auth_account_lockouts.locked_until > ${now} THEN auth_account_lockouts.locked_until
                  WHEN (CASE
                    WHEN auth_account_lockouts.locked_until IS NOT NULL AND auth_account_lockouts.locked_until <= ${now} THEN 1
                    ELSE auth_account_lockouts.failures + 1 END) >= ${maxAttempts} THEN ${lockedUntil}
                  ELSE NULL END
              RETURNING key, failures, locked_until`,
        );
        const row = rows[0];
        if (row === undefined) {
          return yield* new Auth.Errors.AuthError({
            message: "accountLockout.registerAttempt returned no row",
          });
        }
        // Only `purgeExpired` reads this, to tell an idle counter from a live one.
        yield* asVoid(
          "accountLockout.registerAttempt",
          sql`INSERT INTO auth_account_lockout_attempts (key, last_attempt_at) VALUES (${key}, ${now})
                ON CONFLICT(key) DO UPDATE SET last_attempt_at = excluded.last_attempt_at`,
        );

        return rowToLockout(row);
      }),
    delete: (key) =>
      Effect.andThen(
        asVoid("accountLockout.delete", sql`DELETE FROM auth_account_lockouts WHERE key = ${key}`),
        asVoid(
          "accountLockout.delete",
          sql`DELETE FROM auth_account_lockout_attempts WHERE key = ${key}`,
        ),
      ),
  } satisfies typeof Auth.Plugins.AccountLockoutStore.Service;
});

// ---------------------------------------------------------------------------
// ApiKeyStore
// ---------------------------------------------------------------------------

interface ApiKeyRow {
  readonly id: string;
  readonly name: string | null;
  readonly prefix: string | null;
  readonly start: string;
  readonly key_hash: string;
  readonly user_id: string;
  readonly enabled: number;
  readonly expires_at: number | null;
  readonly last_used_at: number | null;
  readonly permissions: string | null;
  readonly metadata: string | null;
  readonly remaining: number | null;
  readonly refill_amount: number | null;
  readonly refill_interval: number | null;
  readonly refill_max: number | null;
  readonly last_refill_at: number | null;
  readonly rate_limit_max_requests: number | null;
  readonly rate_limit_window_ms: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

const rowToApiKey = (row: ApiKeyRow): Effect.Effect<Auth.ApiKey.ApiKey, Auth.Errors.AuthError> =>
  Effect.try({
    try: () => ({
      id: row.id,
      ...definedKeys({ name: row.name ?? undefined, prefix: row.prefix ?? undefined }),
      start: row.start,
      keyHash: row.key_hash,
      userId: row.user_id,
      enabled: row.enabled !== 0,
      ...definedKeys({
        expiresAt: row.expires_at == null ? undefined : DateTime.makeUnsafe(row.expires_at),
        lastUsedAt: row.last_used_at == null ? undefined : DateTime.makeUnsafe(row.last_used_at),
        permissions: row.permissions != null ? decodePermissions(row.permissions) : undefined,
      }),
      metadata: row.metadata != null ? decodeAttributesJson(row.metadata) : {},
      ...definedKeys({
        remaining: row.remaining ?? undefined,
        refillAmount: row.refill_amount ?? undefined,
        refillInterval: row.refill_interval ?? undefined,
        refillMax: row.refill_max ?? undefined,
        lastRefillAt:
          row.last_refill_at == null ? undefined : DateTime.makeUnsafe(row.last_refill_at),
      }),
      ...definedKeys({
        rateLimit:
          row.rate_limit_max_requests != null && row.rate_limit_window_ms != null
            ? { maxRequests: row.rate_limit_max_requests, windowMs: row.rate_limit_window_ms }
            : undefined,
      }),
      createdAt: DateTime.makeUnsafe(row.created_at),
      updatedAt: DateTime.makeUnsafe(row.updated_at),
    }),
    catch: (cause) => new Auth.Errors.AuthError({ message: "api key decode failed", cause }),
  });

/**
 * `Auth.ApiKey.ApiKeyStore` over the `auth_api_keys` table; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeApiKeyStore: Effect.Effect<
  typeof Auth.ApiKey.ApiKeyStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const getById = (id: string, label: string) =>
    firstRow(label, sql<ApiKeyRow>`SELECT * FROM auth_api_keys WHERE id = ${id}`).pipe(
      Effect.flatMap(decodeRow(rowToApiKey)),
    );

  return {
    create: (apiKey) =>
      asVoid(
        "apiKey.create",
        sql`INSERT INTO auth_api_keys (id, name, prefix, start, key_hash, user_id, enabled, expires_at, last_used_at, permissions, metadata, remaining, refill_amount, refill_interval, refill_max, last_refill_at, rate_limit_max_requests, rate_limit_window_ms, created_at, updated_at)
              VALUES (${apiKey.id}, ${apiKey.name ?? null}, ${apiKey.prefix ?? null}, ${apiKey.start}, ${apiKey.keyHash}, ${apiKey.userId}, ${apiKey.enabled ? 1 : 0}, ${apiKey.expiresAt === undefined ? null : DateTime.toEpochMillis(apiKey.expiresAt)}, ${apiKey.lastUsedAt === undefined ? null : DateTime.toEpochMillis(apiKey.lastUsedAt)}, ${apiKey.permissions ? encodePermissions(apiKey.permissions) : null}, ${encodeAttributes(apiKey.metadata)}, ${apiKey.remaining ?? null}, ${apiKey.refillAmount ?? null}, ${apiKey.refillInterval ?? null}, ${apiKey.refillMax ?? null}, ${apiKey.lastRefillAt === undefined ? null : DateTime.toEpochMillis(apiKey.lastRefillAt)}, ${apiKey.rateLimit?.maxRequests ?? null}, ${apiKey.rateLimit?.windowMs ?? null}, ${DateTime.toEpochMillis(apiKey.createdAt)}, ${DateTime.toEpochMillis(apiKey.updatedAt)})`,
      ).pipe(Effect.as(apiKey)),
    get: (id) => getById(id, "apiKey.get"),
    getByHash: (keyHash) =>
      firstRow(
        "apiKey.getByHash",
        sql<ApiKeyRow>`SELECT * FROM auth_api_keys WHERE key_hash = ${keyHash}`,
      ).pipe(Effect.flatMap(decodeRow(rowToApiKey))),
    // Only the columns `changes` names move, so a concurrent `recordUse`
    // keeps what it spent.
    update: (id, changes) => {
      const columns = [
        ...(changes.name !== undefined ? [sql`name = ${changes.name}`] : []),
        ...(changes.enabled !== undefined ? [sql`enabled = ${changes.enabled ? 1 : 0}`] : []),
        ...(changes.expiresAt !== undefined
          ? [sql`expires_at = ${DateTime.toEpochMillis(changes.expiresAt)}`]
          : []),
        ...(changes.permissions !== undefined
          ? [sql`permissions = ${encodePermissions(changes.permissions)}`]
          : []),
        ...(changes.metadata !== undefined
          ? [sql`metadata = ${encodeAttributes(changes.metadata)}`]
          : []),
        ...(changes.remaining !== undefined ? [sql`remaining = ${changes.remaining}`] : []),
        ...(changes.refillAmount !== undefined
          ? [sql`refill_amount = ${changes.refillAmount}`]
          : []),
        ...(changes.refillInterval !== undefined
          ? [sql`refill_interval = ${changes.refillInterval}`]
          : []),
        ...(changes.refillMax !== undefined ? [sql`refill_max = ${changes.refillMax}`] : []),
        ...(changes.lastRefillAt !== undefined
          ? [sql`last_refill_at = ${DateTime.toEpochMillis(changes.lastRefillAt)}`]
          : []),
        ...(changes.rateLimit !== undefined
          ? [
              sql`rate_limit_max_requests = ${changes.rateLimit.maxRequests}`,
              sql`rate_limit_window_ms = ${changes.rateLimit.windowMs}`,
            ]
          : []),
        sql`updated_at = ${DateTime.toEpochMillis(changes.updatedAt)}`,
      ];
      return firstRow(
        "apiKey.update",
        sql<ApiKeyRow>`UPDATE auth_api_keys SET ${sql.csv(columns)} WHERE id = ${id} RETURNING *`,
      ).pipe(Effect.flatMap(decodeRow(rowToApiKey)));
    },
    // One `UPDATE … RETURNING`: only the usage columns move, so a
    // concurrent owner edit survives, and the `WHERE` is the whole check, so
    // of concurrent uses of a key with one use left exactly one matches.
    recordUse: (id, use) => {
      const refill = use.refill;
      const topped =
        refill === undefined
          ? sql`remaining`
          : refill.max === undefined
            ? sql`remaining + ${refill.amount}`
            : sql`CASE WHEN remaining + ${refill.amount} > ${refill.max} THEN ${refill.max} ELSE remaining + ${refill.amount} END`;
      return firstRow(
        "apiKey.recordUse",
        sql<ApiKeyRow>`UPDATE auth_api_keys SET
              remaining = ${topped} - 1,
              ${refill === undefined ? sql`` : sql`last_refill_at = ${DateTime.toEpochMillis(refill.to)},`}
              last_used_at = ${DateTime.toEpochMillis(use.usedAt)},
              updated_at = ${DateTime.toEpochMillis(use.usedAt)}
            WHERE id = ${id}
              AND enabled = 1
              AND (expires_at IS NULL OR expires_at >= ${DateTime.toEpochMillis(use.usedAt)})
              AND (remaining IS NULL OR ${topped} > 0)
              ${refill === undefined ? sql`` : sql`AND last_refill_at = ${DateTime.toEpochMillis(refill.from)}`}
            RETURNING *`,
      ).pipe(Effect.flatMap(decodeRow(rowToApiKey)));
    },
    delete: (id) => asVoid("apiKey.delete", sql`DELETE FROM auth_api_keys WHERE id = ${id}`),
    listByUserId: (userId) =>
      allRows(
        "apiKey.listByUserId",
        sql<ApiKeyRow>`SELECT * FROM auth_api_keys WHERE user_id = ${userId}`,
      ).pipe(
        Effect.flatMap((rows) =>
          Effect.forEach(rows, (row) => rowToApiKey(row), { concurrency: 1 }),
        ),
      ),
    deleteByUserId: (userId) =>
      asVoid("apiKey.deleteByUserId", sql`DELETE FROM auth_api_keys WHERE user_id = ${userId}`),
  } satisfies typeof Auth.ApiKey.ApiKeyStore.Service;
});

// ---------------------------------------------------------------------------
// The organization stores + OrganizationDomainStore
// ---------------------------------------------------------------------------

const decodeMemberStatus = decodeColumn<Auth.Organization.MemberStatus>(
  Schema.Literals(["active", "inactive"]),
);
const decodeInvitationStatus = decodeColumn<Auth.Organization.InvitationStatus>(
  Schema.Literals(["pending", "accepted", "rejected", "canceled"]),
);
const decodeVerificationState = decodeColumn<Auth.Organization.DomainVerificationState>(
  Schema.Literals(["pending", "verified", "failed"]),
);
const decodeVerificationStrategy = decodeColumn<Auth.Organization.DomainVerificationStrategy>(
  Schema.Literals(["dns", "manual"]),
);

/** A stored string-list column back to its array; a corrupt value fails as an `AuthError`. */
const decodeStringListColumn = (
  text: string,
  label: string,
): Effect.Effect<ReadonlyArray<string>, Auth.Errors.AuthError> =>
  Effect.try({
    try: () => decodeStringList(text),
    catch: (cause) =>
      new Auth.Errors.AuthError({ message: `${label}: stored list did not decode`, cause }),
  });

/** A row list decoded one row at a time. */
const decodeRows =
  <A, B>(decode: (row: A) => Effect.Effect<B, Auth.Errors.AuthError>) =>
  (rows: ReadonlyArray<A>): Effect.Effect<ReadonlyArray<B>, Auth.Errors.AuthError> =>
    Effect.forEach(rows, decode, { concurrency: 1 });

interface OrganizationRow {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly logo: string | null;
  readonly metadata: string;
  readonly default_role: string | null;
  readonly jit_provisioning: number | null;
  readonly created_at: number;
}

const rowToOrganization =
  (label: string) =>
  (row: OrganizationRow): Effect.Effect<Auth.Organization.Organization, Auth.Errors.AuthError> =>
    decodeAttributes(row.metadata, label).pipe(
      Effect.map((metadata) => ({
        id: row.id,
        name: row.name,
        slug: row.slug,
        metadata,
        createdAt: DateTime.makeUnsafe(row.created_at),
        ...definedKeys({
          logo: row.logo ?? undefined,
          defaultRole: row.default_role ?? undefined,
          jitProvisioning: row.jit_provisioning == null ? undefined : row.jit_provisioning !== 0,
        }),
      })),
    );

interface MemberRow {
  readonly id: string;
  readonly organization_id: string;
  readonly user_id: string;
  readonly role: string;
  readonly status: string | null;
  readonly previous_role: string | null;
  readonly created_at: number;
}

const rowToMember =
  (label: string) =>
  (row: MemberRow): Effect.Effect<Auth.Organization.Member, Auth.Errors.AuthError> =>
    Effect.transposeOption(
      Option.map(Option.fromNullishOr(row.status), (status) => decodeMemberStatus(status, label)),
    ).pipe(
      Effect.map((status) => ({
        id: row.id,
        organizationId: row.organization_id,
        userId: row.user_id,
        role: row.role,
        createdAt: DateTime.makeUnsafe(row.created_at),
        ...definedKeys({
          status: Option.getOrUndefined(status),
          previousRole: row.previous_role ?? undefined,
        }),
      })),
    );

/** Members read by `statement`, decoded. */
const listMemberRows = (
  label: string,
  statement: Effect.Effect<ReadonlyArray<MemberRow>, SqlError.SqlError>,
) => allRows(label, statement).pipe(Effect.flatMap(decodeRows(rowToMember(label))));

interface InvitationRow {
  readonly id: string;
  readonly organization_id: string;
  readonly email: string;
  readonly token_hash: string;
  readonly role: string;
  readonly status: string;
  readonly inviter_id: string;
  readonly expires_at: number;
  readonly created_at: number;
  readonly sent_at: number | null;
}

const rowToInvitation =
  (label: string) =>
  (row: InvitationRow): Effect.Effect<Auth.Organization.Invitation, Auth.Errors.AuthError> =>
    decodeInvitationStatus(row.status, label).pipe(
      Effect.map((status) => ({
        id: row.id,
        organizationId: row.organization_id,
        email: row.email,
        tokenHash: row.token_hash,
        role: row.role,
        status,
        inviterId: row.inviter_id,
        expiresAt: DateTime.makeUnsafe(row.expires_at),
        createdAt: DateTime.makeUnsafe(row.created_at),
        ...definedKeys({
          sentAt: row.sent_at == null ? undefined : DateTime.makeUnsafe(row.sent_at),
        }),
      })),
    );

interface TeamRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly created_at: number;
  readonly updated_at: number;
}

const rowToTeam = (row: TeamRow): Auth.Organization.Team => ({
  id: row.id,
  organizationId: row.organization_id,
  name: row.name,
  createdAt: DateTime.makeUnsafe(row.created_at),
  updatedAt: DateTime.makeUnsafe(row.updated_at),
});

interface TeamMemberRow {
  readonly id: string;
  readonly team_id: string;
  readonly user_id: string;
  readonly created_at: number;
}

const rowToTeamMember = (row: TeamMemberRow): Auth.Organization.TeamMember => ({
  id: row.id,
  teamId: row.team_id,
  userId: row.user_id,
  createdAt: DateTime.makeUnsafe(row.created_at),
});

interface OrgRoleRow {
  readonly id: string;
  readonly organization_id: string;
  readonly role: string;
  readonly permissions: string;
  readonly created_at: number;
  readonly updated_at: number;
}

const rowToOrgRole =
  (label: string) =>
  (row: OrgRoleRow): Effect.Effect<Auth.Organization.OrgRole, Auth.Errors.AuthError> =>
    decodeStringListColumn(row.permissions, label).pipe(
      Effect.map((permissions) => ({
        id: row.id,
        organizationId: row.organization_id,
        role: row.role,
        permissions,
        createdAt: DateTime.makeUnsafe(row.created_at),
        updatedAt: DateTime.makeUnsafe(row.updated_at),
      })),
    );

/**
 * The five `Auth.Organization.OrganizationStores` over `auth_organizations`,
 * `auth_organization_members`, `auth_organization_invitations`, `auth_teams`,
 * `auth_team_members` and `auth_organization_roles`; requires `SqlClient`.
 * `deleteOrganization` and `deleteTeam` delete the rows beneath first and the
 * parent last, in one transaction, so a retry after an interrupted D1 batch
 * finishes the cascade. `deleteOrganization` also releases the organization's
 * `auth_organization_domains` claims.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeOrganizationStore: Effect.Effect<
  Auth.Organization.OrganizationStoresImplementation,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const tx = makeTx(sql);

  const getMember = (label: string, where: Statement.Fragment) =>
    firstRow(label, sql<MemberRow>`SELECT * FROM auth_organization_members WHERE ${where}`).pipe(
      Effect.flatMap(decodeRow(rowToMember(label))),
    );

  const getOrganization = (label: string, where: Statement.Fragment) =>
    firstRow(label, sql<OrganizationRow>`SELECT * FROM auth_organizations WHERE ${where}`).pipe(
      Effect.flatMap(decodeRow(rowToOrganization(label))),
    );

  const listInvitations = (label: string, where: Statement.Fragment) =>
    allRows(
      label,
      sql<InvitationRow>`SELECT * FROM auth_organization_invitations WHERE ${where} ORDER BY created_at, id`,
    ).pipe(Effect.flatMap(decodeRows(rowToInvitation(label))));

  const getOrgRole = (label: string, where: Statement.Fragment) =>
    firstRow(label, sql<OrgRoleRow>`SELECT * FROM auth_organization_roles WHERE ${where}`).pipe(
      Effect.flatMap(decodeRow(rowToOrgRole(label))),
    );

  return {
    createOrganization: (organization) =>
      asVoid(
        "organization.createOrganization",
        sql`INSERT INTO auth_organizations (id, name, slug, logo, metadata, default_role, jit_provisioning, created_at)
            VALUES (${organization.id}, ${organization.name}, ${organization.slug}, ${organization.logo ?? null}, ${encodeAttributes(organization.metadata)}, ${organization.defaultRole ?? null}, ${organization.jitProvisioning === undefined ? null : organization.jitProvisioning ? 1 : 0}, ${DateTime.toEpochMillis(organization.createdAt)})`,
      ).pipe(Effect.as(organization)),
    getOrganizationById: (organizationId) =>
      getOrganization("organization.getOrganizationById", sql`id = ${organizationId}`),
    getOrganizationBySlug: (slug) =>
      getOrganization("organization.getOrganizationBySlug", sql`slug = ${slug}`),
    updateOrganization: (organization) =>
      asVoid(
        "organization.updateOrganization",
        sql`UPDATE auth_organizations SET
              name = ${organization.name},
              slug = ${organization.slug},
              logo = ${organization.logo ?? null},
              metadata = ${encodeAttributes(organization.metadata)},
              default_role = ${organization.defaultRole ?? null},
              jit_provisioning = ${organization.jitProvisioning === undefined ? null : organization.jitProvisioning ? 1 : 0}
            WHERE id = ${organization.id}`,
      ).pipe(Effect.as(organization)),
    deleteOrganization: (organizationId) =>
      tx(
        "organization.deleteOrganization",
        Effect.all(
          [
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_team_members WHERE team_id IN (SELECT id FROM auth_teams WHERE organization_id = ${organizationId})`,
            ),
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_teams WHERE organization_id = ${organizationId}`,
            ),
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_organization_members WHERE organization_id = ${organizationId}`,
            ),
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_organization_invitations WHERE organization_id = ${organizationId}`,
            ),
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_organization_roles WHERE organization_id = ${organizationId}`,
            ),
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_organization_domains WHERE organization_id = ${organizationId}`,
            ),
            asVoid(
              "organization.deleteOrganization",
              sql`DELETE FROM auth_organizations WHERE id = ${organizationId}`,
            ),
          ],
          { concurrency: 1, discard: true },
        ),
      ),

    createMember: (member) =>
      asVoid(
        "organization.createMember",
        sql`INSERT INTO auth_organization_members (id, organization_id, user_id, role, status, previous_role, created_at)
            VALUES (${member.id}, ${member.organizationId}, ${member.userId}, ${member.role}, ${member.status ?? null}, ${member.previousRole ?? null}, ${DateTime.toEpochMillis(member.createdAt)})`,
      ).pipe(Effect.as(member)),
    getMember: (organizationId, userId) =>
      getMember(
        "organization.getMember",
        sql`organization_id = ${organizationId} AND user_id = ${userId}`,
      ),
    getMemberById: (memberId) => getMember("organization.getMemberById", sql`id = ${memberId}`),
    updateMember: (member) =>
      asVoid(
        "organization.updateMember",
        sql`UPDATE auth_organization_members SET
              organization_id = ${member.organizationId},
              user_id = ${member.userId},
              role = ${member.role},
              status = ${member.status ?? null},
              previous_role = ${member.previousRole ?? null}
            WHERE id = ${member.id}`,
      ).pipe(Effect.as(member)),
    deleteMember: (memberId) =>
      asVoid(
        "organization.deleteMember",
        sql`DELETE FROM auth_organization_members WHERE id = ${memberId}`,
      ),
    listMembersByOrganization: (organizationId) =>
      listMemberRows(
        "organization.listMembersByOrganization",
        sql<MemberRow>`SELECT * FROM auth_organization_members WHERE organization_id = ${organizationId} ORDER BY created_at, id`,
      ),
    listMembersByUser: (userId) =>
      listMemberRows(
        "organization.listMembersByUser",
        sql<MemberRow>`SELECT * FROM auth_organization_members WHERE user_id = ${userId} ORDER BY created_at, id`,
      ),
    countMembersByOrganization: (organizationId) =>
      firstRow(
        "organization.countMembersByOrganization",
        sql<{
          readonly total: number;
        }>`SELECT CAST(COUNT(*) AS INTEGER) AS total FROM auth_organization_members WHERE organization_id = ${organizationId}`,
      ).pipe(Effect.map(Option.match({ onNone: () => 0, onSome: (row) => row.total }))),
    listMembersByOrganizationPage: (organizationId, page) =>
      listMemberRows(
        "organization.listMembersByOrganizationPage",
        sql<MemberRow>`SELECT * FROM auth_organization_members WHERE organization_id = ${organizationId}
          ORDER BY created_at, id
          LIMIT ${Math.max(0, Math.trunc(page.limit))} OFFSET ${Math.max(0, Math.trunc(page.offset))}`,
      ),

    createInvitation: (invitation) =>
      asVoid(
        "organization.createInvitation",
        sql`INSERT INTO auth_organization_invitations (id, organization_id, email, token_hash, role, status, inviter_id, expires_at, created_at, sent_at)
            VALUES (${invitation.id}, ${invitation.organizationId}, ${invitation.email}, ${invitation.tokenHash}, ${invitation.role}, ${invitation.status}, ${invitation.inviterId}, ${DateTime.toEpochMillis(invitation.expiresAt)}, ${DateTime.toEpochMillis(invitation.createdAt)}, ${invitation.sentAt === undefined ? null : DateTime.toEpochMillis(invitation.sentAt)})`,
      ).pipe(Effect.as(invitation)),
    getInvitation: (invitationId) =>
      firstRow(
        "organization.getInvitation",
        sql<InvitationRow>`SELECT * FROM auth_organization_invitations WHERE id = ${invitationId}`,
      ).pipe(Effect.flatMap(decodeRow(rowToInvitation("organization.getInvitation")))),
    updateInvitation: (invitation) =>
      asVoid(
        "organization.updateInvitation",
        sql`UPDATE auth_organization_invitations SET
              organization_id = ${invitation.organizationId},
              email = ${invitation.email},
              token_hash = ${invitation.tokenHash},
              role = ${invitation.role},
              status = ${invitation.status},
              inviter_id = ${invitation.inviterId},
              expires_at = ${DateTime.toEpochMillis(invitation.expiresAt)},
              sent_at = ${invitation.sentAt === undefined ? null : DateTime.toEpochMillis(invitation.sentAt)}
            WHERE id = ${invitation.id}`,
      ).pipe(Effect.as(invitation)),
    listInvitationsByOrganization: (organizationId) =>
      listInvitations(
        "organization.listInvitationsByOrganization",
        sql`organization_id = ${organizationId}`,
      ),
    listInvitationsByEmail: (email) =>
      listInvitations("organization.listInvitationsByEmail", sql`email = ${email}`),

    createTeam: (team) =>
      asVoid(
        "organization.createTeam",
        sql`INSERT INTO auth_teams (id, organization_id, name, created_at, updated_at)
            VALUES (${team.id}, ${team.organizationId}, ${team.name}, ${DateTime.toEpochMillis(team.createdAt)}, ${DateTime.toEpochMillis(team.updatedAt)})`,
      ).pipe(Effect.as(team)),
    getTeam: (teamId) =>
      firstRow(
        "organization.getTeam",
        sql<TeamRow>`SELECT * FROM auth_teams WHERE id = ${teamId}`,
      ).pipe(Effect.map(Option.map(rowToTeam))),
    updateTeam: (team) =>
      firstRow(
        "organization.updateTeam",
        sql<TeamRow>`UPDATE auth_teams SET
              organization_id = ${team.organizationId},
              name = ${team.name},
              created_at = ${DateTime.toEpochMillis(team.createdAt)},
              updated_at = ${DateTime.toEpochMillis(team.updatedAt)}
            WHERE id = ${team.id}
            RETURNING *`,
      ).pipe(Effect.map(Option.map(rowToTeam))),
    deleteTeam: (teamId) =>
      tx(
        "organization.deleteTeam",
        Effect.all(
          [
            asVoid(
              "organization.deleteTeam",
              sql`DELETE FROM auth_team_members WHERE team_id = ${teamId}`,
            ),
            asVoid("organization.deleteTeam", sql`DELETE FROM auth_teams WHERE id = ${teamId}`),
          ],
          { concurrency: 1, discard: true },
        ),
      ),
    listTeams: (organizationId) =>
      allRows(
        "organization.listTeams",
        sql<TeamRow>`SELECT * FROM auth_teams WHERE organization_id = ${organizationId} ORDER BY created_at, id`,
      ).pipe(Effect.map(Array.map(rowToTeam))),

    addTeamMember: (teamMember) =>
      asVoid(
        "organization.addTeamMember",
        sql`INSERT INTO auth_team_members (id, team_id, user_id, created_at)
            VALUES (${teamMember.id}, ${teamMember.teamId}, ${teamMember.userId}, ${DateTime.toEpochMillis(teamMember.createdAt)})`,
      ).pipe(Effect.as(teamMember)),
    getTeamMemberById: (teamMemberId) =>
      firstRow(
        "organization.getTeamMemberById",
        sql<TeamMemberRow>`SELECT * FROM auth_team_members WHERE id = ${teamMemberId}`,
      ).pipe(Effect.map(Option.map(rowToTeamMember))),
    removeTeamMember: (teamId, userId) =>
      asVoid(
        "organization.removeTeamMember",
        sql`DELETE FROM auth_team_members WHERE team_id = ${teamId} AND user_id = ${userId}`,
      ),
    listTeamMembers: (teamId) =>
      allRows(
        "organization.listTeamMembers",
        sql<TeamMemberRow>`SELECT * FROM auth_team_members WHERE team_id = ${teamId} ORDER BY created_at, id`,
      ).pipe(Effect.map(Array.map(rowToTeamMember))),
    listTeamsForMember: (organizationId, userId) =>
      allRows(
        "organization.listTeamsForMember",
        sql<TeamRow>`SELECT t.* FROM auth_teams t
          JOIN auth_team_members tm ON tm.team_id = t.id
          WHERE t.organization_id = ${organizationId} AND tm.user_id = ${userId}
          ORDER BY t.created_at, t.id`,
      ).pipe(Effect.map(Array.map(rowToTeam))),

    // One upsert on `(organization_id, role)`: a replacement keeps the stored
    // id and creation time whatever the caller sent.
    upsertOrgRole: (orgRole) =>
      firstRow(
        "organization.upsertOrgRole",
        sql<OrgRoleRow>`INSERT INTO auth_organization_roles (id, organization_id, role, permissions, created_at, updated_at)
            VALUES (${orgRole.id}, ${orgRole.organizationId}, ${orgRole.role}, ${encodeStringList(orgRole.permissions)}, ${DateTime.toEpochMillis(orgRole.createdAt)}, ${DateTime.toEpochMillis(orgRole.updatedAt)})
            ON CONFLICT (organization_id, role) DO UPDATE SET
              permissions = excluded.permissions,
              updated_at = excluded.updated_at
            RETURNING *`,
      ).pipe(
        Effect.flatMap(decodeRow(rowToOrgRole("organization.upsertOrgRole"))),
        Effect.map(Option.getOrElse(() => orgRole)),
      ),
    getOrgRole: (organizationId, role) =>
      getOrgRole(
        "organization.getOrgRole",
        sql`organization_id = ${organizationId} AND role = ${role}`,
      ),
    getOrgRoleById: (orgRoleId) =>
      getOrgRole("organization.getOrgRoleById", sql`id = ${orgRoleId}`),
    listOrgRoles: (organizationId) =>
      allRows(
        "organization.listOrgRoles",
        sql<OrgRoleRow>`SELECT * FROM auth_organization_roles WHERE organization_id = ${organizationId} ORDER BY created_at, id`,
      ).pipe(Effect.flatMap(decodeRows(rowToOrgRole("organization.listOrgRoles")))),
    deleteOrgRole: (organizationId, role) =>
      asVoid(
        "organization.deleteOrgRole",
        sql`DELETE FROM auth_organization_roles WHERE organization_id = ${organizationId} AND role = ${role}`,
      ),
  } satisfies Auth.Organization.OrganizationStoresImplementation;
});

interface OrganizationDomainRow {
  readonly id: string;
  readonly organization_id: string;
  readonly domain: string;
  readonly verification_state: string;
  readonly verification_strategy: string;
  readonly verification_token: string | null;
  readonly created_at: number;
  readonly verified_at: number | null;
  readonly attested_by: string | null;
}

const rowToOrganizationDomain =
  (label: string) =>
  (
    row: OrganizationDomainRow,
  ): Effect.Effect<Auth.Organization.OrganizationDomain, Auth.Errors.AuthError> =>
    Effect.all(
      {
        verificationState: decodeVerificationState(row.verification_state, label),
        verificationStrategy: decodeVerificationStrategy(row.verification_strategy, label),
      },
      { concurrency: 1 },
    ).pipe(
      Effect.map(({ verificationState, verificationStrategy }) => ({
        id: row.id,
        organizationId: row.organization_id,
        domain: row.domain,
        verificationState,
        verificationStrategy,
        createdAt: DateTime.makeUnsafe(row.created_at),
        ...definedKeys({
          verificationToken: row.verification_token ?? undefined,
          verifiedAt: row.verified_at == null ? undefined : DateTime.makeUnsafe(row.verified_at),
          attestedBy: row.attested_by ?? undefined,
        }),
      })),
    );

/**
 * `Auth.Organization.OrganizationDomainStore` over `auth_organization_domains`;
 * requires `SqlClient`. The unique indexes on `(organization_id, domain)` and
 * on `domain` over the verified rows hold the claim rules under concurrency.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeOrganizationDomainStore: Effect.Effect<
  typeof Auth.Organization.OrganizationDomainStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const one = (label: string, where: Statement.Fragment) =>
    firstRow(
      label,
      sql<OrganizationDomainRow>`SELECT * FROM auth_organization_domains WHERE ${where}`,
    ).pipe(Effect.flatMap(decodeRow(rowToOrganizationDomain(label))));

  const many = (label: string, where: Statement.Fragment) =>
    allRows(
      label,
      sql<OrganizationDomainRow>`SELECT * FROM auth_organization_domains WHERE ${where} ORDER BY created_at, id`,
    ).pipe(Effect.flatMap(decodeRows(rowToOrganizationDomain(label))));

  return {
    create: (domain) =>
      asVoid(
        "organizationDomain.create",
        sql`INSERT INTO auth_organization_domains (id, organization_id, domain, verification_state, verification_strategy, verification_token, created_at, verified_at, attested_by)
            VALUES (${domain.id}, ${domain.organizationId}, ${domain.domain}, ${domain.verificationState}, ${domain.verificationStrategy}, ${domain.verificationToken ?? null}, ${DateTime.toEpochMillis(domain.createdAt)}, ${domain.verifiedAt === undefined ? null : DateTime.toEpochMillis(domain.verifiedAt)}, ${domain.attestedBy ?? null})`,
      ).pipe(Effect.as(domain)),
    getById: (domainId) => one("organizationDomain.getById", sql`id = ${domainId}`),
    getVerifiedByDomain: (domain) =>
      one(
        "organizationDomain.getVerifiedByDomain",
        sql`domain = ${domain} AND verification_state = 'verified'`,
      ),
    listByOrganization: (organizationId) =>
      many("organizationDomain.listByOrganization", sql`organization_id = ${organizationId}`),
    listByDomain: (domain) => many("organizationDomain.listByDomain", sql`domain = ${domain}`),
    update: (domain) =>
      asVoid(
        "organizationDomain.update",
        sql`UPDATE auth_organization_domains SET
              organization_id = ${domain.organizationId},
              domain = ${domain.domain},
              verification_state = ${domain.verificationState},
              verification_strategy = ${domain.verificationStrategy},
              verification_token = ${domain.verificationToken ?? null},
              verified_at = ${domain.verifiedAt === undefined ? null : DateTime.toEpochMillis(domain.verifiedAt)},
              attested_by = ${domain.attestedBy ?? null}
            WHERE id = ${domain.id}`,
      ).pipe(Effect.as(domain)),
    recordVerification: (checked, result) =>
      firstRow(
        "organizationDomain.recordVerification",
        sql<OrganizationDomainRow>`UPDATE auth_organization_domains SET
              verification_state = ${result.verificationState},
              verified_at = ${result.verificationState === "verified" ? DateTime.toEpochMillis(result.verifiedAt) : null}
            WHERE id = ${checked.id}
              AND verification_state = ${checked.verificationState}
              AND COALESCE(verification_token, '') = ${checked.verificationToken ?? ""}
            RETURNING *`,
      ).pipe(
        Effect.flatMap(decodeRow(rowToOrganizationDomain("organizationDomain.recordVerification"))),
      ),
    delete: (domainId) =>
      asVoid(
        "organizationDomain.delete",
        sql`DELETE FROM auth_organization_domains WHERE id = ${domainId}`,
      ),
  } satisfies typeof Auth.Organization.OrganizationDomainStore.Service;
});

// ---------------------------------------------------------------------------
// DualAuthorizationStore (auth_dual_authorizations + approvals)
// ---------------------------------------------------------------------------

interface DualAuthorizationRow {
  readonly id: string;
  readonly action_type: string;
  readonly action_id: string;
  readonly resource_type: string;
  readonly resource_id: string;
  readonly context: string;
  readonly requester_type: string;
  readonly requester_id: string;
  readonly created_at: number;
  readonly expires_at: number;
  readonly status: string;
  readonly decided_by_type: string | null;
  readonly decided_by_id: string | null;
  readonly decided_at: number | null;
  readonly reason: string | null;
}

interface DualAuthorizationApprovalRow {
  readonly approver_type: string;
  readonly approver_id: string;
  readonly approved_at: number;
  readonly authentication_methods: string;
  readonly authenticated_at: number | null;
}

const ContextJson = Schema.fromJsonString(Schema.Record(Schema.String, Auth.Entity.AttributeValue));
const encodeContext = Schema.encodeSync(ContextJson);
const decodeContext = Schema.decodeEffect(ContextJson);
const decodeDualStatus = decodeColumn<Auth.DualAuthorization.DualAuthorizationStatus>(
  Schema.Literals(["pending", "rejected", "cancelled", "executed"]),
);

/** Raised inside `addApproval`'s transaction to roll its insert back. */
class ApprovalRefused extends Schema.TaggedError<
  ApprovalRefused,
  { readonly brand: unique symbol }
>()("ApprovalRefused", {}) {}

const rowToApproval = (
  row: DualAuthorizationApprovalRow,
  label: string,
): Effect.Effect<Auth.DualAuthorization.Approval, Auth.Errors.AuthError> =>
  Effect.try({
    try: () => decodeStringList(row.authentication_methods),
    catch: (cause) =>
      new Auth.Errors.AuthError({
        message: `${label}: authentication methods did not decode`,
        cause,
      }),
  }).pipe(
    Effect.map((authenticationMethods) =>
      definedKeys({
        approver: Auth.Entity.ref(row.approver_type, row.approver_id),
        approvedAt: DateTime.makeUnsafe(row.approved_at),
        authenticationMethods,
        authenticatedAt:
          row.authenticated_at === null ? undefined : DateTime.makeUnsafe(row.authenticated_at),
      }),
    ),
  );

/**
 * `Auth.DualAuthorization.DualAuthorizationStore` over
 * `auth_dual_authorizations` and `auth_dual_authorization_approvals`;
 * requires `SqlClient`. The approvals table's primary key holds one approval
 * per approver; `addApproval` inserts the approval guarded on a pending,
 * unexpired request and then touches the request under the same guard in one
 * transaction, so a concurrent `settle` (one guarded `UPDATE … RETURNING`)
 * and an approval are ordered by the request row's lock on PostgreSQL.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeDualAuthorizationStore: Effect.Effect<
  typeof Auth.DualAuthorization.DualAuthorizationStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const tx = makeTx(sql);

  const approvalsOf = (id: string, label: string) =>
    allRows(
      label,
      sql<DualAuthorizationApprovalRow>`SELECT approver_type, approver_id, approved_at, authentication_methods, authenticated_at
        FROM auth_dual_authorization_approvals WHERE request_id = ${id}
        ORDER BY approved_at, approver_type, approver_id`,
    ).pipe(
      Effect.flatMap((rows) =>
        Effect.forEach(rows, (row) => rowToApproval(row, label), { concurrency: 1 }),
      ),
    );

  const toRequest = (
    row: DualAuthorizationRow,
    label: string,
  ): Effect.Effect<Auth.DualAuthorization.DualAuthorizationRequest, Auth.Errors.AuthError> =>
    Effect.gen(function* () {
      const context = yield* decodeContext(row.context).pipe(
        Effect.mapError(
          (cause) =>
            new Auth.Errors.AuthError({ message: `${label}: context did not decode`, cause }),
        ),
      );
      const status = yield* decodeDualStatus(row.status, label);
      const approvals = yield* approvalsOf(row.id, label);

      return {
        id: row.id,
        action: Auth.Entity.ref(row.action_type, row.action_id),
        resource: Auth.Entity.ref(row.resource_type, row.resource_id),
        context,
        requester: Auth.Entity.ref(row.requester_type, row.requester_id),
        createdAt: DateTime.makeUnsafe(row.created_at),
        expiresAt: DateTime.makeUnsafe(row.expires_at),
        status,
        approvals,
        ...(row.decided_by_type !== null &&
          row.decided_by_id !== null && {
            decidedBy: Auth.Entity.ref(row.decided_by_type, row.decided_by_id),
          }),
        ...definedKeys({
          decidedAt: row.decided_at === null ? undefined : DateTime.makeUnsafe(row.decided_at),
          reason: row.reason ?? undefined,
        }),
      };
    });

  const get = (id: string, label: string) =>
    firstRow(
      label,
      sql<DualAuthorizationRow>`SELECT * FROM auth_dual_authorizations WHERE id = ${id}`,
    ).pipe(Effect.flatMap(decodeRow((row: DualAuthorizationRow) => toRequest(row, label))));

  return {
    create: (request) =>
      tx(
        "dualAuthorization.create",
        Effect.gen(function* () {
          yield* asVoid(
            "dualAuthorization.create",
            sql`INSERT INTO auth_dual_authorizations (id, action_type, action_id, resource_type, resource_id, context, requester_type, requester_id, created_at, expires_at, status, decided_by_type, decided_by_id, decided_at, reason)
                VALUES (${request.id}, ${request.action.type}, ${request.action.id}, ${request.resource.type}, ${request.resource.id}, ${encodeContext(request.context)}, ${request.requester.type}, ${request.requester.id}, ${DateTime.toEpochMillis(request.createdAt)}, ${DateTime.toEpochMillis(request.expiresAt)}, ${request.status}, ${request.decidedBy?.type ?? null}, ${request.decidedBy?.id ?? null}, ${request.decidedAt === undefined ? null : DateTime.toEpochMillis(request.decidedAt)}, ${request.reason ?? null})`,
          );
          yield* Effect.forEach(
            request.approvals,
            (approval) =>
              asVoid(
                "dualAuthorization.create",
                sql`INSERT INTO auth_dual_authorization_approvals (request_id, approver_type, approver_id, approved_at, authentication_methods, authenticated_at)
                    VALUES (${request.id}, ${approval.approver.type}, ${approval.approver.id}, ${DateTime.toEpochMillis(approval.approvedAt)}, ${encodeStringList(approval.authenticationMethods)}, ${approval.authenticatedAt === undefined ? null : DateTime.toEpochMillis(approval.authenticatedAt)})`,
              ),
            { concurrency: 1, discard: true },
          );

          return request;
        }),
      ),
    get: (id) => get(id, "dualAuthorization.get"),
    listPending: (now) =>
      allRows(
        "dualAuthorization.listPending",
        sql<DualAuthorizationRow>`SELECT * FROM auth_dual_authorizations
          WHERE status = 'pending' AND expires_at >= ${DateTime.toEpochMillis(now)} ORDER BY created_at, id`,
      ).pipe(
        Effect.flatMap((rows) =>
          Effect.forEach(rows, (row) => toRequest(row, "dualAuthorization.listPending"), {
            concurrency: 1,
          }),
        ),
      ),
    addApproval: (id, approval, now) =>
      sql
        .withTransaction(
          Effect.gen(function* () {
            const inserted = yield* allRows(
              "dualAuthorization.addApproval",
              sql<{
                readonly request_id: string;
              }>`INSERT INTO auth_dual_authorization_approvals (request_id, approver_type, approver_id, approved_at, authentication_methods, authenticated_at)
                SELECT ${id}, ${approval.approver.type}, ${approval.approver.id}, ${DateTime.toEpochMillis(approval.approvedAt)}, ${encodeStringList(approval.authenticationMethods)}, ${approval.authenticatedAt === undefined ? null : DateTime.toEpochMillis(approval.authenticatedAt)}
                WHERE EXISTS (SELECT 1 FROM auth_dual_authorizations WHERE id = ${id} AND status = 'pending' AND expires_at >= ${DateTime.toEpochMillis(now)})
                ON CONFLICT DO NOTHING
                RETURNING request_id`,
            );
            if (!Array.isReadonlyArrayNonEmpty(inserted)) return yield* new ApprovalRefused();
            const touched = yield* allRows(
              "dualAuthorization.addApproval",
              sql<{ readonly id: string }>`UPDATE auth_dual_authorizations SET status = 'pending'
                WHERE id = ${id} AND status = 'pending' AND expires_at >= ${DateTime.toEpochMillis(now)} RETURNING id`,
            );
            if (!Array.isReadonlyArrayNonEmpty(touched)) return yield* new ApprovalRefused();
            return yield* get(id, "dualAuthorization.addApproval");
          }),
        )
        .pipe(
          Effect.catchTag("ApprovalRefused", () => Effect.succeedNone),
          Effect.mapError((error): Auth.Errors.AuthError =>
            error instanceof Auth.Errors.AuthError
              ? error
              : new Auth.Errors.AuthError({
                  message: "sql dualAuthorization.addApproval failed",
                  cause: error,
                }),
          ),
        ),
    settle: (id, settlement, now) =>
      firstRow(
        "dualAuthorization.settle",
        sql<DualAuthorizationRow>`UPDATE auth_dual_authorizations SET
            status = ${settlement.status},
            decided_by_type = ${settlement.decidedBy.type},
            decided_by_id = ${settlement.decidedBy.id},
            decided_at = ${DateTime.toEpochMillis(settlement.decidedAt)},
            reason = ${settlement.reason ?? null}
          WHERE id = ${id} AND status = 'pending' AND expires_at >= ${DateTime.toEpochMillis(now)}
          RETURNING *`,
      ).pipe(
        Effect.flatMap(
          decodeRow((row: DualAuthorizationRow) => toRequest(row, "dualAuthorization.settle")),
        ),
      ),
  } satisfies typeof Auth.DualAuthorization.DualAuthorizationStore.Service;
});

// ---------------------------------------------------------------------------
// AdminUserStore (reuses auth_users + auth_identifiers — no dedicated table)
// ---------------------------------------------------------------------------

/** A user row without `password_hash`, which `listUsers` never selects, and its earliest email. */
interface ListedUserRow extends Omit<UserRow, "password_hash"> {
  readonly primary_email: string | null;
}

/** `value` as a `LIKE` pattern matching it as a literal substring (escape `\\`). */
const likeSubstring = (value: string): string => `%${value.replace(/[\\%_]/g, "\\$&")}%`;

/**
 * `Auth.Admin.AdminUserStore` over the `auth_users` and `auth_identifiers` tables; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeAdminUserStore: Effect.Effect<
  typeof Auth.Admin.AdminUserStore.Service,
  never,
  SqlClient.SqlClient
> = withUserQueries((users, sql) => {
  // Each user with their earliest email identifier, the column `listUsers`
  // searches and orders by.
  const listed = sql`SELECT u.id, u.name, u.image, u.attributes, u.created_at, u.updated_at, (
      SELECT value FROM auth_identifiers ie
      WHERE ie.user_id = u.id AND ie.type = 'email'
      ORDER BY ie.created_at ASC LIMIT 1
    ) AS primary_email
    FROM auth_users u`;

  return {
    // Search, order and page in SQL: one page of rows is read, never the table.
    listUsers: (query) =>
      Effect.gen(function* () {
        const search = query.searchEmail?.toLowerCase();
        const where =
          search === undefined || search === ""
            ? sql``
            : sql`WHERE LOWER(COALESCE(l.primary_email, '')) LIKE ${likeSubstring(search)} ESCAPE '\\'`;
        const offset = Math.max(0, Math.trunc(query.offset ?? 0));
        // SQLite has no OFFSET without a LIMIT, so "no limit" is the largest one.
        const limit = Math.max(0, Math.trunc(query.limit ?? Number.MAX_SAFE_INTEGER));
        const counted = yield* firstRow(
          "adminUser.listUsers",
          sql<{
            readonly total: number;
          }>`SELECT CAST(COUNT(*) AS INTEGER) AS total FROM (${listed}) l ${where}`,
        );
        const rows = yield* allRows(
          "adminUser.listUsers",
          sql<ListedUserRow>`SELECT * FROM (${listed}) l ${where}
            ORDER BY COALESCE(l.primary_email, ''), l.id
            LIMIT ${limit} OFFSET ${offset}`,
        );

        return {
          users: yield* Effect.forEach(rows, (row) => rowToUser(row, "adminUser.listUsers"), {
            concurrency: 1,
          }),
          total: Option.match(counted, { onNone: () => 0, onSome: (row) => row.total }),
        } satisfies Auth.Admin.ListUsersResult;
      }),
    createUser: (input) => users.create(input, "adminUser.createUser"),
    setPasswordHash: (userId, hash) =>
      users.setPasswordHash(userId, hash, "adminUser.setPasswordHash"),
  } satisfies typeof Auth.Admin.AdminUserStore.Service;
});

// ---------------------------------------------------------------------------
// Layers
// ---------------------------------------------------------------------------

/**
 * Provides `Auth.AccountActivityStore.AccountActivityStore` from {@link makeAccountActivityStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const AccountActivityStoreLayer: Layer.Layer<
  Auth.AccountActivityStore.AccountActivityStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.AccountActivityStore.AccountActivityStore, makeAccountActivityStore);

/**
 * Provides `Auth.SessionStore.SessionUserReader` from {@link makeSessionUserReader}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const SessionUserReaderLayer: Layer.Layer<
  Auth.SessionStore.SessionUserReader,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.SessionStore.SessionUserReader, makeSessionUserReader);

/**
 * Provides `Auth.SessionStore.SessionStore` from {@link makeSessionStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const SessionStoreLayer: Layer.Layer<
  Auth.SessionStore.SessionStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.SessionStore.SessionStore, makeSessionStore);
/**
 * Provides `Auth.UserStore.UserStore` from {@link makeUserStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const UserStoreLayer: Layer.Layer<Auth.UserStore.UserStore, never, SqlClient.SqlClient> =
  Layer.effect(Auth.UserStore.UserStore, makeUserStore);
/**
 * Provides `Auth.User.UserServiceStore` from {@link makeUserServiceStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const UserServiceStoreLayer: Layer.Layer<
  Auth.User.UserServiceStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.User.UserServiceStore, makeUserServiceStore);
/**
 * Provides `Auth.Email.EmailPasswordStore` from {@link makeEmailPasswordStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const EmailPasswordStoreLayer: Layer.Layer<
  Auth.Email.EmailPasswordStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Email.EmailPasswordStore, makeEmailPasswordStore);
/**
 * Provides `Auth.Password.PasswordResetUserStore` from {@link makePasswordResetUserStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const PasswordResetUserStoreLayer: Layer.Layer<
  Auth.Password.PasswordResetUserStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Password.PasswordResetUserStore, makePasswordResetUserStore);
/**
 * Layer providing {@link Auth.Authorizer.EntityResolver} from `auth_user_roles`.
 *
 * Deliberately outside {@link layer}: `EntityResolver` is a single slot an
 * application usually fills with a composed resolver (its own entities, the
 * organization bridge, this one), not a storage interface to bundle.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const RbacEntityResolverLayer: Layer.Layer<
  Auth.Authorizer.EntityResolver,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Authorizer.EntityResolver, makeRbacEntityResolver);
/**
 * Provides `Auth.RateLimit.RateLimitStore` from {@link makeRateLimitStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const RateLimitStoreLayer: Layer.Layer<
  Auth.RateLimit.RateLimitStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.RateLimit.RateLimitStore, makeRateLimitStore);
/**
 * Provides `Auth.Email.EmailVerificationStore` from {@link makeEmailVerificationStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const EmailVerificationStoreLayer: Layer.Layer<
  Auth.Email.EmailVerificationStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Email.EmailVerificationStore, makeEmailVerificationStore);
/**
 * Provides `Auth.MultiFactor.ChallengeStore` from {@link makeChallengeStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const ChallengeStoreLayer: Layer.Layer<
  Auth.MultiFactor.ChallengeStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.MultiFactor.ChallengeStore, makeChallengeStore);
/**
 * Provides `Auth.MultiFactor.CredentialStore` from {@link makeCredentialStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const CredentialStoreLayer: Layer.Layer<
  Auth.MultiFactor.CredentialStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.MultiFactor.CredentialStore, makeCredentialStore);
/**
 * Provides `Auth.OAuth.OAuthStateStore` from {@link makeOAuthStateStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const OAuthStateStoreLayer: Layer.Layer<
  Auth.OAuth.OAuthStateStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.OAuth.OAuthStateStore, makeOAuthStateStore);
/**
 * Provides `Auth.OAuth.OAuthAccountStore` from {@link makeOAuthAccountStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const OAuthAccountStoreLayer: Layer.Layer<
  Auth.OAuth.OAuthAccountStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.OAuth.OAuthAccountStore, makeOAuthAccountStore);
/**
 * Provides `Auth.OAuth.OAuthUserStore` from {@link makeOAuthUserStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const OAuthUserStoreLayer: Layer.Layer<
  Auth.OAuth.OAuthUserStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.OAuth.OAuthUserStore, makeOAuthUserStore);
/**
 * Provides `Auth.Password.PasswordResetStore` from {@link makePasswordResetStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const PasswordResetStoreLayer: Layer.Layer<
  Auth.Password.PasswordResetStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Password.PasswordResetStore, makePasswordResetStore);
/**
 * Provides `Auth.MagicLink.MagicLinkStore` from {@link makeMagicLinkStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const MagicLinkStoreLayer: Layer.Layer<
  Auth.MagicLink.MagicLinkStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.MagicLink.MagicLinkStore, makeMagicLinkStore);
/**
 * Provides `Auth.MagicLink.MagicLinkUserStore` from {@link makeMagicLinkUserStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const MagicLinkUserStoreLayer: Layer.Layer<
  Auth.MagicLink.MagicLinkUserStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.MagicLink.MagicLinkUserStore, makeMagicLinkUserStore);
/**
 * Provides `Auth.Email.EmailOtpStore` from {@link makeEmailOtpStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const EmailOtpStoreLayer: Layer.Layer<Auth.Email.EmailOtpStore, never, SqlClient.SqlClient> =
  Layer.effect(Auth.Email.EmailOtpStore, makeEmailOtpStore);
/**
 * Provides `Auth.Email.EmailOtpUserStore` from {@link makeEmailOtpUserStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const EmailOtpUserStoreLayer: Layer.Layer<
  Auth.Email.EmailOtpUserStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Email.EmailOtpUserStore, makeEmailOtpUserStore);
/**
 * Provides `Auth.MultiFactor.MultiFactorStore` from {@link makeMultiFactorStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const MultiFactorStoreLayer: Layer.Layer<
  Auth.MultiFactor.MultiFactorStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.MultiFactor.MultiFactorStore, makeMultiFactorStore);
/**
 * Provides `Auth.MultiFactor.PendingMultiFactorStore` from {@link makePendingMultiFactorStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const PendingMultiFactorStoreLayer: Layer.Layer<
  Auth.MultiFactor.PendingMultiFactorStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.MultiFactor.PendingMultiFactorStore, makePendingMultiFactorStore);
/**
 * Provides `Auth.Identifier.IdentifierStore` from {@link makeIdentifierStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const IdentifierStoreLayer: Layer.Layer<
  Auth.Identifier.IdentifierStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Identifier.IdentifierStore, makeIdentifierStore);
/**
 * Provides `Auth.Plugins.AccountLockoutStore` from {@link makeAccountLockoutStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const AccountLockoutStoreLayer: Layer.Layer<
  Auth.Plugins.AccountLockoutStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Plugins.AccountLockoutStore, makeAccountLockoutStore);
/**
 * Provides `Auth.ApiKey.ApiKeyStore` from {@link makeApiKeyStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const ApiKeyStoreLayer: Layer.Layer<Auth.ApiKey.ApiKeyStore, never, SqlClient.SqlClient> =
  Layer.effect(Auth.ApiKey.ApiKeyStore, makeApiKeyStore);
/**
 * Provides the five `Auth.Organization.OrganizationStores` from {@link makeOrganizationStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const OrganizationStoreLayer: Layer.Layer<
  Auth.Organization.OrganizationStores,
  never,
  SqlClient.SqlClient
> = Layer.effectContext(Effect.map(makeOrganizationStore, Auth.Organization.organizationStores));
/**
 * Provides `Auth.Organization.OrganizationDomainStore` from
 * {@link makeOrganizationDomainStore}; requires `SqlClient`.
 *
 * Deliberately outside {@link layer}: providing it turns on domain claims and
 * JIT provisioning in `OrganizationDomainService`, which an application opts into.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const OrganizationDomainStoreLayer: Layer.Layer<
  Auth.Organization.OrganizationDomainStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Organization.OrganizationDomainStore, makeOrganizationDomainStore);
// ---------------------------------------------------------------------------
// AuditStore
// ---------------------------------------------------------------------------

interface AuditRecordRow {
  readonly sequence: number;
  readonly occurred_at: number;
  readonly event: string;
  readonly level: string;
  readonly fields: string;
  readonly previous_digest: string;
  readonly digest: string;
}

interface AuditCheckpointRow {
  readonly sequence: number;
  readonly digest: string;
  readonly signed_at: number;
  readonly key_id: string;
  readonly signature: string;
}

const encodeAuditFields = Schema.encodeSync(Schema.fromJsonString(Auth.AuditLog.AuditFields));
const decodeAuditRecord = Schema.decodeUnknownEffect(Auth.AuditLog.AuditRecord);
const decodeAuditFields = Schema.decodeUnknownEffect(
  Schema.fromJsonString(Auth.AuditLog.AuditFields),
);

/** A stored record back to an `AuditRecord`; a corrupt row fails as an `AuthError`. */
const rowToAuditRecord = (row: AuditRecordRow) =>
  Effect.flatMap(decodeAuditFields(row.fields), (fields) =>
    decodeAuditRecord({
      sequence: row.sequence,
      occurredAt: row.occurred_at,
      event: row.event,
      level: row.level,
      fields,
      previousDigest: row.previous_digest,
      digest: row.digest,
    }),
  ).pipe(Effect.mapError(toAuthError("audit.decode")));

const rowToAuditCheckpoint = (row: AuditCheckpointRow): Auth.AuditLog.AuditCheckpoint => ({
  sequence: row.sequence,
  digest: row.digest,
  signedAt: row.signed_at,
  keyId: row.key_id,
  signature: row.signature,
});

/**
 * `Auth.AuditLog.AuditStore` over `auth_audit_records` and
 * `auth_audit_checkpoints`; requires `SqlClient`. It only inserts and reads:
 * grant the application's role `INSERT` and `SELECT` on both tables and
 * nothing else (`docs/OBSERVABILITY.md`). An append whose sequence is taken
 * writes nothing (`ON CONFLICT DO NOTHING … RETURNING`), so of two writers
 * racing for one sequence exactly one lands.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const makeAuditStore: Effect.Effect<
  typeof Auth.AuditLog.AuditStore.Service,
  never,
  SqlClient.SqlClient
> = SqlClient.SqlClient.useSync((sql) => {
  const records = (after: number, limit: number) =>
    allRows(
      "audit.records",
      sql<AuditRecordRow>`SELECT * FROM auth_audit_records
        WHERE sequence > ${after} ORDER BY sequence LIMIT ${limit}`,
    ).pipe(Effect.flatMap((rows) => Effect.forEach(rows, rowToAuditRecord, { concurrency: 1 })));
  return {
    append: (record) =>
      allRows(
        "audit.append",
        sql<{ sequence: number }>`INSERT INTO auth_audit_records
            (sequence, occurred_at, event, level, fields, previous_digest, digest)
          VALUES (${record.sequence}, ${record.occurredAt}, ${record.event}, ${record.level},
            ${encodeAuditFields(record.fields)}, ${record.previousDigest}, ${record.digest})
          ON CONFLICT (sequence) DO NOTHING
          RETURNING sequence`,
      ).pipe(Effect.map(Array.isReadonlyArrayNonEmpty)),
    head: firstRow(
      "audit.head",
      sql<AuditRecordRow>`SELECT * FROM auth_audit_records ORDER BY sequence DESC LIMIT 1`,
    ).pipe(Effect.flatMap(decodeRow(rowToAuditRecord))),
    records,
    appendCheckpoint: (checkpoint) =>
      asVoid(
        "audit.appendCheckpoint",
        sql`INSERT INTO auth_audit_checkpoints (sequence, digest, signed_at, key_id, signature)
          VALUES (${checkpoint.sequence}, ${checkpoint.digest}, ${checkpoint.signedAt},
            ${checkpoint.keyId}, ${checkpoint.signature})
          ON CONFLICT (sequence) DO NOTHING`,
      ),
    checkpoints: (after, limit) =>
      allRows(
        "audit.checkpoints",
        sql<AuditCheckpointRow>`SELECT * FROM auth_audit_checkpoints
          WHERE sequence > ${after} ORDER BY sequence LIMIT ${limit}`,
      ).pipe(Effect.map(Array.map(rowToAuditCheckpoint))),
  } satisfies typeof Auth.AuditLog.AuditStore.Service;
});

/**
 * Provides `Auth.AuditLog.AuditStore` from {@link makeAuditStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const AuditStoreLayer: Layer.Layer<Auth.AuditLog.AuditStore, never, SqlClient.SqlClient> =
  Layer.effect(Auth.AuditLog.AuditStore, makeAuditStore);

/**
 * Provides `Auth.DualAuthorization.DualAuthorizationStore` from
 * {@link makeDualAuthorizationStore}; requires `SqlClient`. Outside
 * {@link layer}: an application opts into dual authorization.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const DualAuthorizationStoreLayer: Layer.Layer<
  Auth.DualAuthorization.DualAuthorizationStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.DualAuthorization.DualAuthorizationStore, makeDualAuthorizationStore);
/**
 * Provides `Auth.Admin.AdminUserStore` from {@link makeAdminUserStore}; requires `SqlClient`.
 *
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const AdminUserStoreLayer: Layer.Layer<
  Auth.Admin.AdminUserStore,
  never,
  SqlClient.SqlClient
> = Layer.effect(Auth.Admin.AdminUserStore, makeAdminUserStore);

/**
 * A single layer that provides every SQL-backed effect-auth store on top of
 * the ambient `SqlClient`. Provide it once (together with any `SqlClient`
 * layer) and the core auth stack (SessionService, EmailPasswordService,
 * OAuth, WebAuthn, MagicLink, EmailOtp, MultiFactor, Admin, ApiKey, ...) has
 * persistence.
 *
 * The organization stores are included; the domain claims store is not (see
 * {@link OrganizationDomainStoreLayer}). Stores added to core after this
 * package's restoration (OneTimeToken, TrustedDevice, PhoneOtp, OIDC
 * provider, SSO, DeviceAuthorization, ...) are not yet covered here, and core's
 * `KeyValueStore`-backed layers do not cover them either: implement those
 * store interfaces yourself (over this `SqlClient` or any other backing)
 * until they land here.
 *
 * Authorization is not bundled: wire {@link RbacEntityResolverLayer} and
 * {@link readRbacPolicies} into an `Authorizer` yourself, because
 * `EntityResolver` is one slot an application composes rather than a store.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const layer: Layer.Layer<
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.User.UserServiceStore
  | Auth.Email.EmailPasswordStore
  | Auth.Password.PasswordResetUserStore
  | Auth.RateLimit.RateLimitStore
  | Auth.Email.EmailVerificationStore
  | Auth.MultiFactor.ChallengeStore
  | Auth.MultiFactor.CredentialStore
  | Auth.OAuth.OAuthStateStore
  | Auth.OAuth.OAuthAccountStore
  | Auth.OAuth.OAuthUserStore
  | Auth.Password.PasswordResetStore
  | Auth.MagicLink.MagicLinkStore
  | Auth.MagicLink.MagicLinkUserStore
  | Auth.Email.EmailOtpStore
  | Auth.Email.EmailOtpUserStore
  | Auth.MultiFactor.MultiFactorStore
  | Auth.MultiFactor.PendingMultiFactorStore
  | Auth.Identifier.IdentifierStore
  | Auth.Plugins.AccountLockoutStore
  | Auth.ApiKey.ApiKeyStore
  | Auth.Admin.AdminUserStore
  | Auth.Organization.OrganizationStores
  | Auth.AccountActivityStore.AccountActivityStore
  | Auth.AuditLog.AuditStore,
  never,
  SqlClient.SqlClient
> = Layer.mergeAll(
  SessionStoreLayer,
  UserStoreLayer,
  UserServiceStoreLayer,
  EmailPasswordStoreLayer,
  PasswordResetUserStoreLayer,
  RateLimitStoreLayer,
  EmailVerificationStoreLayer,
  ChallengeStoreLayer,
  CredentialStoreLayer,
  OAuthStateStoreLayer,
  OAuthAccountStoreLayer,
  OAuthUserStoreLayer,
  PasswordResetStoreLayer,
  MagicLinkStoreLayer,
  MagicLinkUserStoreLayer,
  EmailOtpStoreLayer,
  EmailOtpUserStoreLayer,
  MultiFactorStoreLayer,
  PendingMultiFactorStoreLayer,
  IdentifierStoreLayer,
  AccountLockoutStoreLayer,
  ApiKeyStoreLayer,
  AdminUserStoreLayer,
  OrganizationStoreLayer,
  AccountActivityStoreLayer,
  AuditStoreLayer,
);
