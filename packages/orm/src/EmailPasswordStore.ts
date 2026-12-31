/**
 * `EmailPasswordStore` over effect-orm: the password hash lives on the users
 * row.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { SecureRandom } from "effect/crypto";
import * as Record from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import * as PlatformCrypto from "@thomasfosterau/effect-auth/PlatformCrypto";
import { eq } from "@thomasfosterau/effect-orm";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { resolveSchema, type SchemaInput, type UserSchema, writeValues } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs, type Query, valueOption, writeOptional } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";
import { selection, type UserRow, userFromRow } from "./UserStore.ts";

/** Each promoted attribute's column key, by attribute name. */
export const promotedKeys = (users: UserSchema): Readonly<Record<string, string>> =>
  Record.map(users.promoted, (column) => column.key);

/**
 * Split `attributes` into the promoted ones, keyed by column, and the bag. A
 * mapping with no bag column fails on any attribute it does not promote.
 */
export const splitAttributes = (
  users: UserSchema,
  keys: Readonly<Record<string, string>>,
  attributes: Auth.Types.Attributes,
  label: string,
) => {
  const bag = Record.filter(attributes, (_value, name) => !Record.has(keys, name));
  const columns = Record.mapKeys(
    Record.filter(attributes, (_value, name) => Record.has(keys, name)),
    (name) => keys[name] ?? name,
  );
  return users.columns.attributes === undefined && !Record.isEmptyRecord(bag)
    ? Effect.fail(
        new Auth.Errors.AuthError({
          message: `effect-orm ${label} failed: the users table has no attribute bag for ${Record.keys(bag).join(", ")}`,
        }),
      )
    : Effect.succeed({ columns, bag });
};

const passwordColumn = (users: UserSchema): Effect.Effect<OrmTable.AnyColumn> =>
  users.columns.passwordHash === undefined
    ? Effect.die(
        new Auth.Errors.AuthError({
          message:
            "EmailPasswordStore needs the users table's password hash: map `passwordHash` in defineSchema",
        }),
      )
    : Effect.succeed(users.columns.passwordHash);

/** Write, or with `Option.none()` clear, a user's password hash. */
export const writePassword = (
  query: Query,
  users: UserSchema,
  label: string,
  userId: string,
  hash: string | Option.Option<string>,
) =>
  query(label, (db) =>
    db
      .update(users.table)
      .set(writeValues(users, { passwordHash: hash }))
      .where(eq(users.columns.id, userId)),
  ).pipe(Effect.asVoid);

/** The fields every sign-up path creates a user from. */
export interface CreateUserInput {
  readonly name?: string;
  readonly image?: string;
  readonly attributes?: Auth.Types.Attributes;
}

/** The user a sign-up creates: a fresh id, stamped now. */
export const newUser = (input: CreateUserInput): Effect.Effect<Auth.Types.User> =>
  Effect.gen(function* () {
    const random = Option.getOrElse(
      yield* Effect.serviceOption(SecureRandom.SecureRandom),
      () => PlatformCrypto.instance,
    );
    const id = yield* random.uuidV4();
    const now = yield* DateTime.now;

    return {
      id,
      attributes: input.attributes ?? {},
      createdAt: now,
      updatedAt: now,
      ...(input.name !== undefined && { name: input.name }),
      ...(input.image !== undefined && { image: input.image }),
    };
  });

/**
 * Insert a new user with a fresh id: every success is a new user, so the
 * result's `created` is always `true`. Promoted attributes go to their own
 * columns, the rest to the bag.
 */
export const userCreator = (query: Query, users: UserSchema, label: string) => {
  const toUser = userFromRow(users);
  const keys = promotedKeys(users);
  const asRows = rowsAs<UserRow>();
  return (
    input: CreateUserInput,
  ): Effect.Effect<Auth.UserStore.CreateUserResult, Auth.Errors.AuthError> =>
    Effect.gen(function* () {
      const fresh = yield* newUser(input);
      const { columns, bag } = yield* splitAttributes(users, keys, fresh.attributes, label);
      const rows = yield* query(label, (db) =>
        db
          .insert(users.table)
          .values({
            ...writeValues(users, {
              id: fresh.id,
              name: writeOptional(fresh.name),
              image: writeOptional(fresh.image),
              attributes: bag,
              createdAt: fresh.createdAt,
              updatedAt: fresh.updatedAt,
            }),
            ...columns,
          })
          .returning(selection(users)),
      );
      const user = Option.map(Array.head(asRows(rows)), toUser);
      if (Option.isNone(user)) {
        return yield* new Auth.Errors.AuthError({
          message: `effect-orm ${label} failed: the insert returned no row`,
        });
      }

      return { user: user.value, created: true };
    });
};

/** `EmailPasswordStore` over the users table of `schema`. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.Email.EmailPasswordStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const users = resolveSchema(schema).users;
    const password = yield* passwordColumn(users);
    const createUser = userCreator(query, users, "emailPassword.createUser");

    return {
      createUser,
      getPasswordHash: (userId) =>
        query("emailPassword.getPasswordHash", (db) =>
          read(
            db
              .select({ hash: password })
              .from(users.table)
              .where(eq(users.columns.id, userId))
              .limit(1),
          ).asEffect(),
        ).pipe(
          Effect.map((rows) =>
            Option.flatMap(
              Array.head(rowsAs<{ readonly hash: string | Option.Option<string> }>()(rows)),
              (row) => valueOption(row.hash),
            ),
          ),
        ),
      setPasswordHash: (userId, hash) =>
        writePassword(query, users, "emailPassword.setPasswordHash", userId, hash),
      clearPasswordHash: (userId) =>
        writePassword(query, users, "emailPassword.clearPasswordHash", userId, Option.none()),
    } satisfies typeof Auth.Email.EmailPasswordStore.Service;
  });

/** `EmailPasswordStore` as a layer. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.Email.EmailPasswordStore, never, OrmDatabase> =>
  Layer.effect(Auth.Email.EmailPasswordStore, make(schema));

/** `PasswordResetUserStore`, which writes the same password hash column. */
export const passwordResetUserLayer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.Password.PasswordResetUserStore, never, OrmDatabase> =>
  Layer.effect(
    Auth.Password.PasswordResetUserStore,
    Effect.map(make(schema), (store) => ({ setPasswordHash: store.setPasswordHash })),
  );
