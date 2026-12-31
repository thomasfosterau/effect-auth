/**
 * Users and identifiers over BetterAuth's `user` table: the core's
 * `UserStore`, `UserServiceStore`, `AccountDeletion` and a read-only
 * `IdentifierStore`.
 *
 * @since 0.1.0
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Equal from "effect/Equal";
import * as HashSet from "effect/HashSet";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import {
  adapterCall,
  columnsOf,
  serverOnlyColumnsOf,
  type BetterAuthContext,
  BetterAuthInstance,
  type BetterAuthUser,
  type Columns,
} from "./BetterAuth.ts";
import { identifierId, identifiersOf, parseIdentifierId, toUser } from "./Convert.ts";

/**
 * User columns `UserServiceStore.update` never writes: the record's own
 * fields and the columns behind the derived identifiers, which change only
 * through BetterAuth's own flows (`changeEmail` and the plugins' verification).
 */
const PROTECTED_USER_COLUMNS = HashSet.make(
  "id",
  "createdAt",
  "updatedAt",
  "email",
  "emailVerified",
  "username",
  "displayUsername",
  "phoneNumber",
  "phoneNumberVerified",
);

const findUser = (context: BetterAuthContext, userId: string) =>
  adapterCall("findUserById", () => context.internalAdapter.findUserById(userId));

const hasColumn = (context: BetterAuthContext, column: string): boolean =>
  columnsOf(context, "user").includes(column);

/**
 * The core's `UserStore` over `internalAdapter.findUserById`.
 *
 * @since 0.1.0
 * @category layers
 */
export const userStoreLayer: Layer.Layer<Auth.UserStore.UserStore, never, BetterAuthInstance> =
  Layer.effect(
    Auth.UserStore.UserStore,
    Effect.map(Effect.service(BetterAuthInstance), ({ context }) => ({
      get: (userId: string) =>
        Effect.map(findUser(context, userId), (user) =>
          Option.map(Option.fromNullishOr(user), toUser),
        ),
    })),
  );

/**
 * The fields of `next` that differ from `current`, as BetterAuth columns. A
 * changed attribute must be a column BetterAuth declares (the admin plugin's,
 * `additionalFields`) and not one it owns; anything else is `AuthError`.
 */
const changedColumns = (
  context: BetterAuthContext,
  current: Auth.Types.User,
  next: Auth.Types.User,
): Effect.Effect<Columns, Auth.Errors.AuthError> => {
  const changedAttributes = Record.filter(
    next.attributes,
    (value, key) => !Equal.equals(value, current.attributes[key]),
  );
  const refused = Array.findFirst(
    Record.keys(changedAttributes),
    (key) => !hasColumn(context, key) || HashSet.has(PROTECTED_USER_COLUMNS, key),
  );
  if (Option.isSome(refused)) {
    return Effect.fail(
      new Auth.Errors.AuthError({
        message: `"${refused.value}" is not a user column BetterAuth declares, or is one it owns`,
      }),
    );
  }
  return Effect.succeed({
    ...changedAttributes,
    ...(next.name !== current.name && { name: next.name ?? null }),
    ...(next.image !== current.image && { image: next.image ?? null }),
  });
};

/**
 * The core's `UserServiceStore` over BetterAuth, so `Auth.User.UserService.layer()`
 * runs on top: `update` writes only the fields that changed, and only columns
 * BetterAuth declares; `updateProfile` and `updateAttributes` write only the
 * columns they name; `delete` removes the user's sessions, then the user
 * (BetterAuth deletes its `account` rows with it).
 *
 * @since 0.1.0
 * @category layers
 */
export const userServiceStoreLayer: Layer.Layer<
  Auth.User.UserServiceStore,
  never,
  BetterAuthInstance
> = Layer.effect(
  Auth.User.UserServiceStore,
  Effect.map(Effect.service(BetterAuthInstance), ({ context }) => ({
    get: (userId: string) =>
      Effect.map(findUser(context, userId), (user) =>
        Option.map(Option.fromNullishOr(user), toUser),
      ),
    update: Effect.fn("UserServiceStore.update")(function* (user: Auth.Types.User) {
      const row = yield* findUser(context, user.id);
      if (row === null) {
        return yield* new Auth.Errors.AuthError({
          message: `No BetterAuth user ${user.id} to update`,
        });
      }
      const changes = yield* changedColumns(context, toUser(row), user);
      if (Record.isEmptyRecord(changes)) return toUser(row);
      const updated = yield* adapterCall("updateUser", () =>
        context.internalAdapter.updateUser(user.id, {
          ...changes,
          updatedAt: DateTime.toDateUtc(user.updatedAt),
        }),
      );
      if (updated === null) {
        return yield* new Auth.Errors.AuthError({
          message: `No BetterAuth user ${user.id} to update`,
        });
      }

      return toUser(updated);
    }),
    updateProfile: (userId: string, update: Auth.User.UserProfileUpdate) =>
      writeColumns(context, userId, {
        ...(update.name !== undefined && { name: update.name }),
        ...(update.image !== undefined && { image: update.image }),
        updatedAt: DateTime.toDateUtc(update.updatedAt),
      }),
    // Every attribute is a column of its own here, so a per-key write is one
    // `updateUser` of the named columns: nothing read earlier is written back.
    updateAttributes: Effect.fn("UserServiceStore.updateAttributes")(function* (
      userId: string,
      update: Auth.User.UserAttributesUpdate,
    ) {
      const columns: Columns = {
        ...Record.fromEntries((update.remove ?? []).map((key) => [key, null] as const)),
        ...update.set,
      };
      const refused = Array.findFirst(
        Record.keys(columns),
        (key) => !hasColumn(context, key) || HashSet.has(PROTECTED_USER_COLUMNS, key),
      );
      if (Option.isSome(refused)) {
        return yield* new Auth.Errors.AuthError({
          message: `"${refused.value}" is not a user column BetterAuth declares, or is one it owns`,
        });
      }
      return yield* writeColumns(context, userId, {
        ...columns,
        updatedAt: DateTime.toDateUtc(update.updatedAt),
      });
    }),
    delete: (userId: string) => deleteUser(context, userId),
  })),
);

/** Write `columns` to the user, answering the user as stored, or `None` when there is none. */
const writeColumns = (context: BetterAuthContext, userId: string, columns: Columns) =>
  Effect.gen(function* () {
    if (Option.isNone(Option.fromNullishOr(yield* findUser(context, userId)))) {
      return Option.none<Auth.Types.User>();
    }
    const updated = yield* adapterCall("updateUser", () =>
      context.internalAdapter.updateUser(userId, columns),
    );

    return Option.map(Option.fromNullishOr(updated), toUser);
  });

const deleteUser = (context: BetterAuthContext, userId: string) =>
  Effect.gen(function* () {
    yield* adapterCall("deleteUserSessions", () =>
      context.internalAdapter.deleteUserSessions(userId),
    );
    yield* adapterCall("deleteUser", () => context.internalAdapter.deleteUser(userId));
  });

/**
 * The core's `AccountDeletion` over BetterAuth, which `UserService.deleteUser`
 * delegates to: the user's sessions, then the user and its `account` rows.
 * It skips `/delete-user`'s fresh-session and verification checks, so it is
 * for trusted server code. Rows BetterAuth's plugins keep elsewhere
 * (organization members, two-factor, passkeys) go only as far as BetterAuth's
 * own `deleteUser` takes them.
 *
 * @since 0.1.0
 * @category layers
 */
export const accountDeletionLayer: Layer.Layer<
  Auth.AccountDeletion.AccountDeletion,
  never,
  BetterAuthInstance
> = Layer.effect(
  Auth.AccountDeletion.AccountDeletion,
  Effect.map(Effect.service(BetterAuthInstance), ({ context }) => ({
    deleteUser: (userId: string) => deleteUser(context, userId),
  })),
);

const refusedWrite = (type: Auth.Identifier.IdentifierType) =>
  new Auth.Identifier.IdentifierRefusedError({
    message: `Identifiers are BetterAuth's columns: change a ${type} through BetterAuth's own flow, which verifies it`,
    identifierType: type,
  });

const refusedStoreWrite = (method: string) =>
  new Auth.Errors.AuthError({
    message: `IdentifierStore.${method} is refused over BetterAuth: identifiers change only through BetterAuth's own flows`,
  });

/** The column a by-value lookup reads for each identifier type. */
const VALUE_COLUMN = { email: "email", username: "username", phone: "phoneNumber" } as const;

const identifierOf = (user: BetterAuthUser | null, type: Auth.Identifier.IdentifierType) =>
  user === null ? Option.none() : Array.findFirst(identifiersOf(user), (id) => id.type === type);

/**
 * A read-only `IdentifierStore`. Identifiers are derived from the user row
 * (`email` and `emailVerified`; `username` from the `username()` plugin;
 * `phoneNumber` and `phoneNumberVerified` from the `phoneNumber()` plugin),
 * each with the id `${userId}:${type}`.
 *
 * Writes that would skip BetterAuth's checks are refused: `create` fails with
 * `IdentifierRefusedError`, and `replace`, `delete` and `deleteByUser` with
 * `AuthError`, because an email change that skips verification is an
 * account-takeover vector. `setVerified` marks the email (or phone) verified.
 *
 * @since 0.1.0
 * @category layers
 */
export const identifierStoreLayer: Layer.Layer<
  Auth.Identifier.IdentifierStore,
  never,
  BetterAuthInstance
> = Layer.effect(
  Auth.Identifier.IdentifierStore,
  Effect.map(Effect.service(BetterAuthInstance), ({ context }) => {
    const byValue = (type: Auth.Identifier.IdentifierType, value: string) => {
      if (type === "email") {
        return Effect.map(
          adapterCall("findUserByEmail", () => context.internalAdapter.findUserByEmail(value)),
          (found) => found?.user ?? null,
        );
      }
      const column = VALUE_COLUMN[type];
      if (!hasColumn(context, column)) return Effect.succeed(null);
      return adapterCall(`findOne(user.${column})`, () =>
        context.adapter.findOne<BetterAuthUser>({
          model: "user",
          where: [{ field: column, value }],
        }),
      );
    };

    return {
      getByValue: (type: Auth.Identifier.IdentifierType, value: string) =>
        Effect.map(byValue(type, value), (user) => identifierOf(user, type)),

      listByUser: (userId: string) =>
        Effect.map(findUser(context, userId), (user) => (user === null ? [] : identifiersOf(user))),

      create: (identifier: Auth.Identifier.Identifier) =>
        Effect.fail(refusedWrite(identifier.type)),
      replace: () => Effect.fail(refusedStoreWrite("replace")),
      delete: () => Effect.fail(refusedStoreWrite("delete")),
      deleteByUser: () => Effect.fail(refusedStoreWrite("deleteByUser")),

      setVerified: Effect.fn("IdentifierStore.setVerified")(function* (id: string) {
        const parsed = parseIdentifierId(id);
        if (parsed === undefined) return Option.none();
        const user = yield* findUser(context, parsed.userId);
        const current = identifierOf(user, parsed.type);
        if (
          Option.isNone(current) ||
          current.value.id !== identifierId(parsed.userId, parsed.type)
        ) {
          return Option.none();
        }
        if (current.value.verified || parsed.type === "username") return current;
        const column = parsed.type === "email" ? "emailVerified" : "phoneNumberVerified";
        const updated = yield* adapterCall("updateUser", () =>
          context.internalAdapter.updateUser(parsed.userId, { [column]: true }),
        );

        return identifierOf(updated, parsed.type);
      }),
    };
  }),
);

/**
 * Plugin columns that carry authority but that a plugin version may not mark
 * `input: false`; `updateUserAttributes` refuses them whatever the schema says.
 */
const PLUGIN_AUTHORITY_COLUMNS: ReadonlyArray<string> = [
  "twoFactorEnabled",
  "stripeCustomerId",
  "role",
  "banned",
  "banReason",
  "banExpires",
];

/**
 * Every layer in this file, plus `Auth.User.UserService` on top, over one
 * BetterAuth instance. `updateUserAttributes` refuses, besides the core's
 * server-only attributes (`serverOnlyAttributes`, default `["role"]`), every
 * user column BetterAuth declares `input: false` and the known plugin
 * authority columns, so it never writes what BetterAuth's own routes would
 * refuse a client (turning `twoFactorEnabled` off, say). Trusted server code
 * (`AdminService`, SCIM) still writes them through `UserServiceStore`.
 *
 * @since 0.1.0
 * @category layers
 */
export const usersLayer = (config?: {
  readonly serverOnlyAttributes?: ReadonlyArray<string>;
}): Layer.Layer<
  | Auth.User.UserService
  | Auth.UserStore.UserStore
  | Auth.User.UserServiceStore
  | Auth.AccountDeletion.AccountDeletion
  | Auth.Identifier.IdentifierStore,
  never,
  BetterAuthInstance
> =>
  Layer.unwrap(
    Effect.map(Effect.service(BetterAuthInstance), ({ context }) =>
      Auth.User.UserService.layer({
        serverOnlyAttributes: Array.dedupe([
          ...(config?.serverOnlyAttributes ?? Auth.User.DEFAULT_SERVER_ONLY_ATTRIBUTES),
          ...serverOnlyColumnsOf(context, "user"),
          ...PLUGIN_AUTHORITY_COLUMNS,
        ]),
      }),
    ),
  ).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        userServiceStoreLayer,
        accountDeletionLayer,
        userStoreLayer,
        identifierStoreLayer,
      ),
    ),
  );
