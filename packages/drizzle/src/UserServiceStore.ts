/**
 * Drizzle `UserServiceStore`, for `UserService`, `AccountManagementService` and
 * `AdminService`: `get` is `UserStore`'s projection, `update` writes the user
 * whole in one `UPDATE`, `updateProfile` writes only the named columns,
 * `updateAttributes` writes the named promoted columns and, when it names a
 * bag key, the bag under a compare-and-set on `updatedAt`, and `delete`
 * removes the row only. It takes `Tables` or a `defineSchema` mapping, as
 * `UserStore` does.
 */

import { and, eq } from "drizzle-orm";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Auth from "@thomasfosterau/effect-auth";
import { resolveSchema, type SchemaInput, type UserSchema, writeValues } from "./Columns.ts";
import { DrizzleDatabase } from "./Database.ts";
import { promotedKeys, splitAttributes } from "./EmailPasswordStore.ts";
import { affectedRows, queryRunner, selectOne, toColumn } from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";
import { userFromRow, selection } from "./UserStore.ts";

/** How many times `updateAttributes` re-reads a user another writer changed under it. */
const ATTRIBUTE_WRITE_ATTEMPTS = 16;

/** Build a `UserServiceStore` over the ambient {@link DrizzleDatabase}. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.User.UserServiceStore.Service, never, DrizzleDatabase> =>
  Effect.gen(function* () {
    const query = queryRunner(yield* DrizzleDatabase);
    const users: UserSchema = resolveSchema(schema).users;
    const column = users.columns;
    const projection = selection(users);
    const toUser = userFromRow(users);
    const keys = promotedKeys(users);
    // Every promoted column, cleared: what a user without that attribute writes.
    const cleared = Record.fromEntries(Record.values(keys).map((key) => [key, null] as const));

    const writeWhole: (typeof Auth.User.UserServiceStore.Service)["update"] = (user) =>
      Effect.gen(function* () {
        const { columns, bag } = yield* splitAttributes(
          users,
          keys,
          user.attributes,
          "userService.update",
        );
        yield* query("userService.update", (db) =>
          db
            .update(users.table)
            .set({
              ...writeValues(users, {
                name: user.name ?? null,
                image: user.image ?? null,
                attributes: bag,
                updatedAt: toColumn(user.updatedAt),
              }),
              ...cleared,
              ...columns,
            })
            .where(eq(column.id, user.id))
            .execute(),
        );

        return user;
      });

    const read = (userId: string, label: string) =>
      selectOne(query, label, projection, users.table, eq(column.id, userId)).pipe(
        Effect.map(Option.map(toUser)),
      );

    const updateProfile: (typeof Auth.User.UserServiceStore.Service)["updateProfile"] = (
      userId,
      update,
    ) =>
      Effect.andThen(
        query("userService.updateProfile", (db) =>
          db
            .update(users.table)
            .set(
              writeValues(users, {
                ...(update.name !== undefined && { name: update.name }),
                ...(update.image !== undefined && { image: update.image }),
                updatedAt: toColumn(update.updatedAt),
              }),
            )
            .where(eq(column.id, userId))
            .execute(),
        ),
        read(userId, "userService.updateProfile"),
      );

    // The promoted columns are written per key. The bag is one value, so a
    // write naming a bag key is a compare-and-set on `updatedAt` (which every
    // bag write moves forward), re-read and retried when another landed first.
    const updateAttributes = (
      userId: string,
      update: Auth.User.UserAttributesUpdate,
      attempt: number,
    ): Effect.Effect<Option.Option<Auth.Types.User>, Auth.Errors.AuthError> =>
      Effect.gen(function* () {
        const label = "userService.updateAttributes";
        const found = yield* read(userId, label);
        if (Option.isNone(found)) return Option.none();
        const current = found.value;
        const named = [...(update.remove ?? []), ...Record.keys(update.set ?? {})];
        const next = Auth.User.applyAttributesUpdate(current, update);
        const { columns, bag } = yield* splitAttributes(users, keys, next.attributes, label);
        const namedColumns = Record.fromEntries(
          Array.filterMap(named, (name) =>
            Record.has(keys, name)
              ? Result.succeed([keys[name] ?? name, columns[keys[name] ?? name] ?? null] as const)
              : Result.failVoid,
          ),
        );
        const touchesBag = Array.some(named, (name) => !Record.has(keys, name));
        const updatedAt = toColumn(
          touchesBag
            ? DateTime.max(update.updatedAt, DateTime.add(current.updatedAt, { milliseconds: 1 }))
            : update.updatedAt,
        );
        const matched = yield* affectedRows(
          label,
          query(label, (db) =>
            db
              .update(users.table)
              .set({
                ...writeValues(users, {
                  ...(touchesBag && { attributes: bag }),
                  updatedAt,
                }),
                ...namedColumns,
              })
              .where(
                touchesBag
                  ? and(eq(column.id, userId), eq(column.updatedAt, toColumn(current.updatedAt)))
                  : eq(column.id, userId),
              )
              .execute(),
          ),
        );
        if (matched > 0) return yield* read(userId, label);
        if (attempt >= ATTRIBUTE_WRITE_ATTEMPTS) {
          return yield* new Auth.Errors.AuthError({
            message: `drizzle ${label} failed: the user changed under ${attempt} attempts`,
          });
        }
        return yield* updateAttributes(userId, update, attempt + 1);
      });

    return {
      get: (userId) => read(userId, "userService.get"),
      update: writeWhole,
      updateProfile,
      updateAttributes: (userId, update) => updateAttributes(userId, update, 1),
      delete: (userId) =>
        query("userService.delete", (db) =>
          db.delete(users.table).where(eq(column.id, userId)).execute(),
        ).pipe(Effect.asVoid),
    } satisfies typeof Auth.User.UserServiceStore.Service;
  });

/** `UserServiceStore` backed by drizzle, on top of {@link DrizzleDatabase}. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.User.UserServiceStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.User.UserServiceStore, make(schema));
