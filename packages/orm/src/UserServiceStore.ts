/**
 * `UserServiceStore` over effect-orm: profile, attribute and whole-user writes
 * on the users row.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq } from "@thomasfosterau/effect-orm";
import { resolveSchema, type SchemaInput, writeValues } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { promotedKeys, splitAttributes } from "./EmailPasswordStore.ts";
import { landed, queryRunner, routed, rowsAs, writeOptional } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";
import { selection, type UserRow, userFromRow } from "./UserStore.ts";

/** How many times an attribute update retries a row that changed under it. */
const ATTRIBUTE_WRITE_ATTEMPTS = 16;

/** `UserServiceStore` over the users table of `schema`. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.User.UserServiceStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const routedRead = routed(handle);
    const users = resolveSchema(schema).users;
    const column = users.columns;
    const projection = selection(users);
    const toUser = userFromRow(users);
    const keys = promotedKeys(users);
    const cleared = Record.fromEntries(
      Record.values(keys).map((key) => [key, Option.none()] as const),
    );
    const asRows = rowsAs<UserRow>();

    const firstUser = (rows: ReadonlyArray<unknown>) =>
      Option.map(Array.head(asRows(rows)), toUser);

    const read = (userId: string, label: string) =>
      query(label, (db) =>
        routedRead(
          db.select(projection).from(users.table).where(eq(column.id, userId)).limit(1),
        ).asEffect(),
      ).pipe(Effect.map(firstUser));

    const update: (typeof Auth.User.UserServiceStore.Service)["update"] = (user) =>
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
                name: writeOptional(user.name),
                image: writeOptional(user.image),
                attributes: bag,
                updatedAt: user.updatedAt,
              }),
              ...cleared,
              ...columns,
            })
            .where(eq(column.id, user.id)),
        );

        return user;
      });

    const updateProfile: (typeof Auth.User.UserServiceStore.Service)["updateProfile"] = (
      userId,
      profile,
    ) =>
      query("userService.updateProfile", (db) =>
        db
          .update(users.table)
          .set(
            writeValues(users, {
              ...(profile.name !== undefined && { name: profile.name }),
              ...(profile.image !== undefined && { image: profile.image }),
              updatedAt: profile.updatedAt,
            }),
          )
          .where(eq(column.id, userId))
          .returning(projection),
      ).pipe(Effect.map(firstUser));

    // A write to the bag compares-and-sets on `updatedAt`, so two concurrent
    // updates of different attributes both land; a promoted column is written
    // on its own and needs no compare.
    const updateAttributes = (
      userId: string,
      change: Auth.User.UserAttributesUpdate,
      attempt: number,
    ): Effect.Effect<Option.Option<Auth.Types.User>, Auth.Errors.AuthError> =>
      Effect.gen(function* () {
        const label = "userService.updateAttributes";
        const found = yield* query(label, (db) =>
          db
            .select(projection)
            .from(users.table)
            .where(eq(column.id, userId))
            .limit(1)
            .primary()
            .asEffect(),
        ).pipe(Effect.map(firstUser));
        if (Option.isNone(found)) return Option.none();
        const current = found.value;
        const named = [...(change.remove ?? []), ...Record.keys(change.set ?? {})];
        const next = Auth.User.applyAttributesUpdate(current, change);
        const { columns, bag } = yield* splitAttributes(users, keys, next.attributes, label);
        const namedColumns = Record.fromEntries(
          Array.filterMap(named, (name) => {
            const key = keys[name];
            return key === undefined
              ? Result.failVoid
              : Result.succeed([key, writeOptional(columns[key])] as const);
          }),
        );
        const touchesBag = Array.some(named, (name) => !Record.has(keys, name));
        const updatedAt = touchesBag
          ? DateTime.max(change.updatedAt, DateTime.add(current.updatedAt, { milliseconds: 1 }))
          : change.updatedAt;
        const rows = yield* query(label, (db) =>
          db
            .update(users.table)
            .set({
              ...writeValues(users, { ...(touchesBag && { attributes: bag }), updatedAt }),
              ...namedColumns,
            })
            .where(
              touchesBag
                ? and(eq(column.id, userId), eq(column.updatedAt, current.updatedAt))
                : eq(column.id, userId),
            )
            .returning(projection),
        );
        if (landed(rows)) return firstUser(rows);
        if (attempt >= ATTRIBUTE_WRITE_ATTEMPTS) {
          return yield* new Auth.Errors.AuthError({
            message: `effect-orm ${label} failed: the user changed under ${attempt} attempts`,
          });
        }
        return yield* updateAttributes(userId, change, attempt + 1);
      });

    return {
      get: (userId) => read(userId, "userService.get"),
      update,
      updateProfile,
      updateAttributes: (userId, change) => updateAttributes(userId, change, 1),
      delete: (userId) =>
        query("userService.delete", (db) =>
          db.deleteFrom(users.table).where(eq(column.id, userId)),
        ).pipe(Effect.asVoid),
    } satisfies typeof Auth.User.UserServiceStore.Service;
  });

/** `UserServiceStore` as a layer. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.User.UserServiceStore, never, OrmDatabase> =>
  Layer.effect(Auth.User.UserServiceStore, make(schema));
