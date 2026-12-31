/**
 * `AdminUserStore` over effect-orm: listing users by their earliest email
 * identifier, and admin creation and password resets on the users row.
 */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import {
  and,
  asc,
  coalesce,
  count,
  eq,
  gt,
  lower,
  position,
  scalar,
} from "@thomasfosterau/effect-orm";
import { resolveIdentifiers, resolveSchema, type SchemaInput } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { userCreator, writePassword } from "./EmailPasswordStore.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";
import { selection, type UserRow, userFromRow } from "./UserStore.ts";

/** `AdminUserStore` over the users and identifiers tables of `schema`. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.Admin.AdminUserStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const users = resolveSchema(schema).users;
    const identifiers = resolveIdentifiers(schema);
    const projection = selection(users);
    const toUser = userFromRow(users);
    const asRows = rowsAs<UserRow>();

    const listUsers: (typeof Auth.Admin.AdminUserStore.Service)["listUsers"] = (listQuery) =>
      Effect.gen(function* () {
        const label = "adminUser.listUsers";
        const search = listQuery.searchEmail?.toLowerCase() ?? "";
        const offset = Math.max(0, Math.trunc(listQuery.offset ?? 0));
        // SQLite has no OFFSET without a LIMIT, so "no limit" is the largest one.
        const limit = Math.max(0, Math.trunc(listQuery.limit ?? Number.MAX_SAFE_INTEGER));
        const rows = yield* query(label, (db) => {
          // Each user's earliest email identifier: what the search reads and
          // the page is ordered by.
          const primaryEmail = coalesce(
            scalar(
              db
                .select({ value: identifiers.columns.value })
                .from(identifiers.table)
                .correlate(users.table)
                .where(
                  and(
                    eq(identifiers.columns.userId, users.columns.id),
                    eq(identifiers.columns.type, "email"),
                  ),
                )
                .orderBy(asc(identifiers.columns.createdAt))
                .limit(1),
            ),
            "",
          );
          // `position` matches the search as a literal substring: no LIKE
          // wildcard in it means anything.
          const matches = gt(position(lower(primaryEmail), search), 0);
          return Effect.all(
            {
              counted: read(
                search === ""
                  ? db.select({ total: count() }).from(users.table)
                  : db.select({ total: count() }).from(users.table).where(matches),
              ).asEffect(),
              page: read(
                (search === ""
                  ? db.select(projection).from(users.table)
                  : db.select(projection).from(users.table).where(matches)
                )
                  .orderBy(asc(primaryEmail), asc(users.columns.id))
                  .limit(limit)
                  .offset(offset),
              ).asEffect(),
            },
            { concurrency: 1 },
          );
        });

        const total = Option.match(Array.head(rowsAs<{ readonly total: number }>()(rows.counted)), {
          onNone: () => 0,
          onSome: (row) => row.total,
        });
        return {
          users: Array.map(asRows(rows.page), toUser),
          total,
        } satisfies Auth.Admin.ListUsersResult;
      });

    return {
      listUsers,
      // A fresh id per insert, so `created` is always true and nothing is
      // ever updated in place. The identifier is the identifier store's.
      createUser: ({ identifier: _identifier, ...input }) =>
        userCreator(query, users, "adminUser.createUser")(input),
      setPasswordHash: (userId, hash) =>
        writePassword(query, users, "adminUser.setPasswordHash", userId, hash),
    } satisfies typeof Auth.Admin.AdminUserStore.Service;
  });

/** `AdminUserStore` as a layer. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.Admin.AdminUserStore, never, OrmDatabase> =>
  Layer.effect(Auth.Admin.AdminUserStore, make(schema));
