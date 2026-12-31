/** `MagicLinkStore` over effect-orm: one row per outstanding link, keyed by its digest. */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Auth from "@thomasfosterau/effect-auth";
import { eq } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";

/** What the store takes. */
export interface MagicLinkTables {
  readonly magicLinks: CoreTables["magicLinks"];
}

const first = (rows: ReadonlyArray<unknown>) =>
  Array.head(rowsAs<Auth.MagicLink.MagicLinkToken>()(rows));

/** `MagicLinkStore` over `tables`. */
export const make = (
  tables: MagicLinkTables,
): Effect.Effect<typeof Auth.MagicLink.MagicLinkStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.magicLinks;
    const column = {
      token: table.token,
      email: table.email,
      createdAt: table.createdAt,
      expiresAt: table.expiresAt,
    };

    return {
      create: (token) =>
        query("magicLink.create", (db) => db.insert(table).values({ ...token })).pipe(
          Effect.as(token),
        ),
      get: (token) =>
        query("magicLink.get", (db) =>
          read(db.select(column).from(table).where(eq(table.token, token)).limit(1)).asEffect(),
        ).pipe(Effect.map(first)),
      getByEmail: (email) =>
        query("magicLink.getByEmail", (db) =>
          read(db.select(column).from(table).where(eq(table.email, email)).limit(1)).asEffect(),
        ).pipe(Effect.map(first)),
      // The delete's `RETURNING` decides the race between two redemptions.
      consume: (token) =>
        query("magicLink.consume", (db) =>
          db.deleteFrom(table).where(eq(table.token, token)).returning(column),
        ).pipe(Effect.map(first)),
      delete: (token) =>
        query("magicLink.delete", (db) => db.deleteFrom(table).where(eq(table.token, token))).pipe(
          Effect.asVoid,
        ),
      deleteByEmail: (email) =>
        query("magicLink.deleteByEmail", (db) =>
          db.deleteFrom(table).where(eq(table.email, email)),
        ).pipe(Effect.asVoid),
    };
  });

/** `MagicLinkStore` as a layer. */
export const layer = (
  tables: MagicLinkTables,
): Layer.Layer<Auth.MagicLink.MagicLinkStore, never, OrmDatabase> =>
  Layer.effect(Auth.MagicLink.MagicLinkStore, make(tables));
