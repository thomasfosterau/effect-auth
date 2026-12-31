/**
 * `OAuthStateStore` and `OAuthAccountStore` over effect-orm. A link state
 * keeps its user in the same row, so spending it is one `DELETE … RETURNING`.
 */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, isNotNull, or } from "@thomasfosterau/effect-orm";
import { resolveSchema, type SchemaInput } from "./Columns.ts";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { landed, presentKeys, queryRunner, routed, rowsAs, writeOptional } from "./internal.ts";

/** What `OAuthStateStore` takes. */
export interface OAuthStateTables {
  readonly oauthStates: CoreTables["oauthStates"];
}

/** What `OAuthAccountStore` takes: its table, and the users mapping `hasPassword` reads. */
export interface OAuthAccountTables {
  readonly oauthAccounts: CoreTables["oauthAccounts"];
  readonly users: SchemaInput;
}

interface OAuthStateRow {
  readonly state: string;
  readonly provider: string;
  readonly codeVerifier: Option.Option<string>;
  readonly nonce: Option.Option<string>;
  readonly returnTo: Option.Option<string>;
  readonly linkUserId: Option.Option<string>;
  readonly createdAt: Auth.OAuth.OAuthState["createdAt"];
  readonly expiresAt: Auth.OAuth.OAuthState["expiresAt"];
}

const values = (state: Auth.OAuth.OAuthState) => ({
  provider: state.provider,
  codeVerifier: writeOptional(state.codeVerifier),
  nonce: writeOptional(state.nonce),
  returnTo: writeOptional(state.returnTo),
  linkUserId: writeOptional(state.linkUserId),
  createdAt: state.createdAt,
  expiresAt: state.expiresAt,
});

/** `OAuthStateStore` over `tables`. */
export const makeOAuthStateStore = (
  tables: OAuthStateTables,
): Effect.Effect<typeof Auth.OAuth.OAuthStateStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const table = tables.oauthStates;
    const column = {
      state: table.state,
      provider: table.provider,
      codeVerifier: table.codeVerifier,
      nonce: table.nonce,
      returnTo: table.returnTo,
      linkUserId: table.linkUserId,
      createdAt: table.createdAt,
      expiresAt: table.expiresAt,
    };

    return {
      // A state is random: a second write of one replaces it whole.
      create: (state) =>
        query("oauthState.create", (db) =>
          db
            .insert(table)
            .values({ state: state.state, ...values(state) })
            .onConflictDoUpdate({ target: table.state, set: values(state) }),
        ).pipe(Effect.as(state)),
      // Of two callbacks with one state, only the one whose delete removed
      // the row gets it.
      consume: (state) =>
        query("oauthState.consume", (db) =>
          db.deleteFrom(table).where(eq(table.state, state)).returning(column),
        ).pipe(
          Effect.map((rows) =>
            Option.map(Array.head(rowsAs<OAuthStateRow>()(rows)), (row) => presentKeys(row)),
          ),
        ),
    };
  });

type Row = {
  readonly [K in keyof Auth.OAuth.OAuthAccount]-?: undefined extends Auth.OAuth.OAuthAccount[K]
    ? Option.Option<NonNullable<Auth.OAuth.OAuthAccount[K]>>
    : Auth.OAuth.OAuthAccount[K];
};

const accounts = (rows: ReadonlyArray<unknown>): ReadonlyArray<Auth.OAuth.OAuthAccount> =>
  rowsAs<Row>()(rows).map((row) => presentKeys(row));

const mutable = (account: Auth.OAuth.OAuthAccount) => ({
  email: writeOptional(account.email),
  name: writeOptional(account.name),
  picture: writeOptional(account.picture),
  accessToken: account.accessToken,
  refreshToken: writeOptional(account.refreshToken),
  expiresAt: writeOptional(account.expiresAt),
  updatedAt: account.updatedAt,
});

/** `OAuthAccountStore` over `tables`. */
export const makeOAuthAccountStore = (
  tables: OAuthAccountTables,
): Effect.Effect<typeof Auth.OAuth.OAuthAccountStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.oauthAccounts;
    const users = resolveSchema(tables.users).users;
    const column = {
      id: table.id,
      userId: table.userId,
      provider: table.provider,
      providerId: table.providerId,
      email: table.email,
      name: table.name,
      picture: table.picture,
      accessToken: table.accessToken,
      refreshToken: table.refreshToken,
      expiresAt: table.expiresAt,
      createdAt: table.createdAt,
      updatedAt: table.updatedAt,
    };
    const byKey = (provider: string, providerId: string) =>
      and(eq(table.provider, provider), eq(table.providerId, providerId));
    const get = (provider: string, providerId: string, label: string) =>
      query(label, (db) =>
        db
          .select(column)
          .from(table)
          .where(byKey(provider, providerId))
          .limit(1)
          .primary()
          .asEffect(),
      ).pipe(Effect.map((rows) => Array.head(accounts(rows))));

    return {
      // The (provider, provider_id) unique index refuses a second link.
      create: (account) =>
        query("oauthAccount.create", (db) =>
          db.insert(table).values({
            id: account.id,
            userId: account.userId,
            provider: account.provider,
            providerId: account.providerId,
            createdAt: account.createdAt,
            ...mutable(account),
          }),
        ).pipe(Effect.as(account)),
      get: (provider, providerId) =>
        query("oauthAccount.get", (db) =>
          read(
            db.select(column).from(table).where(byKey(provider, providerId)).limit(1),
          ).asEffect(),
        ).pipe(Effect.map((rows) => Array.head(accounts(rows)))),
      getByUserId: (userId) =>
        query("oauthAccount.getByUserId", (db) =>
          read(db.select(column).from(table).where(eq(table.userId, userId))).asEffect(),
        ).pipe(Effect.map(accounts)),
      update: (account) =>
        query("oauthAccount.update", (db) =>
          db.update(table).set(mutable(account)).where(eq(table.id, account.id)).returning(column),
        ).pipe(Effect.map((rows) => Array.head(accounts(rows)))),
      // Only an unlinked link (empty user id) or one `userId` already holds
      // moves; a link another user holds is refused, never reassigned.
      linkToUser: (userId, account) =>
        query("oauthAccount.linkToUser", (db) =>
          db
            .update(table)
            .set({ userId, updatedAt: account.updatedAt })
            .where(
              and(
                byKey(account.provider, account.providerId),
                or(eq(table.userId, ""), eq(table.userId, userId)),
              ),
            )
            .returning({ id: table.id }),
        ).pipe(
          Effect.flatMap((moved) =>
            landed(moved)
              ? Effect.void
              : get(account.provider, account.providerId, "oauthAccount.linkToUser").pipe(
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
        query("oauthAccount.unlinkFromUser", (db) =>
          db.deleteFrom(table).where(and(eq(table.userId, userId), eq(table.provider, provider))),
        ).pipe(Effect.asVoid),
      delete: (provider, providerId) =>
        query("oauthAccount.delete", (db) =>
          db.deleteFrom(table).where(byKey(provider, providerId)),
        ).pipe(Effect.asVoid),
      deleteByUserId: (userId) =>
        query("oauthAccount.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(table.userId, userId)),
        ).pipe(Effect.asVoid),
      // The users table's password hash backs the last-credential guard; an
      // application whose users table holds none has no password to keep.
      hasPassword: (userId) => {
        const passwordHash = users.columns.passwordHash;
        return passwordHash === undefined
          ? Effect.succeed(false)
          : query("oauthAccount.hasPassword", (db) =>
              db
                .select({ id: users.columns.id })
                .from(users.table)
                .where(and(eq(users.columns.id, userId), isNotNull(passwordHash)))
                .limit(1)
                .primary()
                .asEffect(),
            ).pipe(Effect.map(landed));
      },
    };
  });

/** `OAuthStateStore` as a layer. */
export const oauthStateLayer = (
  tables: OAuthStateTables,
): Layer.Layer<Auth.OAuth.OAuthStateStore, never, OrmDatabase> =>
  Layer.effect(Auth.OAuth.OAuthStateStore, makeOAuthStateStore(tables));

/** `OAuthAccountStore` as a layer. */
export const oauthAccountLayer = (
  tables: OAuthAccountTables,
): Layer.Layer<Auth.OAuth.OAuthAccountStore, never, OrmDatabase> =>
  Layer.effect(Auth.OAuth.OAuthAccountStore, makeOAuthAccountStore(tables));
