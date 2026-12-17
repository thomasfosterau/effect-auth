/**
 * The user stores of the passwordless and OAuth sign-ups over effect-orm:
 * `MagicLinkUserStore`, `EmailOtpUserStore` and `OAuthUserStore`, each over
 * the users table the sign-in stores read.
 */

import * as Effect from "effect/Effect";
import * as DateTime from "effect/DateTime";
import * as Layer from "effect/Layer";
import * as Auth from "@thomasfosterau/effect-auth";
import { eq } from "@thomasfosterau/effect-orm";
import { resolveSchema, type SchemaInput, writeValues } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { userCreator } from "./EmailPasswordStore.ts";
import { queryRunner } from "./internal.ts";
import * as UserStore from "./UserStore.ts";

/** `MagicLinkUserStore` over the users table of `schema`. */
export const magicLinkUserLayer = (
  schema: SchemaInput,
): Layer.Layer<Auth.MagicLink.MagicLinkUserStore, never, OrmDatabase> =>
  Layer.effect(
    Auth.MagicLink.MagicLinkUserStore,
    Effect.map(OrmDatabase, (handle) => ({
      createUser: userCreator(
        queryRunner(handle),
        resolveSchema(schema).users,
        "magicLinkUser.createUser",
      ),
    })),
  );

/** `EmailOtpUserStore` over the users table of `schema`. */
export const emailOtpUserLayer = (
  schema: SchemaInput,
): Layer.Layer<Auth.Email.EmailOtpUserStore, never, OrmDatabase> =>
  Layer.effect(
    Auth.Email.EmailOtpUserStore,
    Effect.map(OrmDatabase, (handle) => ({
      createUser: userCreator(
        queryRunner(handle),
        resolveSchema(schema).users,
        "emailOtpUser.createUser",
      ),
    })),
  );

/** `OAuthUserStore` over the users table of `schema`. */
export const makeOAuthUserStore = (
  schema: SchemaInput,
): Effect.Effect<typeof Auth.OAuth.OAuthUserStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const users = resolveSchema(schema).users;
    const store = yield* UserStore.make(schema);
    const readBack = (userId: string, label: string) =>
      Effect.flatMap(store.get(userId), (user) =>
        Effect.mapError(
          Effect.fromOption(user),
          () =>
            new Auth.Errors.AuthError({
              message: `effect-orm ${label}: user not found after update`,
            }),
        ),
      );

    return {
      getUser: (userId) =>
        Effect.flatMap(store.get(userId), (user) =>
          Effect.mapError(
            Effect.fromOption(user),
            () => new Auth.Errors.UserNotFoundError({ message: "User not found", userId }),
          ),
        ),
      createUser: userCreator(query, users, "oauthUser.createUser"),
      // `updateUserInfoOnLink`: refresh the profile fields the provider sent.
      updateUser: (userId, update) =>
        Effect.gen(function* () {
          const updatedAt = yield* DateTime.now;
          yield* query("oauthUser.updateUser", (db) =>
            db
              .update(users.table)
              .set(
                writeValues(users, {
                  updatedAt,
                  ...(update.name !== undefined && { name: update.name }),
                  ...(update.image !== undefined && { image: update.image }),
                }),
              )
              .where(eq(users.columns.id, userId)),
          );
          return yield* readBack(userId, "oauthUser.updateUser");
        }),
    };
  });

/** `OAuthUserStore` as a layer. */
export const oauthUserLayer = (
  schema: SchemaInput,
): Layer.Layer<Auth.OAuth.OAuthUserStore, never, OrmDatabase> =>
  Layer.effect(Auth.OAuth.OAuthUserStore, makeOAuthUserStore(schema));
