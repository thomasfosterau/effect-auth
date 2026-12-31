/**
 * The user, identifier and session views the handlers answer with.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as S from "./HttpApiSchema.ts";
import * as R from "./Resources.ts";
import { IdentifierStore, type Identifier } from "../Identifier.ts";
import { withoutAttributes } from "../User.ts";
import * as Types from "../Types.ts";
import { ClientHiddenAttributes } from "./ServerSettings.ts";

/** `user` without the attribute keys `hidden` names. */
const withoutHiddenAttributes = (user: Types.User, hidden: ReadonlyArray<string>): Types.User =>
  Array.isReadonlyArrayEmpty(hidden)
    ? user
    : { ...user, attributes: withoutAttributes(user.attributes, hidden) };

/** `user` as a client may see it: without the {@link ClientHiddenAttributes}. */
export const clientUser = (user: Types.User): Effect.Effect<Types.User> =>
  Effect.map(ClientHiddenAttributes, (hidden) => withoutHiddenAttributes(user, hidden));

/**
 * The `users` resource of a user, its `email` fields derived from
 * `identifiers`. The whole attribute bag: callers pass a {@link clientUser}
 * unless the reader is an admin.
 */
export const userResource = (user: Types.User, identifiers?: ReadonlyArray<Identifier>): R.User => {
  const view = S.encodeUser(user, identifiers);
  return R.User.make({
    id: user.id,
    attributes: {
      ...(user.name !== undefined && { name: user.name }),
      ...(user.image !== undefined && { image: user.image }),
      ...(view.email !== undefined && { email: view.email }),
      ...(view.emailVerified !== undefined && { emailVerified: view.emailVerified }),
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
      attributes: user.attributes,
    },
  });
};

/**
 * {@link userResource} of the {@link clientUser}, with the user's identifiers
 * read from the store. As in {@link encodeUserView}, a failed lookup only
 * leaves the `email` fields out.
 */
export const loadUserResource = (user: Types.User): Effect.Effect<R.User, never, IdentifierStore> =>
  Effect.flatMap(clientUser(user), loadAdminUserResource);

/**
 * {@link userResource} with the whole attribute bag, for the admin endpoints
 * (`/admin/users`, `/user-bans`), with the identifiers read as in
 * {@link loadUserResource}.
 */
export const loadAdminUserResource = (
  user: Types.User,
): Effect.Effect<R.User, never, IdentifierStore> =>
  Effect.map(userIdentifiers(user), (list) => userResource(user, list));

/**
 * A user's identifiers, for the derived `email` fields of a user on the wire.
 * Fail-soft: a failed lookup logs a warning and reads as no identifiers.
 */
export const userIdentifiers = (
  user: Types.User,
): Effect.Effect<ReadonlyArray<Identifier>, never, IdentifierStore> =>
  Effect.gen(function* () {
    const identifiers = yield* IdentifierStore;
    return yield* identifiers
      .listByUser(user.id)
      .pipe(
        Effect.catchTag("AuthError", (error) =>
          Effect.logWarning("Failed to resolve identifiers for user view", { error }).pipe(
            Effect.as<ReadonlyArray<Identifier>>([]),
          ),
        ),
      );
  });

/**
 * The `sessions` resource of a session. Its `id` is the stored id, the digest
 * of the token; every `Types.Session` the services answer carries that id, so
 * no response body ever holds the token itself.
 */
export const sessionResource = (session: Types.Session): R.Session =>
  R.Session.make({
    id: session.id,
    attributes: {
      expiresAt: session.expiresAt,
      createdAt: session.createdAt,
      lastActivityAt: session.lastActivityAt,
      attributes: session.attributes,
    },
    relationships: { user: { data: R.User.ref(session.userId) } },
  });

/** The id that names the session the request carries. */
export const CURRENT = "current";
