/**
 * The sign-in stores as one layer.
 */

import * as Layer from "effect/Layer";
import type * as Auth from "@thomasfosterau/effect-auth";
import type { SchemaInput } from "./Columns.ts";
import type { OrmDatabase } from "./Database.ts";
import * as IdentifierStore from "./IdentifierStore.ts";
import { tables as defaultTables } from "./Pg.ts";
import * as SessionStore from "./SessionStore.ts";
import * as UserStore from "./UserStore.ts";

/**
 * `SessionStore`, `UserStore` and `IdentifierStore` over `schema`: this
 * package's PostgreSQL tables by default, `Sqlite.tables`, or a
 * `defineSchema(...)` mapping onto the application's own tables. The other
 * stores (`EmailPasswordStore`, `UserServiceStore`, `ApiKeyStore`,
 * `RateLimitStore`, `TokenStore`, `DeviceAuthorizationStore`) have layers of
 * their own; merge the ones the application uses. An application whose users
 * row holds the email address provides `SingleTableIdentifierStore` instead.
 */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<
  Auth.SessionStore.SessionStore | Auth.UserStore.UserStore | Auth.Identifier.IdentifierStore,
  never,
  OrmDatabase
> =>
  Layer.mergeAll(
    SessionStore.layer(schema),
    UserStore.layer(schema),
    IdentifierStore.layer(schema),
  );
