# @thomasfosterau/effect-auth-orm

Storage layers for [`@thomasfosterau/effect-auth`](https://github.com/thomasfosterau/effect-auth/tree/trunk/packages/effect-auth) on [effect-orm](https://github.com/thomasfosterau/effect-orm), for PostgreSQL and SQLite: sessions, users, identifiers, passwords, API keys, rate limits, verification and reset tokens, device authorizations, passkeys, OAuth, magic links, one-time codes, second factors, lockouts, organizations, dual authorization, the audit chain and account activity, in your effect-orm `Database` or under the `effect_auth_*` tables this package declares.

## Install

```sh
pnpm add @thomasfosterau/effect-auth-orm @thomasfosterau/effect-auth @thomasfosterau/effect-orm @thomasfosterau/effect-orm-pg effect
```

## Usage

```ts
import { Layer } from "effect";
import { Client, Database } from "@thomasfosterau/effect-orm";
import * as Orm from "@thomasfosterau/effect-auth-orm";

const app = Database.make("app", Orm.Pg.tables.group /* , your own tables */);

const stores = Orm.Layers.layer().pipe(Layer.provide(Orm.Database.layerEffect(Client.make(app))));
```

## Entry points

| Export                                                                                                                                                       | What it is                                                                                                                               |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `Layers.layer(schema?)`                                                                                                                                      | The session, user and identifier stores at once                                                                                          |
| `Database.layer`, `Database.layerEffect`                                                                                                                     | The client the stores run on (`OrmDatabase`)                                                                                             |
| `SessionStore`, `UserStore`, `IdentifierStore`, `SingleTableIdentifierStore`                                                                                 | One namespace per store: `make`, `layer`, and batched resolvers                                                                          |
| `EmailPasswordStore`, `UserServiceStore`, `ApiKeyStore`, `RateLimitStore`, `TokenStore`, `DeviceAuthorizationStore`                                          | The stores beyond sign-in                                                                                                                |
| `WebAuthnStores`, `OAuthStores`, `MagicLinkStore`, `EmailOtpStore`, `MultiFactorStore`, `PendingMultiFactorStore`, `AccountLockoutStore`, `SignUpUserStores` | Passkeys, OAuth, passwordless sign-in and second factors                                                                                 |
| `AdminUserStore`                                                                                                                                             | The admin user listing                                                                                                                   |
| `OrganizationStores`, `DualAuthorizationStore`, `AuditStore`, `AccountActivityStore`                                                                         | Organizations, dual authorization, the audit chain and account activity                                                                  |
| `Pg`, `./Sqlite`                                                                                                                                             | This package's tables, `defineTables(names)` and their `group`                                                                           |
| `Portable`                                                                                                                                                   | The same tables in portable SQL under `auth_*` names, for any dialect                                                                    |
| `Preset.layer`, `Preset.migrate(Migrator)`, `Preset.purgeExpired`                                                                                            | Every store over `Portable.tables` at once, the migration onto them, and the expired-row sweep                                           |
| `Preset.layerMigrated(Migrator)`                                                                                                                             | The three in one layer: migrates when it is built, then provides every store over the ambient `SqlClient`                                |
| `Aggregates.layer`, `Aggregates.sqlOutboxLayer`, `Aggregates.backendLayer`                                                                                   | The preset's user, API key and organization stores, written through the core's `Auth.Domain` aggregates, with an outbox for their events |
| `FromSql.migrate`, `FromSql.statements(dialect)`, `FromSql.versionStatements`                                                                                | Moves a database the core `./sql` created onto `Portable.tables`                                                                         |
| `Columns.defineSchema`, `defineApiKeyTable`, `defineTokenTable`, `defineRateLimitTable`, `defineDeviceAuthorizationTable`                                    | The stores over tables you already have                                                                                                  |

## Links

- [effect-auth](https://github.com/thomasfosterau/effect-auth)
- [effect-orm](https://github.com/thomasfosterau/effect-orm)
- [MIT licence](https://github.com/thomasfosterau/effect-auth/blob/trunk/LICENSE.md)
