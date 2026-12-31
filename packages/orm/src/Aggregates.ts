/**
 * The core's `Auth.Domain` aggregates over the `auth_*` tables of `Portable`:
 * effect-domain's `Transaction` and `Repository` ports and the core's
 * `Records`, and the user, API key and organization stores whose writes run
 * through them. Reads stay the plain SQL of the other store modules.
 */

import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";
import * as SqlClient from "effect/sql/SqlClient";
import { isSqlError } from "effect/sql/SqlError";
import * as Auth from "@thomasfosterau/effect-auth";
import type { Tagged } from "@thomasfosterau/effect-domain/Aggregate";
import {
  ConstraintViolated,
  TransientFailure,
  VersionConflict,
} from "@thomasfosterau/effect-domain/Errors";
import { Outbox } from "@thomasfosterau/effect-domain/Outbox";
import * as SqlOutbox from "@thomasfosterau/effect-domain/SqlOutbox";
import * as Repository from "@thomasfosterau/effect-domain/Repository";
import { InTransaction, Transaction } from "@thomasfosterau/effect-domain/Transaction";
import { and, eq, inArray } from "@thomasfosterau/effect-orm";
import { UniqueViolation } from "@thomasfosterau/effect-orm/DatabaseError";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import * as AdminUserStore from "./AdminUserStore.ts";
import * as ApiKeyStore from "./ApiKeyStore.ts";
import { columnOf, resolveApiKeyTable, resolveSchema, writeValues } from "./Columns.ts";
import { type AnyClient, OrmDatabase, type OrmHandle } from "./Database.ts";
import * as EmailPasswordStore from "./EmailPasswordStore.ts";
import { type ColumnSelection, rowsAs, writeOptional } from "./internal.ts";
import { mutableValues, toApiKey, type ApiKeyRow } from "./ApiKeyRows.ts";
import {
  columnsOf,
  decode,
  invitationFields,
  memberFields,
  nulls,
  optionalFields,
  organizationFields,
  orgRoleFields,
  teamFields,
  teamMemberFields,
  type Values,
} from "./OrganizationRows.ts";
import * as OrganizationStores from "./OrganizationStores.ts";
import * as Portable from "./Portable.ts";
import * as SignUpUserStores from "./SignUpUserStores.ts";
import * as UserServiceStore from "./UserServiceStore.ts";
import { selection, type UserRow, userFromRow } from "./UserStore.ts";

/** Options for {@link layer}. */
export interface LayerOptions {
  /**
   * Where each write's events are recorded, in the write's own transaction:
   * {@link sqlOutboxLayer}, say. Without it the events are discarded. A database whose
   * transactions are not atomic across reads (D1) may commit a write and lose
   * its events.
   */
  readonly outbox?: Layer.Layer<Outbox, never, OrmDatabase>;
}

/** What a backend failure is to the kernel; the stores answer it as `AuthError`. */
const failure = (cause: unknown) =>
  new TransientFailure({ message: "The database refused the operation", cause });

const isUniqueViolation = Schema.is(UniqueViolation);

const backend = "effect-auth-orm";

/**
 * Run `work` in one transaction, or a savepoint of the open one. The writes
 * read first, so SQLite takes its write lock at `BEGIN`: a deferred one that
 * another connection overtook fails as busy without waiting.
 */
const atomically =
  (handle: OrmHandle): Transaction["Service"]["atomically"] =>
  (work) =>
    Effect.gen(function* () {
      const db = yield* handle.client;
      const nested = yield* db.inTransaction;
      return yield* db.transaction(
        Effect.provideService(work, InTransaction, { backend }),
        !nested && db.dialect.name === "sqlite" ? { behavior: "immediate" } : undefined,
      );
    }).pipe(Effect.catchIf(isSqlError, (cause) => Effect.fail(failure(cause))));

/** How one aggregate's state is kept in its table. */
interface Rows<State> {
  readonly table: OrmTable.AnyTable;
  readonly columns: ColumnSelection;
  readonly toStates: (rows: ReadonlyArray<unknown>) => ReadonlyArray<State>;
  readonly toValues: (state: State) => Values;
}

/** One aggregate's `Repository` and `Records` over its table. */
const model = <
  Name extends string,
  State extends { readonly id: string },
  Lookup extends keyof State & string,
  Event extends Tagged,
  Command extends Tagged,
  Rejection,
>(
  { aggregate, Records, unique }: Auth.Domain.Model<Name, State, Lookup, Event, Command, Rejection>,
  { table, columns, toStates, toValues }: Rows<State>,
  handle: OrmHandle,
  recordsEvents: boolean,
) => {
  const id = columnOf(table, "id");
  const version = columnOf(table, "version");
  const run = <A, E>(build: (db: AnyClient) => Effect.Effect<A, E>) =>
    Effect.flatMap(handle.client, (db) => Effect.suspend(() => build(db)));
  const query = <A, E>(build: (db: AnyClient) => Effect.Effect<A, E>) =>
    Effect.mapError(run(build), failure);

  const where = (lookup: Auth.Domain.Records.Where<State, Lookup>) =>
    and(
      ...Array.map(Struct.keys(lookup), (field) => {
        const column = columnOf(table, field);
        const wanted = lookup[field];
        return Array.isArray(wanted) ? inArray(column, wanted) : eq(column, wanted);
      }),
    );

  /** The model's name for the constraint a write broke, whatever its index is called. */
  const violated = (cause: UniqueViolation) =>
    Option.map(
      Array.findFirst(Record.toEntries(unique), ([, fields]) =>
        Array.every(fields, (field) => cause.columns.includes(columnOf(table, field).name)),
      ),
      ([constraint]) => constraint,
    );
  const writeFailure = (key: string) => (cause: unknown) =>
    Option.match(Option.flatMap(Option.liftPredicate(cause, isUniqueViolation), violated), {
      onNone: (): ConstraintViolated | TransientFailure => failure(cause),
      onSome: (constraint) =>
        new ConstraintViolated({
          aggregate: aggregate.name,
          id: key,
          constraint,
          table: Option.none(),
          detail: Option.none(),
          cause,
        }),
    });

  return Context.make(aggregate.Repository, {
    load: (key) =>
      query((db) =>
        db
          .select({ ...columns, version })
          .from(table)
          .where(eq(id, key))
          .limit(1)
          .primary()
          .asEffect(),
      ).pipe(
        Effect.map((rows) =>
          Option.zipWith(
            Array.head(toStates(rows)),
            Array.head(rowsAs<{ readonly version: number }>()(rows)),
            (state, row) => ({ state, version: BigInt(row.version) }),
          ),
        ),
      ),
    save: ({ id: key, expected, state }) =>
      Effect.gen(function* () {
        const next = Option.match(expected, {
          onNone: () => Repository.initialVersion,
          onSome: (current) => current + 1n,
        });
        const values = { ...toValues(state), version: Number(next) };
        const written = yield* Effect.mapError(
          run((db) =>
            Option.match(expected, {
              onNone: () =>
                db
                  .insert(table)
                  .values(values)
                  .onConflictDoNothing({ target: id })
                  .returning({ id })
                  .asEffect(),
              onSome: (current) =>
                db
                  .update(table)
                  .set(values)
                  .where(and(eq(id, key), eq(version, Number(current))))
                  .returning({ id })
                  .asEffect(),
            }),
          ),
          writeFailure(key),
        );

        return Array.isReadonlyArrayNonEmpty(written)
          ? next
          : yield* new VersionConflict({ aggregate: aggregate.name, id: key });
      }),
  }).pipe(
    Context.add(Records, {
      find: (lookup) =>
        query((db) =>
          db.select(columns).from(table).where(where(lookup)).primary().asEffect(),
        ).pipe(Effect.map(toStates)),
      // With no events to record, an erase answers no rows, so D1 can batch it
      // with the others of its transaction.
      erase: (lookup) =>
        recordsEvents
          ? query((db) =>
              db.deleteFrom(table).where(where(lookup)).returning({ id, version }).asEffect(),
            ).pipe(
              Effect.map((rows) =>
                Array.map(
                  rowsAs<{ readonly id: string; readonly version: number }>()(rows),
                  (row) => ({ id: row.id, version: BigInt(row.version) }),
                ),
              ),
            )
          : query((db) => db.deleteFrom(table).where(where(lookup)).asEffect()).pipe(Effect.as([])),
    }),
  );
};

const userRows = (tables: Portable.Tables): Rows<Auth.Types.User> => {
  const { users } = resolveSchema(tables);
  const toUser = userFromRow(users);
  return {
    table: users.table,
    columns: selection(users),
    toStates: (rows) => Array.map(rowsAs<UserRow>()(rows), toUser),
    toValues: (user) =>
      writeValues(users, {
        id: user.id,
        name: writeOptional(user.name),
        image: writeOptional(user.image),
        attributes: user.attributes,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      }),
  };
};

const apiKeyRows = (tables: Portable.Tables): Rows<Auth.ApiKey.ApiKey> => {
  const schema = resolveApiKeyTable(tables);
  return {
    table: schema.table,
    columns: schema.columns,
    toStates: (rows) => Array.map(rowsAs<ApiKeyRow>()(rows), toApiKey),
    toValues: (key) =>
      writeValues(schema, { id: key.id, createdAt: key.createdAt, ...mutableValues(key) }),
  };
};

/** The rows of an organization record, whose columns are keyed as its fields. */
const recordRows = <A extends { readonly id: string }>(
  table: OrmTable.AnyTable,
  fields: ReadonlyArray<keyof A & string>,
  optional: ReadonlyArray<keyof A & string> = [],
) => ({
  table,
  columns: columnsOf(table, fields),
  toStates: decode<A>(),
  toValues: (value: A) => nulls(value, optional),
});

/**
 * effect-domain's `SqlOutbox` on the stores' own database, for
 * {@link LayerOptions.outbox}. Create its table with `SqlOutbox.createTable`,
 * and drain it: nothing here deletes its rows.
 */
export const sqlOutboxLayer = (
  options?: SqlOutbox.Options,
): Layer.Layer<Outbox, never, OrmDatabase> =>
  SqlOutbox.layer(options).pipe(
    Layer.provide(
      Layer.effect(
        SqlClient.SqlClient,
        Effect.flatMap(OrmDatabase, (handle) => Effect.map(handle.client, (db) => db.sql)),
      ),
    ),
  );

const discard = Layer.succeed(Outbox, { record: () => Effect.void });

/**
 * The aggregates' backend over `tables`: effect-domain's `Transaction` and
 * `Repository`, and the core's `Records`, for every aggregate but the
 * policies, which this package has no tables for. Run a command of your own
 * against a stored instance with `Aggregate.execute` over it.
 */
export const backendLayer = (
  tables: Portable.Tables = Portable.tables,
  options?: LayerOptions,
): Layer.Layer<
  Auth.Domain.Backend<
    | "User"
    | "ApiKey"
    | "Organization"
    | "Membership"
    | "Invitation"
    | "Team"
    | "TeamMembership"
    | "OrganizationRole"
  >,
  never,
  OrmDatabase
> =>
  Layer.merge(
    options?.outbox ?? discard,
    Layer.effectContext(
      Effect.map(OrmDatabase, (handle) => {
        const recordsEvents = options?.outbox !== undefined;
        const domain = Auth.Domain;
        return Context.make(Transaction, { atomically: atomically(handle) }).pipe(
          Context.merge(model(domain.User, userRows(tables), handle, recordsEvents)),
          Context.merge(model(domain.ApiKey, apiKeyRows(tables), handle, recordsEvents)),
          Context.merge(
            model(
              domain.Organization,
              recordRows<Auth.Organization.Organization>(
                tables.organizations,
                organizationFields,
                optionalFields.organizations,
              ),
              handle,
              recordsEvents,
            ),
          ),
          Context.merge(
            model(
              domain.Membership,
              recordRows<Auth.Organization.Member>(
                tables.organizationMembers,
                memberFields,
                optionalFields.organizationMembers,
              ),
              handle,
              recordsEvents,
            ),
          ),
          Context.merge(
            model(
              domain.Invitation,
              recordRows<Auth.Organization.Invitation>(
                tables.organizationInvitations,
                invitationFields,
                optionalFields.organizationInvitations,
              ),
              handle,
              recordsEvents,
            ),
          ),
          Context.merge(
            model(
              domain.Team,
              recordRows<Auth.Organization.Team>(tables.teams, teamFields),
              handle,
              recordsEvents,
            ),
          ),
          Context.merge(
            model(
              domain.TeamMembership,
              recordRows<Auth.Organization.TeamMember>(tables.teamMembers, teamMemberFields),
              handle,
              recordsEvents,
            ),
          ),
          Context.merge(
            model(
              domain.OrganizationRole,
              recordRows<Auth.Organization.OrgRole>(tables.organizationRoles, orgRoleFields),
              handle,
              recordsEvents,
            ),
          ),
        );
      }),
    ),
  );

const storeFailure = (operation: string) => (cause: unknown) =>
  cause instanceof Auth.Errors.AuthError
    ? cause
    : new Auth.Errors.AuthError({ message: `Store operation failed: ${operation}`, cause });

/** The user stores: profile and attributes, and every sign-up path's `createUser`. */
const userStores = (tables: Portable.Tables) =>
  Layer.effectContext(
    Effect.gen(function* () {
      const userBackend = yield* Effect.context<Auth.Domain.Backend<"User">>();
      const writes = yield* Auth.Domain.makeUserServiceStore();
      const reads = yield* UserServiceStore.make(tables);
      const passwords = yield* EmailPasswordStore.make(tables);
      const oauth = yield* SignUpUserStores.makeOAuthUserStore(tables);
      const admin = yield* AdminUserStore.make(tables);

      const createUser = (input: EmailPasswordStore.CreateUserInput) =>
        EmailPasswordStore.newUser(input).pipe(
          Effect.flatMap(Auth.Domain.registerUser),
          Effect.map((created) => ({ user: created, created: true })),
          Effect.provideContext(userBackend),
        );
      const updateUser: (typeof Auth.OAuth.OAuthUserStore.Service)["updateUser"] = (
        userId,
        { name, image },
      ) =>
        Effect.gen(function* () {
          const updatedAt = yield* DateTime.now;
          const updated = yield* writes.updateProfile(userId, {
            updatedAt,
            ...(name !== undefined && { name }),
            ...(image !== undefined && { image }),
          });
          return yield* Effect.fromOption(
            updated,
            () => new Auth.Errors.AuthError({ message: "oauthUser.updateUser: user not found" }),
          );
        });

      return Context.make(Auth.User.UserServiceStore, { ...writes, get: reads.get }).pipe(
        Context.add(Auth.Email.EmailPasswordStore, { ...passwords, createUser }),
        Context.add(Auth.MagicLink.MagicLinkUserStore, { createUser }),
        Context.add(Auth.Email.EmailOtpUserStore, { createUser }),
        Context.add(Auth.OAuth.OAuthUserStore, { ...oauth, createUser, updateUser }),
        Context.add(Auth.Admin.AdminUserStore, {
          ...admin,
          createUser: ({ identifier: _identifier, ...input }) => createUser(input),
        }),
      );
    }),
  );

/** `ApiKeyStore`. A use stays one conditional `UPDATE`: every request makes one, and it has no event. */
const apiKeyStore = (tables: Portable.Tables) =>
  Layer.effect(
    Auth.ApiKey.ApiKeyStore,
    Effect.gen(function* () {
      const rows = yield* ApiKeyStore.make(tables, { versionColumn: tables.apiKeys.version });
      const writes = yield* Auth.Domain.makeApiKeyStore();

      return {
        ...rows,
        ...Struct.pick(writes, ["create", "update", "delete", "deleteByUserId"]),
      };
    }),
  );

/** The five `OrganizationStores`. */
const organizationStore = (tables: Portable.Tables) =>
  Layer.effectContext(
    Effect.gen(function* () {
      const handle = yield* OrmDatabase;
      const rows = yield* OrganizationStores.makeOrganizationStore(tables);
      const writes = yield* Auth.Domain.makeOrganizationStore();

      const domains = tables.organizationDomains;
      return Auth.Organization.organizationStores({
        ...rows,
        ...Struct.pick(writes, [
          "createOrganization",
          "updateOrganization",
          "createMember",
          "updateMember",
          "deleteMember",
          "createInvitation",
          "updateInvitation",
          "createTeam",
          "updateTeam",
          "deleteTeam",
          "addTeamMember",
          "removeTeamMember",
          "upsertOrgRole",
          "deleteOrgRole",
        ]),
        // Domain claims are no aggregate, so they go here, in the same transaction.
        deleteOrganization: (organizationId) =>
          atomically(handle)(
            Effect.andThen(
              writes.deleteOrganization(organizationId),
              Effect.flatMap(handle.client, (db) =>
                db.deleteFrom(domains).where(eq(domains.organizationId, organizationId)),
              ),
            ),
          ).pipe(Effect.asVoid, Effect.mapError(storeFailure("organization.delete"))),
      });
    }),
  );

/**
 * The stores of users, API keys and organizations over `tables`, each write a
 * command on its aggregate: decided from the stored instance, guarded by the
 * row's `version` and decided again when another writer got there first.
 *
 * A write to a record that does not exist fails, where the plain stores write
 * nothing and answer the record given.
 */
export const layer = (
  tables: Portable.Tables = Portable.tables,
  options?: LayerOptions,
): Layer.Layer<
  | Auth.User.UserServiceStore
  | Auth.Email.EmailPasswordStore
  | Auth.MagicLink.MagicLinkUserStore
  | Auth.Email.EmailOtpUserStore
  | Auth.OAuth.OAuthUserStore
  | Auth.Admin.AdminUserStore
  | Auth.ApiKey.ApiKeyStore
  | Auth.Organization.OrganizationStores,
  never,
  OrmDatabase
> =>
  Layer.mergeAll(userStores(tables), apiKeyStore(tables), organizationStore(tables)).pipe(
    Layer.provide(backendLayer(tables, options)),
  );
