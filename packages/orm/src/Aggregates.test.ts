/**
 * Integration level: the aggregate-backed stores over the `auth_*` tables, on
 * PGlite and on `node:sqlite`: the core's conformance suites with and without
 * an outbox, and what the aggregates add.
 */

import { it } from "@effect/vitest";
import * as SqlOutbox from "@thomasfosterau/effect-domain/SqlOutbox";
import { Transaction } from "@thomasfosterau/effect-domain/Transaction";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as String from "effect/String";
import * as SqlClient from "effect/sql/SqlClient";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import { eq } from "@thomasfosterau/effect-orm";
import { afterAll, beforeAll, describe, expect } from "vite-plus/test";
import * as Aggregates from "./Aggregates.ts";
import { OrmDatabase } from "./Database.ts";
import * as OrganizationStores from "./OrganizationStores.ts";
import * as Portable from "./Portable.ts";
import * as UserStore from "./UserStore.ts";
import { engines, runtime } from "./testing/Engines.ts";

const at = DateTime.makeUnsafe(1_000);
const tables = Portable.tables;

const user = (id: string): Auth.Types.User => ({
  id,
  attributes: { plan: "free" },
  createdAt: at,
  updatedAt: at,
});

const apiKey = (id: string): Auth.ApiKey.ApiKey => ({
  id,
  userId: "ada",
  start: "abc123",
  keyHash: `hash-of-${id}`,
  enabled: true,
  metadata: {},
  remaining: 5,
  createdAt: at,
  updatedAt: at,
});

const organization = (id: string): Auth.Organization.Organization => ({
  id,
  name: id,
  slug: id,
  metadata: {},
  createdAt: at,
});

const createOutbox = Effect.fn("createOutbox")(function* () {
  const db = yield* (yield* OrmDatabase).client;
  yield* SqlOutbox.createTable().pipe(Effect.provideService(SqlClient.SqlClient, db.sql));
});

/** The events recorded so far, oldest first, as `aggregate id version type`. */
const recorded = Effect.fn("recorded")(function* () {
  const db = yield* (yield* OrmDatabase).client;
  const rows = yield* db.sql<{
    readonly aggregate: string;
    readonly aggregate_id: string;
    readonly version: unknown;
    readonly event_type: string;
  }>`SELECT * FROM effect_domain_outbox ORDER BY position`;

  return rows.map(
    (row) =>
      `${row.aggregate} ${row.aggregate_id} ${globalThis.String(row.version)} ${row.event_type}`,
  );
});

const versionOf = (id: string) =>
  Effect.gen(function* () {
    const db = yield* (yield* OrmDatabase).client;
    const rows = yield* db
      .select({ version: tables.apiKeys.version })
      .from(tables.apiKeys)
      .where(eq(tables.apiKeys.id, id));

    return rows.map((row) => row.version);
  });

const portable = engines.filter((engine) => engine.tables === tables);

portable.forEach(({ label, database }) => {
  ["discarded", "recorded"].forEach((events) => {
    const outbox = events === "recorded" ? { outbox: Aggregates.sqlOutboxLayer() } : {};
    const backend = Aggregates.backendLayer(tables, outbox);
    const stores = runtime(
      Layer.mergeAll(UserStore.layer(tables), Aggregates.layer(tables, outbox), backend),
      database,
    );
    beforeAll(() => stores.runPromise(createOutbox()));
    afterAll(() => stores.dispose());

    const seedUser = Auth.Domain.registerUser;
    const name = `${label}, events ${events}`;
    conformance(`${name}: UserStore`, Testing.userStoreConformance({ seedUser }), (effect) =>
      stores.runPromise(effect),
    );
    conformance(
      `${name}: UserServiceStore`,
      Testing.userServiceStoreConformance({ seedUser }),
      (effect) => stores.runPromise(effect),
    );
    conformance(`${name}: ApiKeyStore`, Testing.apiKeyStoreConformance(), (effect) =>
      stores.runPromise(effect),
    );
    conformance(`${name}: OrganizationStore`, Testing.organizationStoreConformance(), (effect) =>
      stores.runPromise(effect),
    );
  });

  describe(`Aggregates (${label})`, { timeout: 30_000 }, () => {
    const outbox = { outbox: Aggregates.sqlOutboxLayer() };
    const stores = Layer.mergeAll(
      Aggregates.layer(tables, outbox),
      Aggregates.backendLayer(tables, outbox),
      OrganizationStores.organizationDomainLayer(tables),
    ).pipe(Layer.provideMerge(database));
    const withStores = Effect.provide(stores);

    it.effect("records each write's events, a sign-up's and a cascade's among them", () =>
      Effect.gen(function* () {
        yield* createOutbox();
        const passwords = yield* Auth.Email.EmailPasswordStore;
        const oauth = yield* Auth.OAuth.OAuthUserStore;
        const { user: ada } = yield* passwords.createUser({ name: "Ada" });
        const updateUser = yield* Effect.fromOption(Option.fromUndefinedOr(oauth.updateUser));
        const updated = yield* updateUser(ada.id, { name: "Ada L." });
        expect(updated.name).toBe("Ada L.");

        const organizations = yield* Auth.Organization.OrganizationStore;
        const teams = yield* Auth.Organization.TeamStore;
        const domains = yield* Auth.Organization.OrganizationDomainStore;
        yield* organizations.createOrganization(organization("acme"));
        yield* Effect.forEach(
          ["t1", "t2"],
          (id) =>
            Effect.andThen(
              teams.createTeam({
                id,
                organizationId: "acme",
                name: id,
                createdAt: at,
                updatedAt: at,
              }),
              teams.addTeamMember({
                id: `${id}-ada`,
                teamId: id,
                userId: ada.id,
                createdAt: at,
              }),
            ),
          { concurrency: 1 },
        );
        yield* domains.create({
          id: "d1",
          organizationId: "acme",
          domain: "acme.test",
          verificationState: "pending",
          verificationStrategy: "dns",
          createdAt: at,
        });
        yield* organizations.deleteOrganization("acme");
        expect(yield* domains.listByOrganization("acme")).toEqual([]);

        const events = yield* recorded();
        expect(events.slice(0, 3)).toEqual([
          `User ${ada.id} 0 UserRegistered`,
          `User ${ada.id} 1 ProfileEdited`,
          "Organization acme 0 OrganizationCreated",
        ]);
        expect(Array.sort(events.slice(7), String.Order)).toEqual([
          "Organization acme 1 OrganizationDeleted",
          "Team t1 1 TeamDeleted",
          "Team t2 1 TeamDeleted",
          "TeamMembership t1-ada 1 TeamMembershipDeleted",
          "TeamMembership t2-ada 1 TeamMembershipDeleted",
        ]);
      }).pipe(withStores),
    );

    it.effect("a caller's rollback takes the write and its events with it", () =>
      Effect.gen(function* () {
        yield* createOutbox();
        const keys = yield* Auth.ApiKey.ApiKeyStore;
        const transaction = yield* Transaction;
        yield* transaction
          .atomically(Effect.andThen(keys.create(apiKey("k")), Effect.fail("abandoned")))
          .pipe(Effect.flip);
        expect(Option.isNone(yield* keys.get("k"))).toBe(true);
        expect(yield* recorded()).toEqual([]);
      }).pipe(withStores),
    );

    it.effect("concurrent attribute updates all land, one version each", () =>
      Effect.gen(function* () {
        yield* createOutbox();
        yield* Auth.Domain.registerUser(user("ada"));
        const users = yield* Auth.User.UserServiceStore;
        yield* Effect.forEach(
          Array.range(1, 8),
          (count) =>
            users.updateAttributes("ada", { set: { [`k${count}`]: count }, updatedAt: at }),
          { concurrency: "unbounded" },
        );
        const stored = yield* Effect.flatMap(users.get("ada"), Effect.fromOption);
        expect(Record.keys(stored.attributes)).toHaveLength(9);
        expect((yield* recorded()).at(-1)).toBe("User ada 8 AttributesChanged");
      }).pipe(withStores),
    );

    it.effect("a use of a key moves its version on, with no event", () =>
      Effect.gen(function* () {
        yield* createOutbox();
        const keys = yield* Auth.ApiKey.ApiKeyStore;
        yield* keys.create(apiKey("k"));
        yield* keys.recordUse("k", { usedAt: at });
        expect(yield* versionOf("k")).toEqual([1]);
        expect(yield* recorded()).toHaveLength(1);
      }).pipe(withStores),
    );

    it.effect("names the unique constraint a write breaks as its aggregate does", () =>
      Effect.gen(function* () {
        yield* createOutbox();
        const keys = yield* Auth.ApiKey.ApiKeyStore;
        const members = yield* Auth.Organization.MemberStore;
        yield* keys.create(apiKey("k"));
        const taken = yield* Effect.flip(keys.create({ ...apiKey("k2"), keyHash: "hash-of-k" }));
        expect(taken.cause).toMatchObject({ constraint: "ApiKey.key_hash" });

        const member = { organizationId: "acme", userId: "ada", role: "member", createdAt: at };
        yield* members.createMember({ ...member, id: "m1" });
        const twice = yield* Effect.flip(members.createMember({ ...member, id: "m2" }));
        expect(twice.cause).toMatchObject({ constraint: "Membership.organization_user" });
      }).pipe(withStores),
    );

    it.effect("a write to a deleted user fails rather than bringing it back", () =>
      Effect.gen(function* () {
        yield* createOutbox();
        yield* Auth.Domain.registerUser(user("ada"));
        const users = yield* Auth.User.UserServiceStore;
        const oauth = yield* Auth.OAuth.OAuthUserStore;
        yield* users.delete("ada");
        expect((yield* Effect.flip(users.update(user("ada"))))._tag).toBe("AuthError");
        const updateUser = yield* Effect.fromOption(Option.fromUndefinedOr(oauth.updateUser));
        expect((yield* Effect.flip(updateUser("ada", { name: "Ada" })))._tag).toBe("AuthError");
        expect(Option.isNone(yield* users.get("ada"))).toBe(true);
      }).pipe(withStores),
    );
  });
});
