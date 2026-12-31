/**
 * The store conformance suites over the aggregate-backed stores, in both of
 * effect-domain's transaction modes, and what the aggregates add to them:
 * one decision per write, and events that carry no personal data or secret.
 */
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import { MemoryBackend } from "@thomasfosterau/effect-domain/Testing";
import { InTransaction, Transaction } from "@thomasfosterau/effect-domain/Transaction";
import { VersionConflict } from "@thomasfosterau/effect-domain/Errors";
import { type ApiKey, ApiKeyStore } from "../ApiKey.ts";
import * as Condition from "../Condition.ts";
import * as Entity from "../Entity.ts";
import { type Member, type Organization, MemberStore, OrganizationStore } from "../Organization.ts";
import * as Policy from "../Policy.ts";
import * as PolicyStore from "../PolicyStore.ts";
import * as Testing from "../testing/index.ts";
import type * as Types from "../Types.ts";
import { UserServiceStore } from "../User.ts";
import * as Domain from "./index.ts";

const at = DateTime.makeUnsafe("2026-12-01T00:00:00.000Z");

const user = (id: string): Types.User => ({
  id,
  name: "Ada",
  createdAt: at,
  updatedAt: at,
  attributes: { role: "member" },
});

const apiKey = (id: string): ApiKey => ({
  id,
  start: "abc123",
  keyHash: `hash-of-${id}`,
  userId: "ada",
  enabled: true,
  remaining: 1,
  metadata: {},
  createdAt: at,
  updatedAt: at,
});

const organization = (id: string): Organization => ({
  id,
  name: id,
  slug: id,
  metadata: {},
  createdAt: at,
});

const member = (id: string, organizationId = "acme"): Member => ({
  id,
  organizationId,
  userId: "ada",
  role: "member",
  createdAt: at,
});

const domain = (staged = false) =>
  Layer.provideMerge(Domain.layer, Testing.memoryDomain({ staged }));

const events = MemoryBackend.pipe(
  Effect.flatMap(({ outbox }) => Ref.get(outbox)),
  Effect.map(Array.flatMap((entry) => entry.events)),
);

/** An API key repository whose first `conflicts` saves lose the race after writing. */
const racing = (conflicts: number) =>
  Layer.effect(
    Domain.ApiKey.aggregate.Repository,
    Effect.gen(function* () {
      const inner = yield* Domain.ApiKey.aggregate.Repository;
      const left = yield* Ref.make(conflicts);

      const lose = Effect.flatMap(
        Ref.getAndUpdate(left, (count) => count - 1),
        (count) =>
          count > 0
            ? Effect.fail(new VersionConflict({ aggregate: "ApiKey", id: "k" }))
            : Effect.void,
      );
      return Domain.ApiKey.aggregate.Repository.of({
        ...inner,
        save: (change) => Effect.tap(inner.save(change), () => lose),
      });
    }),
  );

/** Every store over an API key repository that loses `conflicts` races. */
const over = (conflicts: number) =>
  Domain.layer.pipe(
    Layer.provideMerge(racing(conflicts)),
    Layer.provideMerge(Testing.memoryDomain()),
  );

const link = (id: string, templateId: string) =>
  PolicyStore.makeLink({ id, templateId, principal: Entity.ref("User", "ada"), now: at });

const register = <E, R>(suite: Testing.ConformanceSuite<E, R>, layer: Layer.Layer<R>) =>
  describe(`${suite.contract} conformance`, () => {
    Array.forEach(suite.cases, (testCase) => {
      it.effect(testCase.name, () => testCase.run.pipe(Effect.provide(layer)));
    });
  });

Array.forEach(["interactive", "staged"], (mode) => {
  const staged = mode === "staged";
  describe(`${mode} transactions`, () => {
    register(Testing.userStoreConformance({ seedUser: Domain.registerUser }), domain(staged));
    register(
      Testing.userServiceStoreConformance({ seedUser: Domain.registerUser }),
      domain(staged),
    );
    register(Testing.apiKeyStoreConformance(), domain(staged));
    register(Testing.organizationStoreConformance(), domain(staged));
  });
});

describe("users", () => {
  it.effect("records which attribute keys changed, never their values or the profile", () =>
    Effect.gen(function* () {
      const store = yield* UserServiceStore;
      yield* Domain.registerUser(user("ada"));
      yield* store.updateProfile("ada", { name: "Ada Lovelace", updatedAt: at });
      yield* store.updateAttributes("ada", { set: { a: "x" }, remove: ["role"], updatedAt: at });
      yield* store.delete("ada");
      expect(Option.isNone(yield* store.get("ada"))).toBe(true);
      expect(yield* events).toEqual([
        { _tag: "UserRegistered", payload: { _tag: "UserRegistered" } },
        { _tag: "ProfileEdited", payload: { _tag: "ProfileEdited" } },
        {
          _tag: "AttributesChanged",
          payload: { _tag: "AttributesChanged", keys: ["a", "role"] },
        },
        { _tag: "UserDeleted", payload: { _tag: "UserDeleted" } },
      ]);
    }).pipe(Effect.provide(domain())),
  );

  it.effect("a whole-user write to a deleted user fails rather than bringing it back", () =>
    Effect.gen(function* () {
      const store = yield* UserServiceStore;
      yield* Domain.registerUser(user("ada"));
      yield* store.delete("ada");
      const error = yield* Effect.flip(store.update(user("ada")));
      expect(error._tag).toBe("AuthError");
      expect(Option.isNone(yield* store.get("ada"))).toBe(true);
    }).pipe(Effect.provide(domain())),
  );

  it.effect("an attribute that is not JSON is an AuthError, not a defect", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        Domain.registerUser({ ...user("ada"), attributes: { n: Number.NaN } }),
      );
      expect(error._tag).toBe("AuthError");
      // The failure reaches a log, so it never quotes the record.
      expect(error.cause).toMatchObject({
        message: "The User record does not match its schema",
      });
    }).pipe(Effect.provide(domain())),
  );
});

describe("version conflicts", () => {
  it.effect("decides again, and applies the write once", () =>
    Effect.gen(function* () {
      const store = yield* ApiKeyStore;
      yield* store.create(apiKey("k"));
      const spent = yield* store.recordUse("k", { usedAt: at });
      expect(Option.map(spent, (key) => key.remaining)).toEqual(Option.some(0));
      // One event from the create that won, none from those rolled back.
      expect(yield* events).toHaveLength(1);
    }).pipe(Effect.provide(over(3))),
  );

  it.effect("gives up with an AuthError, having written nothing", () =>
    Effect.gen(function* () {
      const store = yield* ApiKeyStore;
      const error = yield* Effect.flip(store.create(apiKey("k")));
      expect(error._tag).toBe("AuthError");
      expect(Option.isNone(yield* store.get("k"))).toBe(true);
    }).pipe(Effect.provide(over(1000))),
  );
});

describe("a caller's own transaction", () => {
  it.effect("rolls every store write back with it", () =>
    Effect.gen(function* () {
      const organizations = yield* OrganizationStore;
      const keys = yield* ApiKeyStore;
      const transaction = yield* Transaction;
      yield* transaction
        .atomically(
          Effect.gen(function* () {
            yield* InTransaction;
            yield* organizations.createOrganization(organization("acme"));
            yield* keys.create(apiKey("k"));
            return yield* Effect.fail("abandoned");
          }),
        )
        .pipe(Effect.flip);
      expect(Option.isNone(yield* organizations.getOrganizationById("acme"))).toBe(true);
      expect(Option.isNone(yield* keys.get("k"))).toBe(true);
      expect(yield* events).toEqual([]);
    }).pipe(Effect.provide(domain())),
  );
});

describe("api keys", () => {
  it.effect("no event carries a key's digest", () =>
    Effect.gen(function* () {
      const store = yield* ApiKeyStore;
      yield* store.create(apiKey("k"));
      yield* store.update("k", { enabled: false, updatedAt: apiKey("k").updatedAt });
      yield* store.delete("k");
      const json = yield* Schema.encodeEffect(Schema.fromJsonString(Schema.Unknown))(yield* events);
      expect(json).toContain("ApiKeyIssued");
      expect(json).not.toContain("hash-of");
    }).pipe(Effect.provide(domain())),
  );

  it.effect("refuses a second key with one digest", () =>
    Effect.gen(function* () {
      const store = yield* ApiKeyStore;
      yield* store.create(apiKey("k"));
      const error = yield* Effect.flip(store.create({ ...apiKey("k2"), keyHash: "hash-of-k" }));
      expect(error.cause).toMatchObject({ constraint: "ApiKey.key_hash" });
    }).pipe(Effect.provide(domain())),
  );
});

describe("memberships", () => {
  it.effect("names what changed: the role, a deactivation, a reactivation", () =>
    Effect.gen(function* () {
      const members = yield* MemberStore;
      yield* members.createMember(member("m"));
      yield* members.updateMember({ ...member("m"), role: "admin" });
      yield* members.updateMember({ ...member("m"), role: "admin", status: "inactive" });
      yield* members.updateMember({ ...member("m"), role: "admin", status: "active" });
      expect(Array.map(yield* events, (event) => event._tag)).toEqual([
        "MemberJoined",
        "MemberRoleChanged",
        "MemberDeactivated",
        "MemberReactivated",
      ]);
    }).pipe(Effect.provide(domain())),
  );

  it.effect("a write cannot move a membership to another organization", () =>
    Effect.gen(function* () {
      const members = yield* MemberStore;
      yield* members.createMember(member("m"));
      const error = yield* Effect.flip(members.updateMember(member("m", "globex")));
      expect(error.cause).toBeInstanceOf(Domain.MembershipMoved);
      expect(yield* members.getMemberById("m")).toEqual(Option.some(member("m")));
    }).pipe(Effect.provide(domain())),
  );
});

describe("policies", () => {
  const readDoc = Entity.ref("Action", "doc:read");
  const policy = Policy.permit({ id: "p1", action: Policy.eq(readDoc) });
  const template = PolicyStore.template({ id: "share", principal: PolicyStore.eqSlot });

  it.effect("stores, reads, replaces and deletes, answering None for an unknown id", () =>
    Effect.gen(function* () {
      const store = yield* PolicyStore.PolicyStore;
      expect(yield* store.createPolicy(policy)).toEqual(policy);
      expect((yield* Effect.flip(store.createPolicy(policy)))._tag).toBe("AuthError");
      const forbid = Policy.forbid({ id: "p1", action: Policy.eq(readDoc) });
      expect(yield* store.updatePolicy(forbid)).toEqual(Option.some(forbid));
      expect(yield* store.listPolicies).toEqual([forbid]);
      expect(Option.isNone(yield* store.updatePolicy({ ...policy, id: "ghost" }))).toBe(true);
      expect(Option.isNone(yield* store.updateTemplate(template))).toBe(true);
      yield* store.deletePolicy("p1");
      yield* store.deletePolicy("p1");
      expect(Option.isNone(yield* store.getPolicy("p1"))).toBe(true);
    }).pipe(Effect.provide(domain())),
  );

  it.effect("deleting a template erases its links and no other template's", () =>
    Effect.gen(function* () {
      const store = yield* PolicyStore.PolicyStore;
      const other = PolicyStore.template({ id: "other", principal: PolicyStore.eqSlot });
      yield* store.createTemplate(template);
      yield* store.createTemplate(other);
      yield* store.createLink(link("l1", "share"));
      yield* store.createLink(link("l2", "other"));
      expect(yield* store.listLinks("share")).toEqual([link("l1", "share")]);
      yield* store.deleteTemplate("share");
      expect(Option.isNone(yield* store.getTemplate("share"))).toBe(true);
      expect(yield* store.listLinks()).toEqual([link("l2", "other")]);
      expect(yield* store.listTemplates).toEqual([other]);
      yield* store.deleteLink("l2");
      expect(Option.isNone(yield* store.getLink("l2"))).toBe(true);
    }).pipe(Effect.provide(domain())),
  );

  it.effect("refuses a condition nested past the bounds", () =>
    Effect.gen(function* () {
      const store = yield* PolicyStore.PolicyStore;
      const tooDeep = Array.reduce(
        Array.range(1, Condition.maxDepth + 1),
        Condition.has("context", "x"),
        (inner: Condition.Condition): Condition.Condition => Condition.not(inner),
      );
      const error = yield* Effect.flip(store.createPolicy({ ...policy, when: tooDeep }));
      expect(error._tag).toBe("AuthError");
      expect(yield* store.listPolicies).toEqual([]);
    }).pipe(Effect.provide(domain())),
  );
});
