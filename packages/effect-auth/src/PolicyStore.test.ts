import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Arr from "effect/Array";
import * as Schema from "effect/Schema";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import * as AuthorizationModel from "./AuthorizationModel.ts";
import * as Policy from "./Policy.ts";
import * as PolicyStore from "./PolicyStore.ts";

const Json = Schema.fromJsonString(Schema.Unknown);

const alice = Entity.ref("User", "alice");
const bob = Entity.ref("User", "bob");
const carol = Entity.ref("User", "carol");
const readDoc = Entity.ref("Action", "doc:read");
const doc1 = Entity.ref("Document", "doc-1");
const doc2 = Entity.ref("Document", "doc-2");

const at = (iso: string) => DateTime.makeUnsafe(iso);

/** `permit(principal == ?principal, action doc:read, resource == ?resource)`. */
const shareTemplate = PolicyStore.template({
  id: "share-doc",
  principal: PolicyStore.eqSlot,
  action: Policy.eq(readDoc),
  resource: PolicyStore.eqSlot,
  description: "Share a document with a user",
});

const link = (id: string, principal: Entity.EntityRef, resource: Entity.EntityRef) =>
  PolicyStore.makeLink({
    id,
    templateId: shareTemplate.id,
    principal,
    resource,
    now: at("2026-08-30T00:00:00.000Z"),
  });

const run = <A, E>(effect: Effect.Effect<A, E>) => effect;

/** `not(not(...has(context.x)))`, `depth` levels deep (the Has and its path are two). */
const nested = (depth: number): Condition.Condition =>
  Arr.reduce(
    Arr.range(3, depth),
    Condition.has("context", "x"),
    (inner: Condition.Condition): Condition.Condition => Condition.not(inner),
  );

describe("PolicyStore CRUD", () => {
  it.effect("stores, reads, updates and deletes policies", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      const policy = Policy.permit({ id: "p1", action: Policy.eq(readDoc) });

      expect(Option.isNone(yield* run(store.getPolicy("p1")))).toBe(true);
      expect(yield* run(store.createPolicy(policy))).toEqual(policy);
      expect(yield* run(store.getPolicy("p1"))).toEqual(Option.some(policy));
      expect(yield* run(store.listPolicies)).toEqual([policy]);

      const updated = Policy.forbid({ id: "p1", action: Policy.eq(readDoc) });
      expect(yield* run(store.updatePolicy(updated))).toEqual(Option.some(updated));
      expect(yield* run(store.getPolicy("p1"))).toEqual(Option.some(updated));

      yield* run(store.deletePolicy("p1"));
      expect(Option.isNone(yield* run(store.getPolicy("p1")))).toBe(true);
      // Deleting an absent policy is a no-op, not a failure.
      yield* run(store.deletePolicy("p1"));
    }),
  );

  it.effect("updatePolicy/updateTemplate return null when the row is absent", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      expect(Option.isNone(yield* run(store.updatePolicy(Policy.permit({ id: "ghost" }))))).toBe(
        true,
      );
      expect(Option.isNone(yield* run(store.updateTemplate(shareTemplate)))).toBe(true);
    }),
  );

  it.effect("creating a policy or template with an existing id fails like a unique index", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      const policy = Policy.permit({ id: "p1" });
      yield* run(store.createPolicy(policy));

      const policyResult = yield* run(Effect.result(store.createPolicy(policy)));
      expect(policyResult._tag).toBe("Failure");

      yield* run(store.createTemplate(shareTemplate));
      const templateResult = yield* run(Effect.result(store.createTemplate(shareTemplate)));
      expect(templateResult._tag).toBe("Failure");

      const record = link("l1", alice, doc1);
      yield* run(store.createLink(record));
      const linkResult = yield* run(Effect.result(store.createLink(record)));
      expect(linkResult._tag).toBe("Failure");
    }),
  );

  it.effect("lists links, optionally filtered by template", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      const other = PolicyStore.template({ id: "other", principal: PolicyStore.eqSlot });
      yield* run(store.createTemplate(shareTemplate));
      yield* run(store.createTemplate(other));

      const shared = link("l1", alice, doc1);
      const elsewhere = PolicyStore.makeLink({
        id: "l2",
        templateId: "other",
        principal: bob,
        now: at("2026-08-30T00:00:00.000Z"),
      });
      yield* run(store.createLink(shared));
      yield* run(store.createLink(elsewhere));

      expect(yield* run(store.getLink("l1"))).toEqual(Option.some(shared));
      expect(Option.isNone(yield* run(store.getLink("nope")))).toBe(true);
      expect(yield* run(store.listLinks())).toHaveLength(2);
      expect(yield* run(store.listLinks("share-doc"))).toEqual([shared]);

      yield* run(store.deleteLink("l1"));
      expect(yield* run(store.listLinks())).toEqual([elsewhere]);
      // Deleting an absent link is a no-op.
      yield* run(store.deleteLink("l1"));
    }),
  );

  it.effect("deleting a template cascades to its links, leaving other templates' links alone", () =>
    Effect.gen(function* () {
      const links = MutableHashMap.empty<string, PolicyStore.TemplateLink>();
      const store = PolicyStore.memoryPolicyStore({ links });
      const other = PolicyStore.template({ id: "other", principal: PolicyStore.eqSlot });
      yield* run(store.createTemplate(shareTemplate));
      yield* run(store.createTemplate(other));
      yield* run(store.createLink(link("l1", alice, doc1)));
      yield* run(store.createLink(link("l2", bob, doc1)));
      yield* run(
        store.createLink(
          PolicyStore.makeLink({
            id: "l3",
            templateId: "other",
            principal: carol,
            now: DateTime.nowUnsafe(),
          }),
        ),
      );

      yield* run(store.deleteTemplate("share-doc"));
      expect(Option.isNone(yield* run(store.getTemplate("share-doc")))).toBe(true);
      expect(Arr.fromIterable(MutableHashMap.keys(links))).toEqual(["l3"]);
      // No-op for an unknown template.
      yield* run(store.deleteTemplate("share-doc"));
    }),
  );

  it.effect("accepts pre-seeded maps", () =>
    Effect.gen(function* () {
      const policy = Policy.permit({ id: "seeded" });
      const policies = MutableHashMap.fromIterable([[policy.id, policy]]);
      const store = PolicyStore.memoryPolicyStore({ policies });
      expect(yield* run(store.getPolicy("seeded"))).toEqual(Option.some(policy));
      yield* run(store.createPolicy(Policy.permit({ id: "added" })));
      expect(Arr.fromIterable(MutableHashMap.keys(policies))).toEqual(["seeded", "added"]);
    }),
  );
});

describe("instantiate", () => {
  it("substitutes eq slots and gives the policy a stable, unique id", () => {
    const result = PolicyStore.instantiate(shareTemplate, link("l1", alice, doc1));
    expect(result).toEqual({
      ok: true,
      value: {
        _tag: "DeclarativePolicy",
        id: "share-doc#l1",
        effect: "permit",
        principal: Policy.eq(alice),
        action: Policy.eq(readDoc),
        resource: Policy.eq(doc1),
        description: "Share a document with a user",
      },
    });
  });

  it("substitutes in slots (hierarchy membership) and carries the when clause", () => {
    const orgTemplate = PolicyStore.template({
      id: "org-members",
      principal: PolicyStore.inSlot,
      resource: PolicyStore.inSlot,
      when: Condition.eq(Condition.attr("context", "mfa"), Condition.lit(true)),
    });
    const result = PolicyStore.instantiate(
      orgTemplate,
      PolicyStore.makeLink({
        id: "l1",
        templateId: "org-members",
        principal: Entity.ref("Role", "admin"),
        resource: Entity.ref("Org", "acme"),
        now: DateTime.nowUnsafe(),
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.principal).toEqual(Policy.inScope(Entity.ref("Role", "admin")));
    expect(result.value.resource).toEqual(Policy.inScope(Entity.ref("Org", "acme")));
    expect(result.value.when).toEqual(
      Condition.eq(Condition.attr("context", "mfa"), Condition.lit(true)),
    );
  });

  it("errors when a slot has no value", () => {
    const result = PolicyStore.instantiate(
      shareTemplate,
      PolicyStore.makeLink({
        id: "l1",
        templateId: "share-doc",
        principal: alice,
        now: DateTime.nowUnsafe(),
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.message).toContain("?resource");
  });

  it("a slotless template instantiates unchanged from a valueless link", () => {
    const flat = PolicyStore.template({ id: "flat", action: Policy.eq(readDoc) });
    const result = PolicyStore.instantiate(
      flat,
      PolicyStore.makeLink({
        id: "l1",
        templateId: "flat",
        now: DateTime.nowUnsafe(),
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.id).toBe("flat#l1");
    expect(result.value.principal).toEqual(Policy.any);
    expect(result.value.resource).toEqual(Policy.any);
  });

  it("errors on a value the template has no slot for (never a silent widening)", () => {
    const flat = PolicyStore.template({ id: "flat", principal: PolicyStore.eqSlot });
    const result = PolicyStore.instantiate(
      flat,
      PolicyStore.makeLink({
        id: "l1",
        templateId: "flat",
        principal: alice,
        resource: doc1,
        now: DateTime.nowUnsafe(),
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.message).toContain("no ?resource slot");
  });

  it("errors when the link targets another template", () => {
    const result = PolicyStore.instantiate(
      shareTemplate,
      PolicyStore.makeLink({
        id: "l1",
        templateId: "elsewhere",
        principal: alice,
        resource: doc1,
        now: DateTime.nowUnsafe(),
      }),
    );
    expect(result.ok).toBe(false);
  });
});

describe("effectivePolicies", () => {
  it.effect("combines stored policies with instantiated links", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      const stored = Policy.permit({ id: "p1", action: Policy.eq(readDoc) });
      yield* run(store.createPolicy(stored));
      yield* run(store.createTemplate(shareTemplate));
      yield* run(store.createLink(link("l1", alice, doc1)));
      yield* run(store.createLink(link("l2", bob, doc2)));

      const policies = yield* run(PolicyStore.effectivePolicies(store));
      expect(policies.map((policy) => policy.id)).toEqual(["p1", "share-doc#l1", "share-doc#l2"]);
    }),
  );

  it.effect("reflects template edits in every link (retroactive updates)", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      yield* run(store.createTemplate(shareTemplate));
      yield* run(store.createLink(link("l1", alice, doc1)));

      yield* run(store.updateTemplate({ ...shareTemplate, effect: "forbid" }));
      const policies = yield* run(PolicyStore.effectivePolicies(store));
      expect(policies.map((policy) => policy.effect)).toEqual(["forbid"]);
    }),
  );

  it.effect("fails (naming the link) when a link's template is missing", () =>
    Effect.gen(function* () {
      const links = MutableHashMap.empty<string, PolicyStore.TemplateLink>();
      const store = PolicyStore.memoryPolicyStore({ links });
      // A link that outlived its template (a store that skipped the cascade).
      MutableHashMap.set(links, "l1", link("l1", alice, doc1));

      const failure = yield* run(Effect.flip(PolicyStore.effectivePolicies(store)));
      expect(failure._tag).toBe("AuthError");
      expect(failure.message).toContain('"l1"');
      expect(failure.message).toContain("share-doc");
    }),
  );

  it.effect("fails (naming the link) when a link cannot be instantiated", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      yield* run(store.createTemplate(shareTemplate));
      yield* run(
        store.createLink(
          PolicyStore.makeLink({
            id: "broken",
            templateId: "share-doc",
            principal: alice,
            now: DateTime.nowUnsafe(),
          }),
        ),
      );

      const failure = yield* run(Effect.flip(PolicyStore.effectivePolicies(store)));
      expect(failure._tag).toBe("AuthError");
      expect(failure.message).toContain('"broken"');
      // Fail-closed: the broken link does not simply vanish from the policy set.
      expect(failure.message).toContain("?resource");
    }),
  );

  it.effect("a broken forbid link takes the whole policy set down rather than vanishing", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      yield* run(store.createPolicy(Policy.permit({ id: "allow-all" })));
      yield* run(
        store.createTemplate(
          PolicyStore.template({
            id: "ban",
            effect: "forbid",
            principal: PolicyStore.eqSlot,
          }),
        ),
      );
      yield* run(
        store.createLink(
          PolicyStore.makeLink({
            id: "ban-bob",
            templateId: "ban",
            now: DateTime.nowUnsafe(),
          }),
        ),
      );

      const failure = yield* run(Effect.flip(PolicyStore.effectivePolicies(store)));
      expect(failure._tag).toBe("AuthError");
    }),
  );
});

describe("effectivePolicies batching", () => {
  it.effect("reads templates once however many links there are", () =>
    Effect.gen(function* () {
      const inner = PolicyStore.memoryPolicyStore();
      yield* run(inner.createTemplate(shareTemplate));
      yield* run(inner.createLink(link("l1", alice, doc1)));
      yield* run(inner.createLink(link("l2", bob, doc2)));
      yield* run(inner.createLink(link("l3", carol, doc1)));
      const reads = { get: 0, list: 0 };
      const store: typeof PolicyStore.PolicyStore.Service = {
        ...inner,
        getTemplate: (id) => Effect.suspend(() => (reads.get++, inner.getTemplate(id))),
        listTemplates: Effect.suspend(() => (reads.list++, inner.listTemplates)),
      };

      const policies = yield* run(PolicyStore.effectivePolicies(store));
      expect(policies).toHaveLength(3);
      expect(reads).toEqual({ get: 0, list: 1 });
    }),
  );
});

// Wide rather than deep: each Has is two nodes (itself and its path).
const wide = (count: number) =>
  Condition.or(...Arr.makeBy(count, () => Condition.has("context", "x")));

describe("condition bounds", () => {
  it("measures depth through objects and arrays, and counts nodes", () => {
    expect(Condition.isWithinBounds(nested(Condition.maxDepth))).toBe(true);
    expect(Condition.isWithinBounds(nested(Condition.maxDepth + 1))).toBe(false);
    // `and` adds two levels: the And object and its conditions array.
    expect(Condition.isWithinBounds(Condition.and(nested(Condition.maxDepth - 2)))).toBe(true);
    expect(Condition.isWithinBounds(Condition.and(nested(Condition.maxDepth - 1)))).toBe(false);
    expect(Condition.isWithinBounds(wide((Condition.maxNodes - 2) / 2))).toBe(true);
    expect(Condition.isWithinBounds(wide(Condition.maxNodes / 2))).toBe(false);
  });

  it.effect("rejects a stored condition too deep to decode as a SchemaError, not a defect", () =>
    Effect.gen(function* () {
      // Deep enough to overflow the recursive decoder were it not checked first.
      const deep = nested(100_000);
      const policy = yield* run(
        Effect.exit(
          PolicyStore.decodePolicyDocument({
            version: 1,
            policy: { ...Policy.permit({ id: "p" }), when: deep },
          }),
        ),
      );
      expect(Exit.isFailure(policy) && Cause.hasFails(policy.cause)).toBe(true);
      expect(Exit.isFailure(policy) && Cause.hasDies(policy.cause)).toBe(false);

      const template = yield* run(
        Effect.exit(
          PolicyStore.decodeTemplateDocument({
            version: 1,
            template: { ...shareTemplate, when: deep },
          }),
        ),
      );
      expect(Exit.isFailure(template) && Cause.hasFails(template.cause)).toBe(true);
      expect(Exit.isFailure(template) && Cause.hasDies(template.cause)).toBe(false);
    }),
  );

  it.effect("decodes a condition at the limit", () =>
    Effect.gen(function* () {
      const policy = { ...Policy.permit({ id: "p" }), when: nested(Condition.maxDepth) };
      const decoded = yield* run(PolicyStore.decodePolicyDocument({ version: 1, policy }));
      expect(decoded.policy).toEqual(policy);
    }),
  );

  it.effect("the memory store refuses to write a condition beyond the bounds", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      const deep = nested(Condition.maxDepth + 1);
      yield* run(store.createPolicy(Policy.permit({ id: "p" })));
      yield* run(store.createTemplate(shareTemplate));

      const failures = [
        yield* run(Effect.flip(store.createPolicy({ ...Policy.permit({ id: "q" }), when: deep }))),
        yield* run(Effect.flip(store.updatePolicy({ ...Policy.permit({ id: "p" }), when: deep }))),
        yield* run(Effect.flip(store.createTemplate({ ...shareTemplate, id: "t2", when: deep }))),
        yield* run(Effect.flip(store.updateTemplate({ ...shareTemplate, when: deep }))),
      ];
      expect(Arr.map(failures, (failure) => failure._tag)).toEqual(Arr.replicate("AuthError", 4));
      expect(Option.isNone(yield* run(store.getPolicy("q")))).toBe(true);
      expect(Option.getOrUndefined(yield* run(store.getPolicy("p")))?.when).toBeUndefined();
      expect(
        Option.getOrUndefined(yield* run(store.getTemplate("share-doc")))?.when,
      ).toBeUndefined();
    }),
  );
});

describe("document format", () => {
  it.effect("roundtrips a policy document through JSON", () =>
    Effect.gen(function* () {
      const policy = Policy.permit({
        id: "doc-owner-read",
        principal: Policy.isType("User"),
        action: Policy.eq(readDoc),
        resource: Policy.isType("Document"),
        when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
        description: "Owners may read their documents",
      });
      const document = PolicyStore.policyDocument(policy);

      const encoded = yield* run(PolicyStore.encodePolicyDocument(document));
      const json = yield* Schema.decodeEffect(Json)(yield* Schema.encodeEffect(Json)(encoded));
      const decoded = yield* run(PolicyStore.decodePolicyDocument(json));

      expect(decoded).toEqual(document);
      expect(decoded.version).toBe(1);
    }),
  );

  it.effect("roundtrips a template document through JSON, slots and all", () =>
    Effect.gen(function* () {
      const document = PolicyStore.templateDocument(shareTemplate);
      const encoded = yield* run(PolicyStore.encodeTemplateDocument(document));
      const json = yield* Schema.decodeEffect(Json)(yield* Schema.encodeEffect(Json)(encoded));
      const decoded = yield* run(PolicyStore.decodeTemplateDocument(json));
      expect(decoded).toEqual(document);
      expect(decoded.template.principal).toEqual(PolicyStore.eqSlot);
    }),
  );

  it.effect("rejects an unknown version and a malformed body", () =>
    Effect.gen(function* () {
      const wrongVersion = yield* run(
        Effect.result(
          PolicyStore.decodePolicyDocument({
            version: 2,
            policy: Policy.permit({ id: "p" }),
          }),
        ),
      );
      expect(wrongVersion._tag).toBe("Failure");

      const malformed = yield* run(
        Effect.result(
          PolicyStore.decodeTemplateDocument({
            version: 1,
            template: {
              _tag: "PolicyTemplate",
              id: "t",
              effect: "permit",
              principal: { _tag: "eqSlot" },
              // Action slots do not exist: the action position takes a Scope only.
              action: { _tag: "eqSlot" },
              resource: { _tag: "any" },
            },
          }),
        ),
      );
      expect(malformed._tag).toBe("Failure");
    }),
  );
});

describe("template-linked sharing (integration)", () => {
  it.effect("two links grant exactly two principals on exactly that document", () =>
    Effect.gen(function* () {
      const store = PolicyStore.memoryPolicyStore();
      yield* run(store.createTemplate(shareTemplate));
      yield* run(store.createLink(link("share-alice", alice, doc1)));
      yield* run(store.createLink(link("share-bob", bob, doc1)));

      const policies = yield* run(PolicyStore.effectivePolicies(store));
      const allows = (principal: Entity.EntityRef, resource: Entity.EntityRef) =>
        Policy.decidePure(policies, Policy.request({ principal, action: readDoc, resource }))
          .allowed;

      expect(allows(alice, doc1)).toBe(true);
      expect(allows(bob, doc1)).toBe(true);
      // Not shared with carol, and the grant does not leak to another document.
      expect(allows(carol, doc1)).toBe(false);
      expect(allows(alice, doc2)).toBe(false);
      // Nor to another action.
      expect(
        Policy.decidePure(
          policies,
          Policy.request({
            principal: alice,
            action: Entity.ref("Action", "doc:delete"),
            resource: doc1,
          }),
        ).allowed,
      ).toBe(false);

      // Revoking one link revokes exactly that grant.
      yield* run(store.deleteLink("share-bob"));
      const after = yield* run(PolicyStore.effectivePolicies(store));
      expect(
        Policy.decidePure(
          after,
          Policy.request({ principal: bob, action: readDoc, resource: doc1 }),
        ).allowed,
      ).toBe(false);
      expect(
        Policy.decidePure(
          after,
          Policy.request({ principal: alice, action: readDoc, resource: doc1 }),
        ).allowed,
      ).toBe(true);
    }),
  );
});

describe("validateTemplates", () => {
  const model = AuthorizationModel.make({
    entities: {
      User: {},
      Document: { memberOf: ["Folder"] },
      Folder: {},
    },
    actions: {
      "doc:read": { appliesTo: { principal: ["User"], resource: ["Document"] } },
    },
  });

  it("accepts a well-formed template: slots validate trivially", () => {
    expect(PolicyStore.validateTemplates(model, [shareTemplate])).toEqual([]);
  });

  it("flags undeclared entity types and actions, keyed by template id", () => {
    const bad = PolicyStore.template({
      id: "bad",
      principal: Policy.isType("Robot"),
      action: Policy.eq(Entity.ref("Action", "doc:teleport")),
      resource: PolicyStore.eqSlot,
      when: Condition.eq(Condition.principal, Condition.entityLit(Entity.ref("Ghost", "g1"))),
    });
    const issues = PolicyStore.validateTemplates(model, [bad]);
    expect(issues.map((issue) => issue.policyId)).toEqual(["bad", "bad", "bad"]);
    expect(issues.map((issue) => issue.message)).toEqual([
      expect.stringContaining("Robot"),
      expect.stringContaining("doc:teleport"),
      expect.stringContaining("Ghost"),
    ]);
  });

  it("does not constrain a slot against the action's appliesTo", () => {
    // A pinned wrong type is flagged...
    const pinned = PolicyStore.template({
      id: "pinned",
      principal: Policy.isType("Folder"),
      action: Policy.eq(readDoc),
    });
    expect(PolicyStore.validateTemplates(model, [pinned])).toHaveLength(1);

    // ...while the slot form carries no type to check yet.
    const slotted = PolicyStore.template({
      id: "slotted",
      principal: PolicyStore.eqSlot,
      action: Policy.eq(readDoc),
      resource: PolicyStore.eqSlot,
    });
    expect(PolicyStore.validateTemplates(model, [slotted])).toEqual([]);
  });
});
