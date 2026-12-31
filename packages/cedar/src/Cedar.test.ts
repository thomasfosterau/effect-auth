import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import { Condition, Entity, Policy, PolicyStore } from "@thomasfosterau/effect-auth";
import * as Cedar from "./Cedar.ts";
import {
  alice,
  condition,
  corePolicies,
  deepestPolicy,
  doc1,
  linkedAt,
  links,
  otherPolicies,
  readDoc,
  shareTemplate,
  succeeded,
  templates,
} from "./Policies.fixtures.ts";

const jsonString = Schema.fromJsonString(Schema.Unknown);
const encodeJson = Schema.encodeSync(jsonString);
const decodeJson = Schema.decodeSync(jsonString);

const attr = Condition.attr("resource", "x");
const cron = Entity.ref("System", "cron");
const all = { op: "All" };
const guard = {
  kind: "unless",
  body: { is: { left: { Var: "principal" }, entity_type: "System" } },
};
const principalX = { ".": { left: { Var: "principal" }, attr: "x" } };

interface Changes {
  readonly effect?: string;
  readonly principal?: unknown;
  readonly action?: unknown;
  readonly resource?: unknown;
  readonly conditions?: ReadonlyArray<unknown>;
  readonly annotations?: unknown;
  readonly priority?: number;
}

/** A Cedar JSON permit, with what the case changes. */
const cedarPolicy = (changes: Changes = {}) => ({
  effect: "permit",
  principal: all,
  action: all,
  resource: all,
  conditions: [],
  annotations: { id: "p" },
  ...changes,
});
const whenBody = (body: unknown) => cedarPolicy({ conditions: [{ kind: "when", body }] });
const imported = (json: unknown) => succeeded(Cedar.fromCedarJson(json));

const expectUnsupported = (
  result: Result.Result<unknown, Cedar.CedarUnsupported>,
  construct: string,
) => {
  expect(Result.isFailure(result) ? result.failure : result).toMatchObject({
    _tag: "CedarUnsupported",
    code: "CEDAR_UNSUPPORTED",
    construct,
  });
};

describe("round trips through Cedar JSON", () => {
  it.each([...corePolicies, deepestPolicy, ...otherPolicies])(
    "keeps policy %# unchanged",
    (policy) => {
      // Through text, as a file or an API would carry it.
      expect(imported(decodeJson(encodeJson(succeeded(Cedar.toCedarJson(policy)))))).toEqual(
        policy,
      );
    },
  );

  it.prop(
    "keeps the nesting of any condition",
    [condition],
    ([when]) => {
      const policy = Policy.forbid({ id: "p", when });
      expect(imported(succeeded(Cedar.toCedarJson(policy)))).toEqual(policy);
    },
    { arbitrary: { seed: 1179, runs: 500 } },
  );

  it.each(templates)("keeps template $id unchanged", (template) => {
    const json = succeeded(Cedar.toCedarTemplateJson(template));
    expect(succeeded(Cedar.fromCedarTemplateJson(json))).toEqual(template);
  });

  it("keeps a policy set, and the ids its links instantiate", () => {
    const policies = Array.dedupeWith(corePolicies, (left, right) => left.id === right.id);
    const set = { policies, templates, links };
    const json = succeeded(Cedar.toCedarPolicySet(set));
    expect(Array.map(json.templateLinks, ({ newId }) => newId)).toEqual([
      "share-doc#l1",
      "org-members#l2",
      "ban#l3",
    ]);
    expect(succeeded(Cedar.fromCedarPolicySet(json, { createdAt: linkedAt }))).toEqual(set);
  });
});

const conditionsOf = (policy: Policy.DeclarativePolicy) =>
  succeeded(Cedar.toCedarJson(policy)).conditions;

describe("system principals", () => {
  it("guards exactly the permits that could reach one unnamed", () => {
    const role = Policy.inScope(Entity.ref("Role", "admin"));
    expect(conditionsOf(Policy.permit({ id: "p" }))).toEqual([guard]);
    expect(conditionsOf(Policy.permit({ id: "p", principal: role }))).toEqual([guard]);
    expect(conditionsOf(Policy.permit({ id: "p", principal: Policy.eq(alice) }))).toEqual([]);
    expect(conditionsOf(Policy.permit({ id: "p", principal: Policy.inScope(cron) }))).toEqual([]);
    expect(conditionsOf(Policy.forbid({ id: "p" }))).toEqual([]);
  });

  it("refuses the guard where dropping it would widen the policy", () => {
    const guarded = (changes: Changes) =>
      Cedar.fromCedarJson(cedarPolicy({ conditions: [guard], ...changes }));
    expect(Result.isSuccess(guarded({}))).toBe(true);
    expectUnsupported(guarded({ effect: "forbid" }), "is");
    expectUnsupported(guarded({ principal: { op: "is", entity_type: "System" } }), "is");
    expectUnsupported(
      Cedar.fromCedarTemplateJson(
        cedarPolicy({ conditions: [guard], principal: { op: "==", slot: "?principal" } }),
      ),
      "is",
    );
  });
});

describe("what Cedar cannot express is refused", () => {
  const lit = (value: Entity.AttributeValue) => Condition.eq(attr, Condition.lit(value));
  it.each<readonly [string, Condition.Condition]>([
    ["null", lit(null)],
    ["null", lit({ nested: null })],
    ["number", lit(1.5)],
    ["number", lit(2 ** 53)],
    ["string", lit("\ud800")],
    ["string", Condition.has("resource", "\udfff")],
    ["record", lit({ __extn: "x" })],
    ["entity", lit(Entity.entityValue(Entity.ref("User", "")))],
    ["entity type", lit(Entity.entityValue(Entity.ref("service-account", "a")))],
    ["entity type", lit(Entity.entityValue(Entity.ref("A::in", "a")))],
    ["set comparison", lit([1])],
    ["set comparison", Condition.not(lit({ a: [1] }))],
    ["set comparison", Condition.contains(Condition.lit([[1]]), attr)],
    ["set comparison", Condition.contains(attr, Condition.lit([1]))],
    ["set comparison", Condition.isIn(Condition.principal, Condition.lit([]))],
    [
      "depth",
      Array.reduce<number, Condition.Condition>(
        Array.makeBy(10_000, () => 0),
        Condition.and(),
        (inner) => Condition.not(inner),
      ),
    ],
  ])("%s, in condition %#", (construct, when) => {
    expectUnsupported(Cedar.toCedarJson(Policy.permit({ id: "p", when })), construct);
  });

  it.each<readonly [string, Policy.DeclarativePolicy]>([
    ["action scope", Policy.permit({ id: "p", action: Policy.isType("Action") })],
    ["action scope", Policy.permit({ id: "p", action: Policy.eq(doc1) })],
    ["entity type", Policy.permit({ id: "p", resource: Policy.isType("blog posts") })],
    ["string", Policy.permit({ id: "\ud800" })],
  ])("%s, in policy %#", (construct, policy) => {
    expectUnsupported(Cedar.toCedarJson(policy), construct);
  });
});

const template = (changes: Changes) => Cedar.fromCedarTemplateJson(cedarPolicy(changes));

const nest = (wrap: (inner: unknown) => unknown, inner: unknown) =>
  Array.reduce(
    Array.makeBy(100_000, () => 0),
    inner,
    wrap,
  );

const contains = (left: unknown) => ({ contains: { left, right: { Value: 1 } } });

describe("what the kernel cannot express is refused", () => {
  const binary = (operator: string) => ({ [operator]: { left: principalX, right: { Value: 1 } } });
  it.each<readonly [string, unknown]>([
    ["like", { like: { left: principalX, pattern: ["Wildcard"] } }],
    ["if-then-else", { "if-then-else": { if: { Value: true } } }],
    ["is", { is: { left: { Var: "resource" }, entity_type: "Document" } }],
    ["isEmpty", { isEmpty: { arg: principalX } }],
    ["hasTag", binary("hasTag")],
    ["+", { "==": { left: binary("+"), right: { Value: 1 } } }],
    ["neg", { "==": { left: { neg: { arg: principalX } }, right: { Value: 1 } } }],
    ["ip", { "==": { left: principalX, right: { ip: [{ Value: "::1" }] } } }],
    ["getTag", { "==": { left: binary("getTag"), right: { Value: 1 } } }],
    ["Slot", { "==": { left: { Slot: "?principal" }, right: principalX } }],
    ["+", { "==": { left: principalX, right: { Set: [binary("+")] } } }],
    [".", principalX],
    ["Value", { Value: 1 }],
    ["has", { has: { left: principalX, attr: "y" } }],
    [".", { "==": { left: { ".": { left: { Value: "a" }, attr: "y" } }, right: { Value: 1 } } }],
    ["context", { "==": { left: { Var: "context" }, right: principalX } }],
    ["extension", { "==": { left: principalX, right: { Value: { __extn: { fn: "ip" } } } } }],
    ["Record", { "==": { left: principalX, right: { Record: { __entity: { Value: 1 } } } } }],
    ["number", { "==": { left: principalX, right: { Value: 2 ** 53 } } }],
    ["value", { "==": { left: principalX, right: { Value: null } } }],
    [
      "entity",
      { "==": { left: principalX, right: { Value: { __entity: { type: "User", id: "" } } } } },
    ],
    ["set comparison", { "==": { left: principalX, right: { Set: [{ Value: 1 }] } } }],
    ["set comparison", { "!=": { left: principalX, right: { Value: [1] } } }],
    ["in", { in: { left: principalX, right: { Set: [] } } }],
    ["in", { in: { left: principalX, right: { Set: [{ Value: "admin" }] } } }],
    ["expression", { "==": { left: principalX } }],
    ["expression", { "&&": { left: { Value: true } } }],
    ["expression", { Value: true, Var: "principal" }],
    ["expression", { has: { left: { Var: "principal" }, attr: [] } }],
    ["expression", null],
  ])("%s, in expression %#", (construct, body) => {
    expectUnsupported(Cedar.fromCedarJson(whenBody(body)), construct);
  });

  it.each<readonly [string, unknown]>([
    ["annotation", cedarPolicy({ annotations: { id: "p", owner: "sec" } })],
    ["annotation", cedarPolicy({ annotations: { id: null } })],
    ["policy id", cedarPolicy({ annotations: {} })],
    ["slot", cedarPolicy({ principal: { op: "==", slot: "?principal" } })],
    ["action scope", cedarPolicy({ action: { op: "is", entity_type: "Action" } })],
    ["entity", cedarPolicy({ principal: { op: "==", entity: { type: "User", id: "" } } })],
    // A type Cedar cannot name matches nothing: a forbid that would never apply.
    ["entity type", cedarPolicy({ principal: { op: "==", entity: { type: "User ", id: "a" } } })],
    ["entity type", cedarPolicy({ resource: { op: "is", entity_type: "Docu-ment" } })],
    ["action scope", cedarPolicy({ action: { op: "==", entity: { type: "Actio", id: "a" } } })],
    ["action scope", cedarPolicy({ action: { op: "in", entities: [readDoc, alice] } })],
    ["policy", cedarPolicy({ principal: { op: "~", entity: alice } })],
    ["policy", cedarPolicy({ principal: { op: "All", in: { entity: alice } } })],
    ["policy", cedarPolicy({ priority: 1 })],
    ["policy", "permit(principal, action, resource);"],
  ])("%s, in policy %#", (construct, json) => {
    expectUnsupported(Cedar.fromCedarJson(json), construct);
  });

  it("a slot out of place, and a typed slot", () => {
    expectUnsupported(template({ principal: { op: "==", slot: "?resource" } }), "slot");
    expectUnsupported(template({ action: { op: "in", slot: "?action" } }), "slot");
    expectUnsupported(
      template({ principal: { op: "is", entity_type: "User", in: { slot: "?principal" } } }),
      "is … in slot",
    );
  });

  it("input nested far past the bounds, without exhausting the stack", () => {
    const deepNot = nest((arg) => ({ "!": { arg } }), { Value: true });
    const deepAnd = nest((left) => ({ "&&": { left, right: { Value: true } } }), { Value: true });
    const deepPath = nest((left) => ({ ".": { left, attr: "a" } }), { Var: "principal" });
    const deepSet = nest((item) => ({ Set: [item] }), { Value: 1 });
    const deepValue = nest((item) => [item], 1);
    Array.forEach([deepNot, deepAnd, contains(deepSet), contains({ Value: deepValue })], (body) =>
      expectUnsupported(Cedar.fromCedarJson(whenBody(body)), "depth"),
    );
    // A path is one flat array in the kernel, whatever its length.
    expect(Result.isSuccess(Cedar.fromCedarJson(whenBody(contains(deepPath))))).toBe(true);
  });
});

const uid = (type: string, id: string) => ({ __entity: { type, id } });

const role = (id: string) => Condition.entityLit(Entity.ref("Role", id));

describe("Cedar's own forms become the kernel's", () => {
  it("scopes with a set or a type and a parent", () => {
    expect(
      imported(
        cedarPolicy({
          principal: { op: "is", entity_type: "User", in: { entity: uid("Role", "admin") } },
          action: { op: "in", entities: [readDoc, uid("Action", "doc:list")] },
        }),
      ),
    ).toEqual(
      Policy.permit({
        id: "p",
        principal: Policy.isType("User"),
        when: Condition.and(
          Condition.isIn(Condition.principal, role("admin")),
          Condition.or(
            Condition.isIn(Condition.action, Condition.entityLit(readDoc)),
            Condition.isIn(Condition.action, Condition.entityLit(Entity.ref("Action", "doc:list"))),
          ),
        ),
      }),
    );
    expect(imported(cedarPolicy({ action: { op: "in", entities: [readDoc] } })).action).toEqual(
      Policy.inScope(readDoc),
    );
  });

  it("an empty action set matches nothing", () => {
    expect(imported(cedarPolicy({ action: { op: "in", entities: [] } })).when).toEqual(
      Condition.or(),
    );
  });

  it("`unless`, several clauses and `in` a set", () => {
    const inRoles = {
      in: {
        left: { Var: "principal" },
        right: { Set: [{ Value: uid("Role", "a") }, { Value: uid("Role", "b") }] },
      },
    };
    const mfa = { has: { left: { Var: "context" }, attr: "mfa" } };
    expect(
      imported(
        cedarPolicy({
          conditions: [
            { kind: "when", body: mfa },
            { kind: "unless", body: inRoles },
          ],
        }),
      ).when,
    ).toEqual(
      Condition.and(
        Condition.has("context", "mfa"),
        Condition.not(
          Condition.or(
            Condition.isIn(Condition.principal, role("a")),
            Condition.isIn(Condition.principal, role("b")),
          ),
        ),
      ),
    );
  });

  it("takes the id from the caller when Cedar gives none", () => {
    const anonymous = cedarPolicy({ annotations: {} });
    expect(succeeded(Cedar.fromCedarJson(anonymous, { id: "mine" })).id).toBe("mine");
    expectUnsupported(Cedar.fromCedarJson(cedarPolicy(), { id: "mine" }), "annotation");
  });
});

const link = (input: Partial<PolicyStore.TemplateLink>) => ({
  ...PolicyStore.makeLink({ id: "l", templateId: "t", now: linkedAt }),
  ...input,
});

const read = (templateLinks: ReadonlyArray<unknown>) =>
  Cedar.fromCedarPolicySet(
    {
      templates: { "share-doc": succeeded(Cedar.toCedarTemplateJson(shareTemplate)) },
      templateLinks,
    },
    { createdAt: linkedAt },
  );

describe("policy sets", () => {
  const empty = { policies: [], templates: [], links: [] };
  const inTemplate = PolicyStore.template({ id: "t", principal: PolicyStore.inSlot });

  it("refuses a repeated id, a slotless template and a link that does not fit", () => {
    const policy = Policy.permit({ id: "p" });
    expectUnsupported(
      Cedar.toCedarPolicySet({ ...empty, policies: [policy, policy] }),
      "duplicate id",
    );
    expectUnsupported(
      Cedar.toCedarPolicySet({ ...empty, templates: [PolicyStore.template({ id: "flat" })] }),
      "template",
    );
    expectUnsupported(
      Cedar.toCedarPolicySet({ ...empty, links: [link({ principal: alice })] }),
      "template link",
    );
    expectUnsupported(
      Cedar.toCedarPolicySet({ ...empty, templates: [inTemplate], links: [link({})] }),
      "template link",
    );
  });

  it("refuses to fill a guarded slot with a system principal", () => {
    const set = { ...empty, templates: [inTemplate], links: [link({ principal: cron })] };
    expectUnsupported(Cedar.toCedarPolicySet(set), "template link");
  });

  it("reads a set another tool wrote, keeping a foreign link id", () => {
    const { id: _, ...unnamed } = { id: "p" };
    const json = {
      staticPolicies: { p: cedarPolicy({ annotations: unnamed }) },
      templates: { "share-doc": succeeded(Cedar.toCedarTemplateJson(shareTemplate)) },
      templateLinks: [
        { templateId: "share-doc", newId: "x", values: { "?principal": alice, "?resource": doc1 } },
      ],
    };
    const set = succeeded(Cedar.fromCedarPolicySet(json, { createdAt: linkedAt }));
    expect(set.policies).toEqual([Policy.permit({ id: "p" })]);
    expect(set.links).toEqual([
      { id: "x", templateId: "share-doc", principal: alice, resource: doc1, createdAt: linkedAt },
    ]);
  });

  it("refuses links that collide or fill an unknown slot", () => {
    const values = { "?principal": alice, "?resource": doc1 };
    expectUnsupported(
      read([
        { templateId: "share-doc", newId: "share-doc#l", values },
        { templateId: "share-doc", newId: "l", values },
      ]),
      "duplicate id",
    );
    expectUnsupported(
      read([{ templateId: "share-doc", newId: "l", values: { ...values, "?action": readDoc } }]),
      "slot",
    );
  });
});
