import * as Arbitrary from "effect/Arbitrary";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as SchemaAST from "effect/SchemaAST";
import { expect } from "vite-plus/test";
import { Condition, Entity, Ladder, Policy, PolicyStore } from "@thomasfosterau/effect-auth";

/** The value of a conversion that must succeed. */
export const succeeded = <A, E>(result: Result.Result<A, E>): A =>
  Result.getOrElse(result, (error) => expect.fail(`the conversion failed: ${String(error)}`));

export const alice = Entity.ref("User", "alice");
export const bob = Entity.ref("User", "bob");
export const doc1 = Entity.ref("Document", "doc-1");
export const readDoc = Entity.ref("Action", "doc:read");
const deleteDoc = Entity.ref("Action", "doc:delete");

const ctx = (name: string) => Condition.attr("context", name);

const nestedNot = (levels: number): Condition.Condition =>
  Array.reduce<number, Condition.Condition>(
    Array.makeBy(levels, (level) => level),
    Condition.has("context", "a"),
    (inner) => Condition.not(inner),
  );

/** Every declarative policy the core's `Policy.test.ts` and `PolicyStore.test.ts` build. */
export const corePolicies: ReadonlyArray<Policy.DeclarativePolicy> = [
  Policy.permit({ id: "p1", action: Policy.eq(readDoc) }),
  Policy.permit({ id: "p1", action: Policy.eq(deleteDoc) }),
  Policy.permit({ id: "allow-all" }),
  Policy.forbid({ id: "deny-bob", principal: Policy.eq(bob) }),
  Policy.role("admin", { resource: Policy.isType("Document") }),
  Policy.permit({
    id: "owner-can-read",
    action: Policy.eq(readDoc),
    when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
  }),
  Policy.permit({
    id: "p",
    when: Condition.and(
      Condition.lte(Condition.attr("resource", "sensitivity"), Condition.lit(5)),
      Condition.contains(Condition.attr("resource", "tags"), Condition.lit("public")),
      Condition.has("resource", "tags"),
      Condition.eq(ctx("mfa"), Condition.lit(true)),
    ),
  }),
  Policy.permit({ id: "p", when: Condition.containsAll(ctx("held"), ctx("notArray")) }),
  Policy.permit({
    id: "clearance",
    when: Condition.and(
      Condition.containsAll(
        Condition.attr("principal", "compartments"),
        Condition.attr("resource", "compartments"),
      ),
      Condition.containsAny(Condition.attr("resource", "releasableTo"), Condition.lit(["AUS"])),
    ),
  }),
  Policy.permit({
    id: "err-permit",
    when: Condition.gt(Condition.attr("resource", "missing"), Condition.lit(1)),
  }),
  Policy.forbid({
    id: "err-forbid",
    when: Condition.gt(Condition.attr("resource", "missing"), Condition.lit(1)),
  }),
  Policy.forbid({ id: "deny-delete", action: Policy.eq(deleteDoc) }),
  Policy.permission({ resource: "Document", action: "doc:read" }),
  Policy.permission({ resource: "*", action: "*" }),
  Policy.action("doc:read"),
  Policy.when(
    Policy.when(Policy.permit({ id: "p" }), Condition.eq(ctx("a"), Condition.lit(1))),
    Condition.eq(ctx("b"), Condition.lit(2)),
  ),
  Policy.permit({
    id: "doc-owner-read",
    principal: Policy.isType("User"),
    action: Policy.eq(readDoc),
    resource: Policy.isType("Document"),
    when: Condition.and(
      Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
      Condition.gte(ctx("assurance"), Condition.lit(2)),
    ),
    description: "Owners may read their documents",
  }),
  Policy.forbid({ id: "p1", action: Policy.eq(readDoc) }),
];

/**
 * The deepest condition the core stores, and past what cedar-wasm's JSON reader
 * takes. `has` nests two levels of its own.
 */
export const deepestPolicy: Policy.DeclarativePolicy = {
  ...Policy.permit({ id: "p" }),
  when: nestedNot(Condition.maxDepth - 2),
};

/** Shapes the core's suites do not build. */
export const otherPolicies: ReadonlyArray<Policy.DeclarativePolicy> = [
  Policy.permit({ id: "system", principal: Policy.eq(Entity.ref("System", "cron")) }),
  Policy.permit({ id: "any-system", principal: Policy.isType("System") }),
  Policy.permit({ id: "in-system", principal: Policy.inScope(Entity.ref("System", "cron")) }),
  Policy.forbid({ id: "group", action: Policy.inScope(Entity.ref("Action", "doc:all")) }),
  Policy.permit({ id: "namespaced", principal: Policy.isType("App::User") }),
  Policy.roleAtLeast(Ladder.make(["admin", "editor", "viewer"]), "editor"),
  // Three conditions `and`ed one at a time, against three in one `and`.
  Policy.when(
    Policy.when(
      Policy.when(Policy.permit({ id: "left" }), Condition.has("context", "a")),
      Condition.has("context", "b"),
    ),
    Condition.has("context", "c"),
  ),
  Policy.permit({
    id: "empty",
    when: Condition.or(Condition.and(), Condition.or(), Condition.and(Condition.or())),
  }),
  Policy.permit({
    id: "literals",
    description: 'quotes " and \\ and\nlines and 😀',
    when: Condition.and(
      Condition.ne(
        Condition.attr("context", "odd name", "x"),
        Condition.lit({ owner: Entity.entityValue(alice), n: -3, "b c": "é" }),
      ),
      Condition.isIn(Condition.principal, Condition.attr("resource", "team")),
      Condition.has("context", "a", "b_c"),
      Condition.has("context", "b c"),
      Condition.contains(Condition.lit([]), Condition.action),
    ),
  }),
];

const at = DateTime.makeUnsafe("2026-08-30T00:00:00.000Z");

export const shareTemplate = PolicyStore.template({
  id: "share-doc",
  principal: PolicyStore.eqSlot,
  action: Policy.eq(readDoc),
  resource: PolicyStore.eqSlot,
  description: "Share a document with a user",
});

/** The core suites' templates that have a slot. */
export const templates: ReadonlyArray<PolicyStore.PolicyTemplate> = [
  shareTemplate,
  PolicyStore.template({ id: "other", principal: PolicyStore.eqSlot }),
  PolicyStore.template({
    id: "org-members",
    principal: PolicyStore.inSlot,
    resource: PolicyStore.inSlot,
    when: Condition.eq(ctx("mfa"), Condition.lit(true)),
  }),
  PolicyStore.template({ id: "ban", effect: "forbid", principal: PolicyStore.eqSlot }),
  PolicyStore.template({
    id: "bad",
    principal: Policy.isType("Robot"),
    action: Policy.eq(Entity.ref("Action", "doc:teleport")),
    resource: PolicyStore.eqSlot,
    when: Condition.eq(Condition.principal, Condition.entityLit(Entity.ref("Ghost", "g1"))),
  }),
];

export const linkedAt = at;

export const links: ReadonlyArray<PolicyStore.TemplateLink> = [
  PolicyStore.makeLink({
    id: "l1",
    templateId: "share-doc",
    principal: alice,
    resource: doc1,
    now: at,
  }),
  PolicyStore.makeLink({
    id: "l2",
    templateId: "org-members",
    principal: Entity.ref("Organization", "acme"),
    resource: Entity.ref("Folder", "f1"),
    now: at,
  }),
  PolicyStore.makeLink({ id: "l3", templateId: "ban", principal: bob, now: at }),
];

// ---------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------

/** One of `choices`. */
const pick = <const A extends SchemaAST.LiteralValue>(...choices: ReadonlyArray<A>) =>
  Arbitrary.schema(Schema.Literals(choices));

const oneOf = <A>(...choices: ReadonlyArray<Arbitrary.Arbitrary<A>>): Arbitrary.Arbitrary<A> =>
  Arbitrary.flatMap(
    Arbitrary.schema(Schema.Literals(Array.map(choices, (_, index) => index))),
    (index) => Array.getUnsafe(choices, index),
  );

const refs = [
  alice,
  bob,
  doc1,
  Entity.ref("Document", "doc-2"),
  Entity.ref("Role", "admin"),
  Entity.ref("Role", "staff"),
  Entity.ref("System", "cron"),
];

const ref = Arbitrary.map(pick(...Array.map(refs, (_, index) => index)), (index) =>
  Array.getUnsafe(refs, index),
);

const scalar: Arbitrary.Arbitrary<Entity.AttributeValue> = oneOf<Entity.AttributeValue>(
  pick(-1, 0, 1, 2),
  pick("a", "b"),
  pick(true, false),
  Arbitrary.map(ref, Entity.entityValue),
);

const scalars = Arbitrary.array(scalar, { maxLength: 3 });

const named = <A extends Entity.AttributeValue>(name: string, values: ReadonlyArray<A>) =>
  Array.map(values, (value) => [name, value] as const);

/**
 * Attributes are named for what they hold: the entity, the arrays and the
 * records are kept from the positions where the kernel and Cedar are known to
 * differ (see `CedarEvaluator.test.ts`).
 */
const attributes: Arbitrary.Arbitrary<Readonly<Record<string, Entity.AttributeValue>>> =
  Arbitrary.map(
    Arbitrary.all({
      n: Arbitrary.array(scalar, { maxLength: 1 }),
      s: Arbitrary.array(scalar, { maxLength: 1 }),
      tags: Arbitrary.array(scalars, { maxLength: 1 }),
      groups: Arbitrary.array(scalars, { maxLength: 1 }),
      inner: Arbitrary.array(scalar, { maxLength: 1 }),
      hasInner: Schema.Boolean.pipe(Arbitrary.schema),
    }),
    ({ n: firstAttributeValues, s: secondAttributeValues, tags, groups, inner, hasInner }) =>
      Record.fromEntries<readonly [string, Entity.AttributeValue]>([
        ...named("n", firstAttributeValues),
        ...named("s", secondAttributeValues),
        ...named("tags", tags),
        ...named("groups", groups),
        ...(hasInner ? named("rec", [Record.fromEntries(named("x", inner))]) : []),
      ]),
  );

const slot = pick("principal", "resource", "context");

const scalarOperand: Arbitrary.Arbitrary<Condition.Operand> = oneOf<Condition.Operand>(
  Arbitrary.map(scalar, Condition.lit),
  Arbitrary.map(Arbitrary.all([slot, pick("n", "s", "missing")]), ([of, name]) =>
    Condition.attr(of, name),
  ),
  Arbitrary.map(slot, (of) => Condition.attr(of, "rec", "x")),
  Arbitrary.map(slot, (of) => Condition.attr(of, "rec")),
  Arbitrary.map(pick("principal", "action", "resource"), (of) => ({ _tag: "SlotRef", of })),
);

const setOperand: Arbitrary.Arbitrary<Condition.Operand> = oneOf<Condition.Operand>(
  Arbitrary.map(scalars, Condition.lit),
  Arbitrary.map(Arbitrary.all([slot, pick("tags", "groups", "n")]), ([of, name]) =>
    Condition.attr(of, name),
  ),
);

const leaf: Arbitrary.Arbitrary<Condition.Condition> = oneOf<Condition.Condition>(
  Arbitrary.map(Arbitrary.all([scalarOperand, scalarOperand]), ([left, result]) =>
    Condition.eq(left, result),
  ),
  Arbitrary.map(
    Arbitrary.all([pick("lt", "lte", "gt", "gte"), scalarOperand, scalarOperand]),
    ([op, left, right]) => ({ _tag: "Compare", op, left, right }),
  ),
  Arbitrary.map(Arbitrary.all([setOperand, scalarOperand]), ([left, result]) =>
    Condition.contains(left, result),
  ),
  Arbitrary.map(Arbitrary.all([setOperand, setOperand]), ([left, result]) =>
    Condition.containsAll(left, result),
  ),
  Arbitrary.map(Arbitrary.all([setOperand, setOperand]), ([left, result]) =>
    Condition.containsAny(left, result),
  ),
  Arbitrary.map(Arbitrary.all([scalarOperand, scalarOperand]), ([left, result]) =>
    Condition.isIn(left, result),
  ),
  Arbitrary.map(Arbitrary.all([slot, pick("n", "tags", "missing")]), ([of, name]) =>
    Condition.has(of, name),
  ),
  Arbitrary.map(slot, (of) => Condition.has(of, "rec", "x")),
);

/** Conditions nested up to `depth` connectives deep. */
const conditions = (depth: number): Arbitrary.Arbitrary<Condition.Condition> => {
  if (depth === 0) return leaf;
  const inner = conditions(depth - 1);
  const several = Arbitrary.array(inner, { maxLength: 3 });
  return oneOf<Condition.Condition>(
    leaf,
    Arbitrary.map(inner, Condition.not),
    Arbitrary.map(several, (all) => Condition.and(...all)),
    Arbitrary.map(several, (all) => Condition.or(...all)),
  );
};

export const condition = conditions(3);

const principalScope = oneOf<Policy.Scope>(
  Arbitrary.Constant(Policy.any),
  Arbitrary.Constant(Policy.any),
  Arbitrary.map(ref, Policy.eq),
  Arbitrary.map(ref, Policy.inScope),
  Arbitrary.map(pick("User", "System", "Document"), Policy.isType),
);

const actionScope = oneOf<Policy.Scope>(
  Arbitrary.Constant(Policy.any),
  Arbitrary.Constant(Policy.eq(readDoc)),
  Arbitrary.Constant(Policy.inScope(Entity.ref("Action", "doc:all"))),
);

const policy = Arbitrary.map(
  Arbitrary.all({
    effect: pick("permit", "forbid"),
    principal: principalScope,
    action: actionScope,
    resource: principalScope,
    when: Arbitrary.array(condition, { maxLength: 1 }),
  }),
  ({ effect, when, ...scopes }): Policy.DeclarativePolicy => ({
    ...Policy.permit({ id: "generated", ...scopes }),
    effect,
    ...(Array.isReadonlyArrayNonEmpty(when) && { when: Array.headNonEmpty(when) }),
  }),
);

export const policySet = Arbitrary.map(Arbitrary.array(policy, { maxLength: 4 }), (all) =>
  Array.map(all, (one, index) => ({ ...one, id: `generated-${index}` })),
);

export const situation = Arbitrary.map(
  Arbitrary.all({
    principal: ref,
    resource: ref,
    context: attributes,
    bags: Arbitrary.all([attributes, attributes]),
    // Each entity's parents come later in `refs`, so the hierarchy has no cycle.
    parents: Arbitrary.all([ref, ref, ref]),
  }),
  ({ principal, resource, context, bags, parents }) => {
    const later = (child: Entity.EntityRef) => {
      const position = refs.findIndex((known) => Entity.refEquals(known, child));
      return parents.filter((parent) => refs.indexOf(parent) > position);
    };
    const entity = (
      own: Entity.EntityRef,
      attrs: Readonly<Record<string, Entity.AttributeValue>>,
    ) => Entity.entity(own, { attributes: attrs, parents: later(own) });
    return {
      request: Policy.request({ principal, action: readDoc, resource, context }),
      slice: Entity.slice([
        ...Array.map(refs, (known) => entity(known, {})),
        entity(principal, bags[0]),
        entity(resource, bags[1]),
        Entity.entity(readDoc, { parents: [Entity.ref("Action", "doc:all")] }),
      ]),
    };
  },
);
