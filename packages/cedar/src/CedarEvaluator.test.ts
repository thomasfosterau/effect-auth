import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { describe, expect } from "vite-plus/test";
import { Authorizer, Condition, Entity, Policy } from "@thomasfosterau/effect-auth";
import * as CedarEvaluator from "./CedarEvaluator.ts";
import { alice, bob, doc1, policySet, readDoc, situation } from "./Policies.fixtures.ts";

const erroringForbid = (outcome: Policy.PolicyOutcome): boolean =>
  outcome.effect === "forbid" && outcome.result === "error";

/** The kernel's decision under Cedar's one rule that differs: an erroring forbid is skipped. */
const skippingErrors = (decision: Policy.Decision): boolean =>
  Array.some(
    decision.outcomes,
    ({ effect, result }) => effect === "permit" && result === "matched",
  ) &&
  !Array.some(
    decision.outcomes,
    ({ effect, result }) => effect === "forbid" && result === "matched",
  );

const ids = (outcomes: ReadonlyArray<Policy.PolicyOutcome>) =>
  Array.map(outcomes, ({ policyId }) => policyId).toSorted();

const errors = (decision: Policy.Decision) =>
  ids(Array.filter(decision.outcomes, ({ result }) => result === "error"));

const decideBoth = (
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  attributes: Readonly<Record<string, Entity.AttributeValue>> = {},
  others: ReadonlyArray<Entity.Entity> = [],
) => {
  const request = Policy.request({ principal: alice, action: readDoc, resource: doc1 });
  const slice = Entity.slice([
    Entity.entity(alice),
    Entity.entity(doc1, { attributes }),
    ...others,
  ]);
  return {
    kernel: Policy.decidePure(policies, request, slice).allowed,
    cedar: CedarEvaluator.decide(cedar, policies, request, slice).allowed,
  };
};

const why = ({ reason, determining }: Policy.Decision) => ({
  reason,
  determining: ids(determining),
});

describe("the kernel and cedar-wasm", () => {
  it.prop(
    "agree on generated policies, except where a forbid errors",
    [policySet, situation],
    ([policies, { request, slice }]) => {
      const kernel = Policy.decidePure(policies, request, slice);
      const engine = CedarEvaluator.decide(cedar, policies, request, slice);

      // The same policies error, whichever way that is read.
      expect(errors(engine)).toEqual(errors(kernel));

      expect(engine.allowed).toBe(skippingErrors(kernel));
      expect(why(engine)).toEqual(
        Array.some(kernel.outcomes, erroringForbid) ? why(engine) : why(kernel),
      );
    },
    { timeout: 60_000, arbitrary: { seed: 1179, runs: 2000 } },
  );

  const allow = Policy.permit({ id: "allow" });
  const forbidWhen = (when: Condition.Condition) => [allow, Policy.forbid({ id: "f", when })];
  const attr = Condition.attr("resource", "x");

  it.each([
    ["reads an absent attribute", Condition.eq(attr, Condition.lit(1)), {}],
    ["orders a string", Condition.lt(attr, Condition.lit(1)), { x: "one" }],
    ["looks inside a value that is no set", Condition.contains(attr, Condition.lit(1)), { x: 1 }],
    [
      "asks whether a string is in an entity",
      Condition.isIn(attr, Condition.principal),
      { x: "a" },
    ],
  ])("a forbid that %s denies in the kernel and is skipped by Cedar", (_, when, attributes) => {
    expect(decideBoth(forbidWhen(when), attributes)).toEqual({ kernel: false, cedar: true });
  });

  it.each([
    // Attribute values, unlike literals, are only known when the request is decided.
    [
      "arrays in another order are equal sets",
      [Policy.permit({ id: "p", when: Condition.eq(attr, Condition.attr("resource", "y")) })],
      { x: [1, 2], y: [2, 1] },
      [],
    ],
    [
      "`in` takes a set of entities",
      [Policy.permit({ id: "p", when: Condition.isIn(Condition.principal, attr) })],
      { x: [Entity.entityValue(alice)] },
      [],
    ],
    [
      "a path goes through an entity to its attributes",
      [
        Policy.permit({
          id: "p",
          when: Condition.eq(Condition.attr("resource", "x", "n"), Condition.lit(1)),
        }),
      ],
      { x: Entity.entityValue(bob) },
      [Entity.entity(bob, { attributes: { n: 1 } })],
    ],
    [
      "`has` through a value that is no record is an error",
      forbidWhen(Condition.not(Condition.has("resource", "x", "n"))),
      { x: 1 },
      [],
    ],
  ])("differ on the value of an attribute: %s", (_, policies, attributes, others) => {
    expect(decideBoth(policies, attributes, others)).toEqual({ kernel: false, cedar: true });
  });
});

describe("decide, where Cedar cannot be asked", () => {
  const request = Policy.request({ principal: alice, action: readDoc, resource: doc1 });
  const decide = (
    policies: ReadonlyArray<Policy.DeclarativePolicy>,
    entities: ReadonlyArray<Entity.Entity> = [],
    req = request,
  ) => CedarEvaluator.decide(cedar, policies, req, Entity.slice(entities));
  const allow = Policy.permit({ id: "allow" });
  const inexpressible = Condition.eq(Condition.attr("resource", "x"), Condition.lit(null));

  it("a forbid Cedar cannot express denies", () => {
    const decision = decide([allow, Policy.forbid({ id: "f", when: inexpressible })]);
    expect(decision).toMatchObject({ allowed: false, reason: "forbid" });
    expect(ids(decision.determining)).toEqual(["f"]);
  });

  it("a permit Cedar cannot express grants nothing, and leaves the others", () => {
    const permit = Policy.permit({ id: "p", when: inexpressible });
    expect(decide([permit])).toMatchObject({ allowed: false, reason: "default-deny" });
    expect(decide([permit, allow])).toMatchObject({ allowed: true, reason: "permit" });
  });

  it("a value Cedar cannot hold is ignored until a policy reads it", () => {
    const entities = [Entity.entity(doc1, { attributes: { deletedAt: null, score: 0.5 } })];
    expect(decide([allow], entities).allowed).toBe(true);
    const guarded = Policy.forbid({
      id: "deleted",
      when: Condition.and(
        Condition.has("resource", "deletedAt"),
        Condition.ne(Condition.attr("resource", "deletedAt"), Condition.lit(0)),
      ),
    });
    const decision = decide([allow, guarded], entities);
    expect(decision).toMatchObject({ allowed: false, reason: "forbid" });
    expect(decision.outcomes[0]?.error).toContain("deletedAt");
  });

  it("an entity type Cedar cannot name, a cycle and a throw each deny", () => {
    const odd = Policy.request({
      principal: Entity.ref("service-account", "s"),
      action: readDoc,
      resource: doc1,
    });
    expect(decide([allow], [], odd).allowed).toBe(false);
    const cycle = [
      Entity.entity(alice, { parents: [bob] }),
      Entity.entity(bob, { parents: [alice] }),
    ];
    expect(decide([allow], cycle).allowed).toBe(false);
    const wide = Condition.and(...Array.makeBy(500, () => Condition.has("context", "a")));
    expect(decide([allow, Policy.forbid({ id: "wide", when: wide })])).toMatchObject({
      allowed: false,
      reason: "forbid",
    });
  });

  it("tells two policies with one id apart", () => {
    const decision = decide([
      Policy.permit({ id: "same", principal: Policy.eq(bob) }),
      Policy.permit({ id: "same" }),
    ]);
    expect(Array.map(decision.outcomes, ({ result }) => result)).toEqual([
      "not-matched",
      "matched",
    ]);
  });
});

describe("layer", () => {
  it.effect("decides the Authorizer's requests with Cedar's semantics", () =>
    Effect.gen(function* () {
      const policies = [
        Policy.permit({ id: "allow" }),
        Policy.forbid({
          id: "erroring",
          when: Condition.eq(Condition.attr("context", "missing"), Condition.lit(1)),
        }),
      ];
      const request = Policy.request({ principal: alice, action: readDoc, resource: doc1 });
      const decideWith = (
        layer: Layer.Layer<Authorizer.Authorizer, Authorizer.PolicyValidationError>,
      ) =>
        Effect.gen(function* () {
          const authorizer = yield* Authorizer.Authorizer;

          return (yield* authorizer.decideRequest(request)).allowed;
        }).pipe(Effect.provide(layer));
      const authorizer = Authorizer.Authorizer.layer({ policies });

      expect(yield* decideWith(authorizer)).toBe(false);
      expect(yield* decideWith(authorizer.pipe(Layer.provide(CedarEvaluator.layer(cedar))))).toBe(
        true,
      );
    }),
  );
});
