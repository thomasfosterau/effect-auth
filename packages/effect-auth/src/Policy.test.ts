import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Schema from "effect/Schema";
import * as Entity from "./Entity.ts";
import * as Condition from "./Condition.ts";
import * as Policy from "./Policy.ts";
import * as Errors from "./Errors.ts";

const alice = Entity.ref("User", "alice");
const bob = Entity.ref("User", "bob");
const readDoc = Entity.ref("Action", "doc:read");
const deleteDoc = Entity.ref("Action", "doc:delete");
const doc1 = Entity.ref("Document", "doc-1");

const requestFor = (
  principal: Entity.EntityRef,
  action: Entity.EntityRef,
  resource: Entity.EntityRef,
  context: Record<string, Entity.AttributeValue> = {},
): Policy.PolicyRequest => Policy.request({ principal, action, resource, context });

describe("Entity slices", () => {
  it("entityIn is reflexive and transitive over the parent DAG", () => {
    const entitySlice = Entity.slice([
      Entity.entity(alice, { parents: [Entity.ref("Team", "eng")] }),
      Entity.entity(Entity.ref("Team", "eng"), { parents: [Entity.ref("Org", "acme")] }),
    ]);
    expect(Entity.entityIn(entitySlice, alice, alice)).toBe(true);
    expect(Entity.entityIn(entitySlice, alice, Entity.ref("Team", "eng"))).toBe(true);
    expect(Entity.entityIn(entitySlice, alice, Entity.ref("Org", "acme"))).toBe(true);
    expect(Entity.entityIn(entitySlice, alice, Entity.ref("Org", "other"))).toBe(false);
    // Unknown entities have no ancestors but remain reflexively `in` themselves.
    expect(Entity.entityIn(entitySlice, bob, bob)).toBe(true);
    expect(Entity.entityIn(entitySlice, bob, Entity.ref("Org", "acme"))).toBe(false);
  });

  it("entityIn terminates on a cyclic hierarchy", () => {
    const firstRefResult = Entity.ref("Group", "a");
    const secondRefResult = Entity.ref("Group", "b");
    const entitySlice = Entity.slice([
      Entity.entity(firstRefResult, { parents: [secondRefResult] }),
      Entity.entity(secondRefResult, { parents: [firstRefResult] }),
    ]);
    expect(Entity.entityIn(entitySlice, firstRefResult, secondRefResult)).toBe(true);
    expect(Entity.entityIn(entitySlice, firstRefResult, Entity.ref("Group", "c"))).toBe(false);
  });
});

describe("decidePure semantics", () => {
  it("denies by default with no policies", () => {
    const decision = Policy.decidePure([], requestFor(alice, readDoc, doc1));
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toBe("default-deny");
    expect(decision.determining).toHaveLength(0);
  });

  it("a matching permit allows and appears as determining", () => {
    const permit = Policy.permit({ id: "p1", action: Policy.eq(readDoc) });
    const decision = Policy.decidePure([permit], requestFor(alice, readDoc, doc1));
    expect(decision.allowed).toBe(true);
    expect(decision.reason).toBe("permit");
    expect(decision.determining.map((policyOutcome) => policyOutcome.policyId)).toEqual(["p1"]);
  });

  it("a non-matching permit leaves the default deny", () => {
    const permit = Policy.permit({ id: "p1", action: Policy.eq(deleteDoc) });
    const decision = Policy.decidePure([permit], requestFor(alice, readDoc, doc1));
    expect(decision.allowed).toBe(false);
    expect(decision.outcomes[0]?.result).toBe("not-matched");
  });

  it("forbid overrides permit regardless of order", () => {
    const permit = Policy.permit({ id: "allow-all" });
    const forbid = Policy.forbid({ id: "deny-bob", principal: Policy.eq(bob) });
    Array.forEach(
      [
        [permit, forbid],
        [forbid, permit],
      ],
      (policies) => {
        const decision = Policy.decidePure(policies, requestFor(bob, readDoc, doc1));
        expect(decision.allowed).toBe(false);
        expect(decision.reason).toBe("forbid");
        expect(decision.determining.map((policyOutcome) => policyOutcome.policyId)).toEqual([
          "deny-bob",
        ]);
      },
    );
    // Alice is not covered by the forbid.
    expect(Policy.decidePure([permit, forbid], requestFor(alice, readDoc, doc1)).allowed).toBe(
      true,
    );
  });

  it("scope matching: is-type and in-hierarchy", () => {
    const entitySlice = Entity.slice([
      Entity.entity(alice, { parents: [Entity.ref("Role", "admin")] }),
    ]);
    const adminPolicy = Policy.role("admin", { resource: Policy.isType("Document") });
    expect(
      Policy.decidePure([adminPolicy], requestFor(alice, readDoc, doc1), entitySlice).allowed,
    ).toBe(true);
    // Bob is not in Role::"admin"; a User-typed resource also fails the is-scope.
    expect(
      Policy.decidePure([adminPolicy], requestFor(bob, readDoc, doc1), entitySlice).allowed,
    ).toBe(false);
    expect(
      Policy.decidePure([adminPolicy], requestFor(alice, readDoc, bob), entitySlice).allowed,
    ).toBe(false);
  });

  it("ownership via conditions: resource.owner == principal", () => {
    const entitySlice = Entity.slice([
      Entity.entity(doc1, { attributes: { owner: Entity.entityValue(alice) } }),
    ]);
    const owner = Policy.permit({
      id: "owner-can-read",
      action: Policy.eq(readDoc),
      when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
    });
    expect(Policy.decidePure([owner], requestFor(alice, readDoc, doc1), entitySlice).allowed).toBe(
      true,
    );
    expect(Policy.decidePure([owner], requestFor(bob, readDoc, doc1), entitySlice).allowed).toBe(
      false,
    );
  });

  it("conditions: numeric comparison, contains, has, context", () => {
    const entitySlice = Entity.slice([
      Entity.entity(doc1, {
        attributes: { sensitivity: 3, tags: ["public", "docs"] },
      }),
    ]);
    const policy = Policy.permit({
      id: "p",
      when: Condition.and(
        Condition.lte(Condition.attr("resource", "sensitivity"), Condition.lit(5)),
        Condition.contains(Condition.attr("resource", "tags"), Condition.lit("public")),
        Condition.has("resource", "tags"),
        Condition.eq(Condition.attr("context", "mfa"), Condition.lit(true)),
      ),
    });
    expect(
      Policy.decidePure([policy], requestFor(alice, readDoc, doc1, { mfa: true }), entitySlice)
        .allowed,
    ).toBe(true);
    expect(
      Policy.decidePure([policy], requestFor(alice, readDoc, doc1, { mfa: false }), entitySlice)
        .allowed,
    ).toBe(false);
  });
});

const ctx = (name: string) => Condition.attr("context", name);

describe("set operators", () => {
  const request = requestFor(alice, readDoc, doc1, {
    held: ["A", "B", "C"],
    some: ["B", "Z"],
    none: ["Y", "Z"],
    subset: ["A", "C"],
    empty: [],
    notArray: "A",
  });
  const evaluate = (condition: Condition.Condition) =>
    Condition.evaluate(Entity.emptySlice, request, condition);

  it("containsAll holds when every value is in the collection", () => {
    expect(evaluate(Condition.containsAll(ctx("held"), ctx("subset")))).toEqual({
      ok: true,
      value: true,
    });
    expect(evaluate(Condition.containsAll(ctx("held"), ctx("some")))).toEqual({
      ok: true,
      value: false,
    });
    expect(evaluate(Condition.containsAll(ctx("held"), ctx("empty")))).toEqual({
      ok: true,
      value: true,
    });
    expect(evaluate(Condition.containsAll(ctx("empty"), ctx("subset")))).toEqual({
      ok: true,
      value: false,
    });
  });

  it("containsAny holds when some value is in the collection", () => {
    expect(evaluate(Condition.containsAny(ctx("held"), ctx("some")))).toEqual({
      ok: true,
      value: true,
    });
    expect(evaluate(Condition.containsAny(ctx("held"), ctx("none")))).toEqual({
      ok: true,
      value: false,
    });
    expect(evaluate(Condition.containsAny(ctx("held"), ctx("empty")))).toEqual({
      ok: true,
      value: false,
    });
  });

  it("compares elements deeply, entity values included", () => {
    const entities = Condition.lit([Entity.entityValue(alice), Entity.entityValue(bob)]);
    expect(
      evaluate(Condition.containsAll(entities, Condition.lit([Entity.entityValue(bob)]))),
    ).toEqual({ ok: true, value: true });
    expect(evaluate(Condition.containsAny(Condition.lit([1, 2]), Condition.lit(["1"])))).toEqual({
      ok: true,
      value: false,
    });
  });

  it("errors, and so fails closed, on a non-array or absent operand", () => {
    Array.forEach([Condition.containsAll, Condition.containsAny], (make) => {
      expect(evaluate(make(ctx("held"), ctx("notArray"))).ok).toBe(false);
      expect(evaluate(make(ctx("notArray"), ctx("held"))).ok).toBe(false);
      expect(evaluate(make(ctx("held"), ctx("missing"))).ok).toBe(false);
    });
    const permit = Policy.permit({
      id: "p",
      when: Condition.containsAll(ctx("held"), ctx("notArray")),
    });
    expect(Policy.decidePure([permit], request).allowed).toBe(false);
  });

  it("decodes as stored policy data", () => {
    const condition = Condition.and(
      Condition.containsAll(
        Condition.attr("principal", "compartments"),
        Condition.attr("resource", "compartments"),
      ),
      Condition.containsAny(Condition.attr("resource", "releasableTo"), Condition.lit(["AUS"])),
    );
    const Json = Schema.fromJsonString(Schema.Unknown);
    const json = Schema.decodeSync(Json)(
      Schema.encodeSync(Json)(Schema.encodeSync(Condition.Condition)(condition)),
    );
    expect(Schema.decodeUnknownSync(Condition.Condition)(json)).toEqual(condition);
  });
});

describe("fail-closed error semantics", () => {
  const badCondition = Condition.gt(Condition.attr("resource", "missing"), Condition.lit(1));

  it("an erroring permit cannot grant", () => {
    const permit = Policy.permit({ id: "err-permit", when: badCondition });
    const decision = Policy.decidePure([permit], requestFor(alice, readDoc, doc1));
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toBe("default-deny");
    expect(decision.outcomes[0]?.result).toBe("error");
  });

  it("an erroring forbid DENIES even when a permit matches", () => {
    const permit = Policy.permit({ id: "allow-all" });
    const forbid = Policy.forbid({ id: "err-forbid", when: badCondition });
    const decision = Policy.decidePure([permit, forbid], requestFor(alice, readDoc, doc1));
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toBe("forbid");
    expect(decision.determining.map((policyOutcome) => policyOutcome.policyId)).toEqual([
      "err-forbid",
    ]);
    expect(decision.determining[0]?.result).toBe("error");
  });

  it("and/or short-circuit around errors like Cedar's operators", () => {
    const request = requestFor(alice, readDoc, doc1, { flag: false });
    const falseFirst = Condition.and(
      Condition.eq(Condition.attr("context", "flag"), Condition.lit(true)),
      badCondition,
    );
    const trueFirst = Condition.or(
      Condition.eq(Condition.attr("context", "flag"), Condition.lit(false)),
      badCondition,
    );
    expect(Condition.evaluate(Entity.emptySlice, request, falseFirst)).toEqual({
      ok: true,
      value: false,
    });
    expect(Condition.evaluate(Entity.emptySlice, request, trueFirst)).toEqual({
      ok: true,
      value: true,
    });
  });

  describe("isIn", () => {
    const eng = Entity.ref("Team", "eng");
    const acme = Entity.ref("Org", "acme");
    const entitySlice = Entity.slice([
      Entity.entity(alice, { parents: [eng] }),
      Entity.entity(eng, { parents: [acme] }),
    ]);
    const request = requestFor(alice, readDoc, doc1, { label: "x" });

    it("is true when the left entity descends from the right one", () => {
      const condition = Condition.isIn(Condition.principal, Condition.entityLit(acme));
      expect(Condition.evaluate(entitySlice, request, condition)).toEqual({
        ok: true,
        value: true,
      });
    });

    it("is false when the left entity is outside the right one", () => {
      const condition = Condition.isIn(
        Condition.principal,
        Condition.entityLit(Entity.ref("Org", "other")),
      );
      expect(Condition.evaluate(entitySlice, request, condition)).toEqual({
        ok: true,
        value: false,
      });
    });

    it("errors when either operand is not an entity", () => {
      expect(
        Condition.evaluate(
          entitySlice,
          request,
          Condition.isIn(Condition.principal, Condition.lit("acme")),
        ),
      ).toEqual({ ok: false, error: { message: "in requires entity operands" } });
      expect(
        Condition.evaluate(
          entitySlice,
          request,
          Condition.isIn(Condition.lit(1), Condition.entityLit(acme)),
        ),
      ).toEqual({ ok: false, error: { message: "in requires entity operands" } });
    });

    it("propagates an operand's evaluation error", () => {
      const missingLeft = Condition.isIn(
        Condition.attr("context", "missing"),
        Condition.entityLit(acme),
      );
      const missingRight = Condition.isIn(
        Condition.principal,
        Condition.attr("context", "missing"),
      );
      expect(Condition.evaluate(entitySlice, request, missingLeft)).toEqual({
        ok: false,
        error: { message: 'attribute "context.missing" is absent' },
      });
      expect(Condition.evaluate(entitySlice, request, missingRight)).toEqual({
        ok: false,
        error: { message: 'attribute "context.missing" is absent' },
      });
    });
  });
});

const failing = (id: string, effect: Policy.PolicyEffect) =>
  Policy.custom({
    id,
    effect,
    predicate: () => Effect.fail(new Errors.AuthError({ message: "store down" })),
  });

describe("custom policies", () => {
  it.effect("participates in decisions and carries its requirements", () =>
    Effect.gen(function* () {
      const evenMinute = Policy.custom({
        id: "custom-ok",
        predicate: (req) => Effect.succeed(req.principal.id === "alice"),
      });
      const decision = yield* Policy.decide([evenMinute], requestFor(alice, readDoc, doc1));
      expect(decision.allowed).toBe(true);
      expect(decision.determining[0]?.policyId).toBe("custom-ok");
    }),
  );

  it.effect("a failing custom permit cannot grant; a failing custom forbid denies", () =>
    Effect.gen(function* () {
      const denied = yield* Policy.decide(
        [failing("p", "permit")],
        requestFor(alice, readDoc, doc1),
      );
      expect(denied.allowed).toBe(false);
      expect(denied.outcomes[0]?.result).toBe("error");

      const overridden = yield* Policy.decide(
        [Policy.permit({ id: "allow-all" }), failing("f", "forbid")],
        requestFor(alice, readDoc, doc1),
      );
      expect(overridden.allowed).toBe(false);
      expect(overridden.reason).toBe("forbid");
    }),
  );
});

describe("enforce and check", () => {
  it.effect("enforce fails with AuthorizationDeniedError carrying the trace", () =>
    Effect.gen(function* () {
      const forbid = Policy.forbid({ id: "deny-delete", action: Policy.eq(deleteDoc) });
      const error = yield* Effect.flip(
        Policy.enforce<never, never>([forbid], requestFor(alice, deleteDoc, doc1)),
      );
      expect(error._tag).toBe("AuthorizationDeniedError");
      expect(error.decision.reason).toBe("forbid");
      expect(error.request.principal).toEqual(alice);
      expect(error.message).toContain('User::"alice"');
    }),
  );

  it.effect("enforce succeeds with the decision when allowed", () =>
    Effect.gen(function* () {
      const decision = yield* Policy.enforce<never, never>(
        [Policy.permit({ id: "allow-all" })],
        requestFor(alice, readDoc, doc1),
      );
      expect(decision.allowed).toBe(true);
    }),
  );

  it.effect("check returns a plain boolean", () =>
    Effect.gen(function* () {
      expect(yield* Policy.check<never, never>([], requestFor(alice, readDoc, doc1))).toBe(false);
    }),
  );
});

describe("constructors", () => {
  it("permission bridges PermissionRef semantics including wildcards", () => {
    const posts = Policy.permission({ resource: "Document", action: "doc:read" });
    expect(Policy.decidePure([posts], requestFor(alice, readDoc, doc1)).allowed).toBe(true);
    expect(Policy.decidePure([posts], requestFor(alice, deleteDoc, doc1)).allowed).toBe(false);

    const superuser = Policy.permission({ resource: "*", action: "*" });
    expect(Policy.decidePure([superuser], requestFor(alice, deleteDoc, bob)).allowed).toBe(true);
  });

  it("action narrows to one named action", () => {
    const policy = Policy.action("doc:read");
    expect(Policy.decidePure([policy], requestFor(alice, readDoc, doc1)).allowed).toBe(true);
    expect(Policy.decidePure([policy], requestFor(alice, deleteDoc, doc1)).allowed).toBe(false);
  });

  it("when ANDs additional conditions onto a policy", () => {
    const base = Policy.permit({ id: "p" });
    const gated = Policy.when(
      Policy.when(base, Condition.eq(Condition.attr("context", "a"), Condition.lit(1))),
      Condition.eq(Condition.attr("context", "b"), Condition.lit(2)),
    );
    expect(
      Policy.decidePure([gated], requestFor(alice, readDoc, doc1, { a: 1, b: 2 })).allowed,
    ).toBe(true);
    expect(
      Policy.decidePure([gated], requestFor(alice, readDoc, doc1, { a: 1, b: 3 })).allowed,
    ).toBe(false);
  });
});

describe("declarative policies are data", () => {
  it.effect("roundtrips through Schema encode/decode as JSON", () =>
    Effect.gen(function* () {
      const policy = Policy.permit({
        id: "doc-owner-read",
        principal: Policy.isType("User"),
        action: Policy.eq(readDoc),
        resource: Policy.isType("Document"),
        when: Condition.and(
          Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
          Condition.gte(Condition.attr("context", "assurance"), Condition.lit(2)),
        ),
        description: "Owners may read their documents",
      });

      const encoded = yield* Schema.encodeEffect(Policy.DeclarativePolicy)(policy);
      const Json = Schema.fromJsonString(Schema.Unknown);
      const json = yield* Schema.decodeEffect(Json)(yield* Schema.encodeEffect(Json)(encoded));
      const decoded = yield* Schema.decodeUnknownEffect(Policy.DeclarativePolicy)(json);
      expect(decoded).toEqual(policy);

      // The decoded document decides identically (replayability).
      const entitySlice = Entity.slice([
        Entity.entity(doc1, { attributes: { owner: Entity.entityValue(alice) } }),
      ]);
      const req = requestFor(alice, readDoc, doc1, { assurance: 2 });
      expect(Policy.decidePure([decoded], req, entitySlice)).toEqual(
        Policy.decidePure([policy], req, entitySlice),
      );
    }),
  );

  it.effect("rejects malformed documents", () =>
    Effect.gen(function* () {
      const result = yield* Effect.result(
        Schema.decodeUnknownEffect(Policy.DeclarativePolicy)({
          _tag: "DeclarativePolicy",
          id: "x",
          effect: "grant", // invalid
          principal: { _tag: "any" },
          action: { _tag: "any" },
          resource: { _tag: "any" },
        }),
      );
      expect(result._tag).toBe("Failure");
    }),
  );
});

describe("Policy.all", () => {
  const request = Policy.request({
    principal: Entity.ref("User", "ada"),
    action: Entity.ref("Action", "read"),
    resource: Entity.ref("Doc", "1"),
  });
  const yes = Policy.permit({ id: "yes" });
  const no = Policy.permit({ id: "no", resource: Policy.isType("Other") });
  const erring = Policy.custom({ id: "erring", predicate: () => Effect.fail("down") });
  const resultOf = (policies: Array.NonEmptyReadonlyArray<Policy.Policy<string>>) =>
    Effect.map(
      Policy.decide([Policy.all({ id: "all", policies })], request),
      ({ outcomes }) => outcomes[0]?.result,
    );

  it.effect("matches only when every policy does", () =>
    Effect.gen(function* () {
      expect(yield* resultOf([yes, yes])).toBe("matched");
      expect(yield* resultOf([yes, no])).toBe("not-matched");
    }),
  );

  it.effect("is an error when one errs or is a forbid, in any order", () =>
    Effect.gen(function* () {
      expect(yield* resultOf([no, erring])).toBe("error");
      expect(yield* resultOf([erring, yes])).toBe("error");
      expect(yield* resultOf([yes, Policy.forbid({ id: "forbid" })])).toBe("error");
    }),
  );
});
