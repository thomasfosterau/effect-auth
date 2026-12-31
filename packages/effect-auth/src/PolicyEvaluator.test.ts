import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import * as Authorizer from "./Authorizer.ts";
import * as Entity from "./Entity.ts";
import * as Policy from "./Policy.ts";
import * as PolicyEvaluator from "./PolicyEvaluator.ts";
import { protectedField } from "./Protected.ts";

const alice = Entity.ref("User", "alice");
const doc = Entity.ref("Document", "doc-1");
const request = Policy.request({
  principal: alice,
  action: Entity.ref("Action", "doc:read"),
  resource: doc,
});

const allow = Policy.permit({ id: "allow" });
const deny = Policy.forbid({ id: "deny" });
const custom = (id: string, effect: "permit" | "forbid", matches: boolean) =>
  Policy.custom({ id, effect, predicate: () => Effect.succeed(matches) });

/** An engine that decides the opposite of the kernel: every permit forbids, and the reverse. */
const contrary = PolicyEvaluator.PolicyEvaluator.of({
  evaluate: (policies, asked, slice) =>
    Effect.succeed(
      Policy.decidePure(
        Array.map(policies, (policy) => ({
          ...policy,
          effect: policy.effect === "permit" ? ("forbid" as const) : ("permit" as const),
        })),
        asked,
        slice,
      ),
    ),
});
const contraryLayer = Layer.succeed(PolicyEvaluator.PolicyEvaluator, contrary);

const decide = (policies: ReadonlyArray<Policy.Policy>, asked = request) =>
  PolicyEvaluator.decide(Option.some(contrary), policies, asked, Entity.emptySlice);

describe("decide", () => {
  it.effect("is the kernel's decision without an evaluator", () =>
    Effect.gen(function* () {
      const policies = [allow, custom("c", "permit", true)];
      expect(
        yield* PolicyEvaluator.decide(Option.none(), policies, request, Entity.emptySlice),
      ).toEqual(yield* Policy.decide(policies, request, Entity.emptySlice));
    }),
  );

  it.effect("a forbid from either side wins", () =>
    Effect.gen(function* () {
      expect(yield* decide([allow, custom("c", "permit", true)])).toMatchObject({
        allowed: false,
        reason: "forbid",
        determining: [{ policyId: "allow" }],
      });
      expect(yield* decide([deny, custom("c", "forbid", true)])).toMatchObject({
        allowed: false,
        reason: "forbid",
        determining: [{ policyId: "c" }],
      });
    }),
  );

  it.effect("a permit from either side allows, naming every policy that granted", () =>
    Effect.gen(function* () {
      expect(yield* decide([deny, custom("c", "permit", false)])).toMatchObject({
        allowed: true,
        determining: [{ policyId: "deny" }],
        outcomes: [{ policyId: "deny" }, { policyId: "c" }],
      });
      expect(yield* decide([deny, custom("c", "permit", true)])).toMatchObject({
        allowed: true,
        reason: "permit",
        determining: [{ policyId: "deny" }, { policyId: "c" }],
      });
      expect(yield* decide([custom("c", "permit", false)])).toMatchObject({
        allowed: false,
        reason: "default-deny",
        determining: [],
      });
    }),
  );

  it.effect("denies a malformed request before the evaluator sees it", () =>
    Effect.gen(function* () {
      const malformed = { ...request, principal: { type: "User", id: "" } };
      expect((yield* decide([deny])).allowed).toBe(true);
      expect((yield* decide([deny], malformed)).allowed).toBe(false);
    }),
  );
});

describe("where the evaluator is used", () => {
  const readTitle = Schema.encodeEffect(
    Schema.Struct({
      title: protectedField(Schema.String, { policies: deny, action: "doc:read-title" }),
    }),
  )({ title: "Plans" }).pipe(Authorizer.CurrentPrincipal.provide(alice));

  it.effect("the Authorizer's decisions", () =>
    Effect.gen(function* () {
      const layer = Authorizer.Authorizer.layer({ policies: [deny] });
      const allowed = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) => authorizer.decideRequest(request)),
        Effect.map((decision) => decision.allowed),
      );
      expect(yield* Effect.provide(allowed, layer)).toBe(false);
      expect(yield* Effect.provide(allowed, Layer.provide(layer, contraryLayer))).toBe(true);
    }),
  );

  it.effect("a protected field", () =>
    Effect.gen(function* () {
      expect(yield* readTitle).toEqual({});
      expect(yield* Effect.provide(readTitle, contraryLayer)).toEqual({ title: "Plans" });
    }),
  );
});
