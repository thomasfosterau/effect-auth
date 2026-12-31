/**
 * cedar-wasm as the core's `PolicyEvaluator`: `Authorizer` and
 * `protectedField` decide declarative policies with Cedar's own engine and
 * semantics.
 *
 * **Cedar fails open where the kernel fails closed**: a forbid that errors
 * (say, on an absent attribute) is skipped, not a deny. Use it to test the two
 * against each other, or where Cedar's own answer is what you need.
 *
 * @module cedar-evaluator
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import type { CedarValueJson, PolicyJson } from "@cedar-policy/cedar-wasm";
import { type Entity, type Policy, PolicyEvaluator } from "@thomasfosterau/effect-auth";
import { toCedarJson } from "./Cedar.ts";
import { attributeNames } from "./internal/Expression.ts";
import { type CedarUnsupported, unsupported } from "./internal/Unsupported.ts";
import { cedarString, cedarUid, toCedarValue } from "./internal/Value.ts";
import { ask, type CedarWasm } from "./internal/Wasm.ts";

export type { CedarWasm };

const authorizedAnswer = Schema.Struct({
  type: Schema.Literal("success"),
  response: Schema.Struct({
    decision: Schema.Literals(["allow", "deny"]),
    diagnostics: Schema.Struct({
      reason: Schema.Array(Schema.String),
      errors: Schema.Array(
        Schema.Struct({
          policyId: Schema.String,
          error: Schema.Struct({ message: Schema.String }),
        }),
      ),
    }),
  }),
});

/**
 * Attributes as Cedar JSON. One Cedar cannot hold (a `null`, a fraction) is
 * left out when no policy names it, and otherwise refused: reading it as
 * absent would skip a forbid.
 */
const cedarAttributes = (
  attributes: Readonly<Record<string, Entity.AttributeValue>>,
  read: ReadonlyArray<string>,
): Result.Result<{ readonly [key: string]: CedarValueJson }, CedarUnsupported> =>
  Result.map(
    Result.all(
      Array.map(Record.toEntries(attributes), ([name, value]) => {
        const converted = Result.all([cedarString(name), toCedarValue(value)]);
        if (Result.isSuccess(converted)) return Result.succeed(Option.some(converted.success));
        return Array.contains(read, name)
          ? unsupported("attribute", `attribute "${name}": ${converted.failure.message}`)
          : Result.succeed(Option.none());
      }),
    ),
    (entries) => Record.fromEntries(Array.getSomes(entries)),
  );

const cedarCall = (
  policies: ReadonlyArray<readonly [string, PolicyJson]>,
  read: ReadonlyArray<string>,
  request: Policy.PolicyRequest,
  slice: Entity.EntitySlice,
) =>
  Result.gen(function* () {
    const entities = yield* Result.all(
      Array.map(Array.fromIterable(HashMap.values(slice.entities)), (entity) =>
        Result.all({
          uid: cedarUid(entity.ref),
          attrs: cedarAttributes(entity.attributes, read),
          parents: Result.all(Array.map(entity.parents, cedarUid)),
        }),
      ),
    );

    return {
      principal: yield* cedarUid(request.principal),
      action: yield* cedarUid(request.action),
      resource: yield* cedarUid(request.resource),
      context: yield* cedarAttributes(request.context, read),
      entities,
      policies: { staticPolicies: Record.fromEntries(policies) },
    };
  });

interface Exported {
  readonly key: string;
  readonly policy: Policy.DeclarativePolicy;
  readonly json: PolicyJson;
}

const errored =
  (error: string) =>
  (policy: Policy.DeclarativePolicy): Policy.PolicyOutcome => ({
    policyId: policy.id,
    effect: policy.effect,
    result: "error",
    error,
  });

const denied = (outcomes: ReadonlyArray<Policy.PolicyOutcome>): Policy.Decision => {
  const determining = Array.filter(outcomes, ({ effect }) => effect === "forbid");
  return {
    allowed: false,
    reason: Array.isReadonlyArrayNonEmpty(determining) ? "forbid" : "default-deny",
    determining,
    outcomes,
  };
};

/**
 * Decide with cedar-wasm. Pure and total: what Cedar cannot be asked is a deny.
 *
 * - A forbid Cedar cannot express denies, and such a permit grants nothing.
 * - A request or entity Cedar cannot hold, or a call cedar-wasm refuses (a
 *   cyclic hierarchy, a condition nested too deep), denies whatever the policies.
 *
 * Cedar names only the policies that decided and those that errored, so in the
 * trace every other policy is `not-matched`. The policies are parsed on every
 * call.
 *
 * @since 0.20.0
 * @category decisions
 */
export const decide = (
  wasm: CedarWasm,
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  request: Policy.PolicyRequest,
  slice: Entity.EntitySlice,
): Policy.Decision => {
  // Keyed by position: the kernel allows two policies with one id.
  const [exported, refused] = Array.partition(
    policies,
    (policy, index): Result.Result<Exported, Policy.PolicyOutcome> =>
      Result.match(toCedarJson(policy), {
        onFailure: (error) => Result.fail(errored(error.message)(policy)),
        onSuccess: (json) => Result.succeed({ key: `policy${index}`, policy, json }),
      }),
  );
  const read = Array.flatMap(exported, ({ policy }) =>
    policy.when === undefined ? [] : attributeNames(policy.when),
  );
  const answer = Result.flatMap(
    cedarCall(
      Array.map(exported, ({ key, json }) => [key, json] as const),
      read,
      request,
      slice,
    ),
    (call) => ask(authorizedAnswer, () => wasm.isAuthorized(call)),
  );
  if (Result.isFailure(answer)) {
    return denied(Array.map(policies, errored(answer.failure.message)));
  }
  const { decision, diagnostics } = answer.success.response;
  const outcomes = Array.map(exported, ({ key, policy }): Policy.PolicyOutcome =>
    Option.match(
      Array.findFirst(diagnostics.errors, ({ policyId }) => policyId === key),
      {
        onSome: ({ error }) => errored(error.message)(policy),
        onNone: () => ({
          policyId: policy.id,
          effect: policy.effect,
          result: Array.contains(diagnostics.reason, key) ? "matched" : "not-matched",
        }),
      },
    ),
  );
  const all = [...refused, ...outcomes];
  const determining = [
    ...Array.filter(refused, ({ effect }) => effect === "forbid"),
    ...Array.filter(outcomes, ({ result }) => result === "matched"),
  ];
  const isForbidden = Array.some(determining, ({ effect }) => effect === "forbid");
  if (isForbidden) {
    return {
      allowed: false,
      reason: "forbid",
      determining: Array.filter(determining, ({ effect }) => effect === "forbid"),
      outcomes: all,
    };
  }
  return decision === "allow"
    ? { allowed: true, reason: "permit", determining, outcomes: all }
    : { allowed: false, reason: "default-deny", determining: [], outcomes: all };
};

/**
 * The core's `PolicyEvaluator` over cedar-wasm. Provide it to
 * `Authorizer.layer`, and to effects that decode or encode a `protectedField`.
 *
 * @example
 * ```ts
 * import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
 * import * as Layer from "effect/Layer";
 * import { Authorizer, Policy } from "@thomasfosterau/effect-auth";
 * import { CedarEvaluator } from "@thomasfosterau/effect-auth-cedar";
 *
 * const AuthorizerLive = Authorizer.Authorizer.layer({
 *   policies: [Policy.role("admin")],
 * }).pipe(Layer.provide(CedarEvaluator.layer(cedar)));
 * ```
 *
 * @since 0.20.0
 * @category layers
 */
export const layer = (wasm: CedarWasm): Layer.Layer<PolicyEvaluator.PolicyEvaluator> =>
  Layer.succeed(PolicyEvaluator.PolicyEvaluator, {
    evaluate: (policies, request, slice) =>
      Effect.sync(() => decide(wasm, policies, request, slice)),
  });
