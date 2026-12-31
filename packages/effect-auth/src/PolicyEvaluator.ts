/**
 * The seam for deciding declarative policies with another engine, such as
 * Cedar. With no {@link PolicyEvaluator} in context, `Policy.decide` decides
 * everything.
 *
 * @module policy-evaluator
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import type * as Entity from "./Entity.ts";
import * as Policy from "./Policy.ts";

/**
 * Decides declarative policies in place of the kernel, for `Authorizer.layer`
 * (which reads it when the layer is built) and `Protected.protectedField`.
 * Custom policies, and the declarative ones `Policy.all` combines, still run in
 * the kernel, and a forbid from either side wins.
 *
 * The pure gates and read scopes (`Guard`, `OwnedAccess`, `ReferenceAccess`,
 * `ReadScope`) never consult it: they always decide as `Policy.decidePure`.
 *
 * `evaluate` cannot fail, so an implementation that cannot evaluate a policy
 * answers a deny.
 *
 * @since 0.20.0
 * @category services
 */
export class PolicyEvaluator extends Context.Service<
  PolicyEvaluator,
  {
    readonly evaluate: (
      policies: ReadonlyArray<Policy.DeclarativePolicy>,
      request: Policy.PolicyRequest,
      slice: Entity.EntitySlice,
    ) => Effect.Effect<Policy.Decision>;
  }
>()("@effect-auth/PolicyEvaluator") {}

/** Both halves of a split decision as one: any forbid denies, then any permit allows. */
const merge = (left: Policy.Decision, right: Policy.Decision): Policy.Decision => {
  const outcomes = [...left.outcomes, ...right.outcomes];
  const because = (reason: Policy.Decision["reason"]) =>
    Array.filter([left, right], (decision) => decision.reason === reason);
  const denials = because("forbid");
  if (Array.isReadonlyArrayNonEmpty(denials)) {
    return {
      allowed: false,
      reason: "forbid",
      determining: Array.flatMap(denials, (decision) => decision.determining),
      outcomes,
    };
  }
  const grants = because("permit");
  return Array.isReadonlyArrayNonEmpty(grants)
    ? {
        allowed: true,
        reason: "permit",
        determining: Array.flatMap(grants, (decision) => decision.determining),
        outcomes,
      }
    : { allowed: false, reason: "default-deny", determining: [], outcomes };
};

/**
 * `Policy.decide`, with the declarative policies decided by `evaluator` when
 * there is one. A request that is not `Policy.isWellFormed` is denied before
 * the evaluator sees it.
 *
 * @since 0.20.0
 * @category decisions
 */
export const decide = <E, R>(
  evaluator: Option.Option<typeof PolicyEvaluator.Service>,
  policies: ReadonlyArray<Policy.Policy<E, R>>,
  request: Policy.PolicyRequest,
  slice: Entity.EntitySlice,
): Effect.Effect<Policy.Decision, never, R> => {
  if (Option.isNone(evaluator) || !Policy.isWellFormed(request)) {
    return Policy.decide(policies, request, slice);
  }
  const declarative = Array.filter(policies, (policy): policy is Policy.DeclarativePolicy =>
    Predicate.isTagged(policy, "DeclarativePolicy"),
  );
  const custom = Array.filter(policies, (policy): policy is Policy.CustomPolicy<E, R> =>
    Predicate.isTagged(policy, "CustomPolicy"),
  );
  return Effect.zipWith(
    evaluator.value.evaluate(declarative, request, slice),
    Policy.decide(custom, request, slice),
    merge,
  );
};
