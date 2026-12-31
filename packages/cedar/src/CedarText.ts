/**
 * Declarative policies and templates to and from Cedar's text syntax, through
 * cedar-wasm's text and JSON conversion.
 *
 * @module cedar-text
 */
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import type { Policy, PolicyStore } from "@thomasfosterau/effect-auth";
import * as Cedar from "./Cedar.ts";
import { ask, CedarEngineError, type CedarWasm } from "./internal/Wasm.ts";

export {
  /**
   * cedar-wasm refused its input.
   *
   * @since 0.20.0
   * @category errors
   */
  CedarEngineError,
};
export type { CedarWasm };

const textAnswer = Schema.Struct({ type: Schema.Literal("success"), text: Schema.String });
const jsonAnswer = Schema.Struct({ type: Schema.Literal("success"), json: Schema.Unknown });

/**
 * A declarative policy as Cedar text, with its id and description as `@id` and
 * `@description`. See {@link Cedar.toCedarJson} for what it refuses.
 *
 * @example
 * ```ts
 * import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
 * import * as Result from "effect/Result";
 * import { Entity, Policy } from "@thomasfosterau/effect-auth";
 * import { CedarText } from "@thomasfosterau/effect-auth-cedar";
 *
 * const policy = Policy.permit({
 *   id: "read",
 *   principal: Policy.isType("User"),
 *   action: Policy.eq(Entity.ref("Action", "doc:read")),
 * });
 *
 * const text = Result.getOrThrow(CedarText.toCedarText(cedar, policy));
 * // @id("read")
 * // permit(principal is User, action == Action::"doc:read", resource);
 * ```
 *
 * @since 0.20.0
 * @category conversions
 */
export const toCedarText = (
  wasm: CedarWasm,
  policy: Policy.DeclarativePolicy,
): Result.Result<string, Cedar.CedarUnsupported | CedarEngineError> =>
  Result.gen(function* () {
    const json = yield* Cedar.toCedarJson(policy);
    const { text } = yield* ask(textAnswer, () => wasm.policyToText(json));
    // cedar-wasm prints some policies its parser refuses (`has a."b c"`).
    yield* ask(jsonAnswer, () => wasm.policyToJson(text));

    return text;
  });

/**
 * One Cedar policy in text as a declarative policy. See
 * {@link Cedar.fromCedarJson} for the id and for what it refuses.
 *
 * @since 0.20.0
 * @category conversions
 */
export const fromCedarText = (
  wasm: CedarWasm,
  text: string,
  options?: { readonly id?: string },
): Result.Result<Policy.DeclarativePolicy, Cedar.CedarUnsupported | CedarEngineError> =>
  Result.gen(function* () {
    const { json } = yield* ask(jsonAnswer, () => wasm.policyToJson(text));
    return yield* Cedar.fromCedarJson(json, options);
  });

/**
 * A policy template as Cedar text. Cedar refuses one with no slot.
 *
 * @since 0.20.0
 * @category conversions
 */
export const toCedarTemplateText = (
  wasm: CedarWasm,
  template: PolicyStore.PolicyTemplate,
): Result.Result<string, Cedar.CedarUnsupported | CedarEngineError> =>
  Result.gen(function* () {
    const json = yield* Cedar.toCedarTemplateJson(template);
    const { text } = yield* ask(textAnswer, () => wasm.templateToText(json));
    yield* ask(jsonAnswer, () => wasm.templateToJson(text));

    return text;
  });

/**
 * One Cedar template in text as a policy template.
 *
 * @since 0.20.0
 * @category conversions
 */
export const fromCedarTemplateText = (
  wasm: CedarWasm,
  text: string,
  options?: { readonly id?: string },
): Result.Result<PolicyStore.PolicyTemplate, Cedar.CedarUnsupported | CedarEngineError> =>
  Result.gen(function* () {
    const { json } = yield* ask(jsonAnswer, () => wasm.templateToJson(text));
    return yield* Cedar.fromCedarTemplateJson(json, options);
  });
