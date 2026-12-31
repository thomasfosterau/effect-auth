/**
 * Imported Cedar JSON after structural edits: whatever the import accepts must
 * mean in the kernel what the edited JSON means to Cedar itself. Policies that
 * the import refuses are right answers.
 */
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { it } from "@effect/vitest";
import * as Arbitrary from "effect/Arbitrary";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { assert, describe, expect } from "vite-plus/test";
import type { Entity, Policy } from "@thomasfosterau/effect-auth";
import * as Cedar from "./Cedar.ts";
import * as CedarEvaluator from "./CedarEvaluator.ts";
import { policySet, situation, succeeded } from "./Policies.fixtures.ts";

const natural = Arbitrary.schema(Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 9999 })));

/** One edit: how far down to go at each level, and what to put or do there. */
const edits = Arbitrary.array(
  Arbitrary.all({ path: Arbitrary.array(natural, { maxLength: 8 }), change: natural }),
  { maxLength: 3 },
);

const REPLACEMENTS: ReadonlyArray<Schema.Json> = [
  null,
  true,
  false,
  0,
  -1,
  0.5,
  "",
  "System",
  "User",
  "principal",
  "resource",
  "context",
  "unless",
  "when",
  "permit",
  "forbid",
  [],
  {},
  { Var: "principal" },
  { Value: true },
  { "!": { arg: { Value: false } } },
  { op: "All" },
  { op: "is", entity_type: "System" },
  { "==": { left: { Var: "principal" }, right: { Var: "resource" } } },
];

const isMembers = (value: Schema.Json): value is Readonly<Record<string, Schema.Json>> =>
  Predicate.isObject(value) && !globalThis.Array.isArray(value);
const isItems = (value: Schema.Json): value is ReadonlyArray<Schema.Json> =>
  globalThis.Array.isArray(value);

/** `value` with the node `path` leads to replaced, removed or repeated. */
const edited = (value: Schema.Json, path: ReadonlyArray<number>, change: number): Schema.Json => {
  const [step, ...rest] = path;
  const here = () => Array.getUnsafe(REPLACEMENTS, change % REPLACEMENTS.length);
  if (step === undefined) return here();
  if (isItems(value)) {
    const at = step % Math.max(1, value.length);
    return Array.flatMap(value, (item, index) => {
      if (index !== at) return [item];
      return Array.match(rest, {
        onEmpty: () => (change % 3 === 0 ? [] : change % 3 === 1 ? [item, item] : [here()]),
        onNonEmpty: (deeper) => [edited(item, deeper, change)],
      });
    });
  }
  if (!isMembers(value)) return here();
  const entries = Record.toEntries(value);
  const at = step % Math.max(1, entries.length);
  return Record.fromEntries(
    Array.map(entries, ([key, member], index) => [
      key,
      index === at ? edited(member, rest, change) : member,
    ]),
  );
};

const jsonString = Schema.fromJsonString(Schema.Json);
const encodeJson = Schema.encodeUnknownSync(Schema.fromJsonString(Schema.Unknown));

const engine: CedarEvaluator.CedarWasm = cedar;

/** The decision on `policy`, had it been given to Cedar as `json`; `None` when Cedar refuses `json`. */
const decideAs = (
  json: Schema.Json,
  policy: Policy.DeclarativePolicy,
  request: Policy.PolicyRequest,
  slice: Entity.EntitySlice,
): Option.Option<Policy.Decision> => {
  const accepted = { is: false };
  const decision = CedarEvaluator.decide(
    {
      ...engine,
      isAuthorized: (call) => {
        const answer = engine.isAuthorized(
          Object.assign({}, call, { policies: { staticPolicies: { policy0: json } } }),
        );
        accepted.is = Predicate.hasProperty(answer, "type") && answer.type === "success";
        return answer;
      },
    },
    [policy],
    request,
    slice,
  );
  return accepted.is ? Option.some(decision) : Option.none();
};
describe("edited Cedar JSON", () => {
  it.prop(
    "is refused, or imported as the policy Cedar reads in it",
    [policySet, edits, situation],
    ([policies, changes, { request, slice }]) => {
      Array.forEach(policies, (policy) => {
        const json = Schema.decodeSync(jsonString)(
          encodeJson(succeeded(Cedar.toCedarJson(policy))),
        );
        const mutant = Array.reduce(changes, json, (value, { path, change }) =>
          edited(value, path, change),
        );
        const imported = Cedar.fromCedarJson(mutant);
        if (Result.isFailure(imported)) return;
        const read = imported.success;
        expect(succeeded(Cedar.fromCedarJson(succeeded(Cedar.toCedarJson(read))))).toEqual(read);
        const asGiven = decideAs(mutant, read, request, slice);
        assert(Option.isSome(asGiven));
        // A permit that names no system principal grants a system nothing in
        // the kernel, so there an import may only be narrower.
        const narrowed = read.effect === "permit" && request.principal.type === "System";
        const allowed = CedarEvaluator.decide(cedar, [read], request, slice).allowed;
        expect(allowed).toBe(asGiven.value.allowed && (allowed || !narrowed));
        expect(read.effect).toBe(isMembers(mutant) ? mutant["effect"] : undefined);
      });
    },
    { timeout: 60_000, arbitrary: { seed: 1331, runs: 4000 } },
  );
});
