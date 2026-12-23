# @thomasfosterau/effect-auth-cedar

Cedar as an import and export format, and as an optional evaluator, for the core's declarative policies. The core's own JSON stays the stored source of truth (docs/DESIGN.md); `Policy.custom` never converts.

## Boundary

Archetype **Vendor adapter** (`.fallowrc.json` zone `vendor-adapters`, which may import `core` and `ladder`). Implements the core's `PolicyEvaluator` seam. Peers: `effect` and `@cedar-policy/cedar-wasm`, its ADR-0022 reason to exist apart from the core. cedar-wasm is imported for its types only: callers pass the module in, because Node, bundlers and browsers each need a different entry of it. Tests import `/nodejs`.

`private` until its first npm publish, so no changeset may name it.

## Invariants

- **Nothing is dropped or approximated**: a construct either side cannot express is a `CedarUnsupported` naming it. A new case in either direction gets a refusal test.
- **Round trips are exact**: `fromCedarJson(toCedarJson(p))` equals `p`, nesting of `and` / `or` included. `Expression.ts` marks a chain Cedar's binary operators would flatten with a leading `true &&` or `false ||`. `CedarFuzz.test.ts` edits exported JSON and holds whatever the import accepts to what Cedar decides on the edited JSON.
- **System principals stay excluded**: a permit whose scope could match a `System::` principal without naming one is exported with `unless { principal is System }`. Import strips that clause only where the kernel applies the same rule by itself; elsewhere it is refused.
- **Imported JSON is untrusted**: recursion is bounded by `maxDepth`, and chains, whose length the input chooses, are walked iteratively.
- **The evaluator fails closed**: a forbid Cedar cannot express, and any call Cedar refuses, denies. An attribute Cedar cannot hold is left out only when no policy names it.
- **The engines disagree on purpose in one place**: an erroring forbid denies in the kernel and is skipped by Cedar. `CedarEvaluator.test.ts` holds that and every other known disagreement as an example, and compares the two on 2,000 generated cases with a fixed seed. A new disagreement goes there and in `docs/guides/cedar.md`.
- **The peer floor is measured**: cedar-wasm before 4.10 does not read a multi-attribute `has` in JSON.
