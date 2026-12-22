# @thomasfosterau/effect-auth-cedar

[Cedar](https://www.cedarpolicy.com) for [`@thomasfosterau/effect-auth`](https://github.com/thomasfosterau/effect-auth/tree/trunk/packages/effect-auth): declarative policies to and from Cedar JSON and text, a Cedar schema from an `AuthorizationModel`, and cedar-wasm as the policy evaluator.

> [!NOTE]
> Not published to npm yet.

## Install

```sh
pnpm add @thomasfosterau/effect-auth-cedar @thomasfosterau/effect-auth @cedar-policy/cedar-wasm effect
```

## Usage

```ts
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import * as Result from "effect/Result";
import { Entity, Policy } from "@thomasfosterau/effect-auth";
import { Cedar, CedarText } from "@thomasfosterau/effect-auth-cedar";

const policy = Policy.permit({
  id: "read",
  principal: Policy.isType("User"),
  action: Policy.eq(Entity.ref("Action", "doc:read")),
});

const json = Result.getOrThrow(Cedar.toCedarJson(policy));
const text = Result.getOrThrow(CedarText.toCedarText(cedar, policy));
const back = Result.getOrThrow(CedarText.fromCedarText(cedar, text)); // the same policy
```

## Entry points

| Entry              | Purpose                                                                       |
| ------------------ | ----------------------------------------------------------------------------- |
| `.`                | Every module below, as a namespace                                            |
| `./Cedar`          | Policies, templates and policy sets to and from Cedar JSON; no WebAssembly    |
| `./CedarText`      | The same policies and templates to and from Cedar text, through cedar-wasm    |
| `./CedarSchema`    | `schemaFromModel`: a Cedar JSON schema from an `AuthorizationModel`           |
| `./CedarEvaluator` | `layer`: cedar-wasm as the core's `PolicyEvaluator`; `decide`: the same, pure |

## Links

- [Cedar guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/cedar.md): what converts, where the two engines disagree, and running cedar-wasm on each platform
- [MIT licence](https://github.com/thomasfosterau/effect-auth/blob/trunk/packages/cedar/LICENSE.md)
