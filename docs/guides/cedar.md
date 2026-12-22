# Cedar

`@thomasfosterau/effect-auth-cedar` converts [declarative policies](authorization.md) to and from [Cedar](https://www.cedarpolicy.com), so that they can be reviewed, tested and analysed with Cedar's tools, and can run cedar-wasm in place of the built-in kernel. effect-auth's own JSON stays the stored format: convert at the edge, and keep `PolicyStore` as the source of truth.

The package is not published to npm yet.

## Pass cedar-wasm in

Everything but the JSON converters and the schema takes the `@cedar-policy/cedar-wasm` module (4.10 or later) as an argument, because each platform loads WebAssembly from a different entry:

| Platform                             | Import                                                                    |
| ------------------------------------ | ------------------------------------------------------------------------- |
| Node                                 | `@cedar-policy/cedar-wasm/nodejs`                                         |
| A bundler that loads `.wasm` imports | `@cedar-policy/cedar-wasm`                                                |
| Browsers without one                 | `@cedar-policy/cedar-wasm/web`, after its default export (`init`) has run |

## Export and import

```ts
import * as Result from "effect/Result";
import { Cedar } from "@thomasfosterau/effect-auth-cedar";

const json = Cedar.toCedarJson(policy); // Result<PolicyJson, CedarUnsupported>
const back = Result.flatMap(json, (value) => Cedar.fromCedarJson(value)); // the same policy
```

- `CedarText.toCedarText(cedar, policy)` and `fromCedarText(cedar, text)` do the same through text.
- `toCedarTemplateJson` and `fromCedarTemplateJson` convert a template, and `toCedarPolicySet` and `fromCedarPolicySet` a whole store: policies, templates and links.
- The id and description become the `@id` and `@description` annotations. A Cedar policy without `@id` needs `{ id }`.
- A link's Cedar id is `<templateId>#<linkId>`, as `PolicyStore.instantiate` names the linked policy.

An exported policy that comes back is equal to the original. A policy written in Cedar comes back as an equivalent one: `principal is User in Role::"admin"`, for example, becomes an `is` scope and an `in` condition.

A construct the other side lacks fails with `CedarUnsupported`, whose `construct` names it:

- **Cedar cannot hold** `null`, numbers that are not safe integers, entity types that are not Cedar identifiers, an `is` action scope, or a comparison with an array literal (Cedar's arrays are unordered sets).
- **The kernel has no** `like`, `if-then-else`, arithmetic, tags, extension types (`ip`, `decimal`, dates), `is` inside a condition, bare boolean attributes (write `resource.public == true`), or annotations other than `@id` and `@description`.

`CedarEngineError` is cedar-wasm refusing its input: text that does not parse, or a condition nested deeper than its reader allows, at about 60 operators.

## System principals

The kernel lets a `System::` principal through a permit only when its scope [names it](authorization.md#system-principals). Cedar has no such rule, so an export adds `unless { principal is System }` to a permit that could match one unnamed, and an import takes it off again. Keep the clause if you edit the exported text.

## Check policies against a schema

`CedarSchema.schemaFromModel(model, { references, contexts })` gives Cedar's validator the entities and actions of an `AuthorizationModel`. An `Entity.EntityValue` attribute does not say which type it refers to, so name each in `references`; `contexts` types the context each action is asked with.

```ts
const schema = CedarSchema.schemaFromModel(model, {
  references: { "Document.owner": "User" },
  contexts: { "doc:read": Schema.Struct({ assurance: Schema.Int }) },
});
```

## Decide with cedar-wasm

```ts
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";

const AuthorizerLive = Authorizer.Authorizer.layer({ policies }).pipe(
  Layer.provide(CedarEvaluator.layer(cedar)),
);
```

`Authorizer` and `protectedField` then ask Cedar about declarative policies and the kernel about custom ones (including everything inside a `Policy.all`), and a forbid from either denies. Guards and read scopes (`Guard`, `OwnedAccess`, `ReferenceAccess`, `ReadScope`) always use the kernel. The policies are parsed on every decision, so prefer the kernel unless you need Cedar's semantics.

### Where the two disagree

**A forbid that errors denies in the kernel and is skipped by Cedar.** A forbid errors when it reads an absent attribute or compares values of the wrong type, so under Cedar a missing attribute can let a request through. Test the attribute with `Condition.has` first; this applies as much to exported policies that another Cedar engine runs.

The rest depend on an attribute's value, which no conversion can see:

| Condition                                     | Kernel    | Cedar                         |
| --------------------------------------------- | --------- | ----------------------------- |
| `eq` on two array attributes in another order | not equal | equal                         |
| `isIn` an attribute that holds a set          | an error  | in any of its entities        |
| A path through an entity-valued attribute     | an error  | reads the entity's attributes |
| `has` through a value that is not a record    | `false`   | an error                      |

What Cedar cannot be asked is denied: a request or entity it cannot hold, a cyclic hierarchy, a condition nested too deep, or a forbid it cannot express. An attribute it cannot hold, such as `null`, is left out when no policy names it and otherwise denies.
