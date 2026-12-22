import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { it } from "@effect/vitest";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import { AuthorizationModel, Condition, Entity, Policy } from "@thomasfosterau/effect-auth";
import * as Cedar from "./Cedar.ts";
import * as CedarSchema from "./CedarSchema.ts";
import { succeeded } from "./Policies.fixtures.ts";

const model = AuthorizationModel.make({
  entities: {
    User: { attributes: Schema.Struct({ role: Schema.Literals(["admin", "member"]) }) },
    "Docs::Folder": {},
    Document: {
      memberOf: ["Docs::Folder"],
      attributes: Schema.Struct({
        owner: Entity.EntityValue,
        editors: Schema.Array(Entity.EntityValue),
        tags: Schema.Array(Schema.String),
        public: Schema.optional(Schema.Boolean),
        createdAt: Schema.DateTimeUtcFromMillis,
        meta: Schema.Struct({ size: Schema.Int }),
      }),
    },
  },
  actions: {
    "doc:read": {
      appliesTo: { principal: ["User"], resource: ["Document"] },
      memberOf: ["doc:all"],
    },
  },
});

const options = {
  references: { "Document.owner": "User", "Document.editors": "User" },
  contexts: { "doc:read": Schema.Struct({ hasMfa: Schema.Boolean }) },
};

const readable = (when: Condition.Condition) =>
  Policy.permit({ id: "p", action: Policy.inScope(Entity.ref("Action", "doc:all")), when });

const validate = (policy: Policy.DeclarativePolicy) => {
  const schema = succeeded(CedarSchema.schemaFromModel(model, options));
  return cedar.validate({
    schema,
    policies: {
      staticPolicies: {
        p: succeeded(Cedar.toCedarJson(policy)),
      },
    },
  });
};

describe("schemaFromModel", () => {
  it("types attributes from their schemas' encoded side", () => {
    const schema = succeeded(CedarSchema.schemaFromModel(model, options));
    expect(schema[""]?.entityTypes["Document"]).toEqual({
      memberOfTypes: ["Docs::Folder"],
      shape: {
        type: "Record",
        attributes: {
          owner: { type: "Entity", name: "User", required: true },
          editors: { type: "Set", element: { type: "Entity", name: "User" }, required: true },
          tags: { type: "Set", element: { type: "String" }, required: true },
          public: { type: "Boolean", required: false },
          createdAt: { type: "Long", required: true },
          meta: {
            type: "Record",
            attributes: { size: { type: "Long", required: true } },
            required: true,
          },
        },
      },
    });
    expect(schema["Docs"]?.entityTypes).toEqual({ Folder: { memberOfTypes: [] } });
  });

  it("gives Cedar's validator a schema that passes a good policy and fails a bad one", () => {
    const good = Condition.and(
      Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
      Condition.contains(Condition.attr("resource", "tags"), Condition.lit("public")),
      Condition.eq(Condition.attr("context", "hasMfa"), Condition.lit(true)),
      Condition.gt(Condition.attr("resource", "meta", "size"), Condition.lit(1)),
    );
    expect(validate(readable(good))).toMatchObject({ type: "success", validationErrors: [] });
    const misspelt = Condition.eq(Condition.attr("resource", "ownr"), Condition.principal);
    expect(validate(readable(misspelt))).toMatchObject({
      type: "success",
      validationErrors: [{ policyId: "p" }],
    });
  });

  it.each([
    ["an entity with no type", Entity.EntityValue],
    ["null", Schema.NullOr(Schema.String)],
    ["a union", Schema.Union([Schema.String, Schema.Boolean])],
    ["a tuple", Schema.Tuple([Schema.String])],
    ["an open record", Schema.Record(Schema.String, Schema.String)],
    ["a bigint literal", Schema.Literal(1n)],
    ["anything", Schema.Any],
  ])("refuses %s", (_, attribute) => {
    const result = CedarSchema.schemaFromModel(
      AuthorizationModel.make({
        entities: { Thing: { attributes: Schema.Struct({ a: attribute }) } },
        actions: {},
      }),
    );
    expect(Result.isFailure(result) ? result.failure : result).toMatchObject({
      _tag: "CedarUnsupported",
      construct: "schema",
      message: expect.stringContaining("Thing.a"),
    });
  });
});
