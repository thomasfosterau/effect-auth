import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Result from "effect/Result";
import { describe, expect } from "vite-plus/test";
import { Condition, Entity, Policy, PolicyStore } from "@thomasfosterau/effect-auth";
import * as Cedar from "./Cedar.ts";
import * as CedarText from "./CedarText.ts";
import {
  alice,
  corePolicies,
  doc1,
  links,
  otherPolicies,
  readDoc,
  shareTemplate,
  succeeded,
  templates,
} from "./Policies.fixtures.ts";

interface Expected {
  readonly _tag: string;
  readonly code?: string;
  readonly construct?: string;
}

const expectFailure = (result: Result.Result<unknown, unknown>, expected: Expected) => {
  expect(Result.isFailure(result) ? result.failure : result).toMatchObject(expected);
};

describe("Cedar text", () => {
  it.each([...corePolicies, ...otherPolicies])("round trips policy %# through text", (policy) => {
    const text = succeeded(CedarText.toCedarText(cedar, policy));
    expect(succeeded(CedarText.fromCedarText(cedar, text))).toEqual(policy);
  });

  it.each(templates)("round trips template $id through text", (template) => {
    const text = succeeded(CedarText.toCedarTemplateText(cedar, template));
    expect(succeeded(CedarText.fromCedarTemplateText(cedar, text))).toEqual(template);
  });

  it("writes and reads what a person would", () => {
    const policy = Policy.permit({
      id: "owner",
      principal: Policy.isType("User"),
      action: Policy.eq(readDoc),
      when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
    });
    expect(succeeded(CedarText.toCedarText(cedar, policy))).toContain(
      "when { resource.owner == principal }",
    );
    expect(
      succeeded(
        CedarText.fromCedarText(
          cedar,
          `permit(principal is User, action == Action::"doc:read", resource)
           when { resource.owner == principal };`,
          { id: "owner" },
        ),
      ),
    ).toEqual(policy);
  });

  it("fails as data on text that does not parse and on nesting cedar-wasm refuses", () => {
    expectFailure(CedarText.fromCedarText(cedar, "permit(principal);"), {
      _tag: "CedarEngineError",
      code: "CEDAR_ENGINE_ERROR",
    });
    expectFailure(
      CedarText.fromCedarText(
        cedar,
        `@id("p") permit(principal, action, resource) when { resource.name like "a*" };`,
      ),
      { _tag: "CedarUnsupported", construct: "like" },
    );
    const wide = Condition.and(...Array.makeBy(500, () => Condition.has("context", "a")));
    expectFailure(CedarText.toCedarText(cedar, Policy.permit({ id: "p", when: wide })), {
      _tag: "CedarEngineError",
    });
    // cedar-wasm prints this one as text it cannot parse.
    const spaced = Policy.permit({ id: "p", when: Condition.has("context", "a", "b c") });
    expectFailure(CedarText.toCedarText(cedar, spaced), { _tag: "CedarEngineError" });
    expectFailure(CedarText.toCedarTemplateText(cedar, PolicyStore.template({ id: "flat" })), {
      _tag: "CedarEngineError",
    });
  });
});

describe("cedar-wasm runs an exported policy set", () => {
  it("links the templates", () => {
    const policies = succeeded(Cedar.toCedarPolicySet({ policies: [], templates, links }));
    const ask = (principal: Entity.EntityRef) =>
      cedar.isAuthorized({
        principal,
        action: readDoc,
        resource: doc1,
        context: {},
        entities: [],
        policies,
      });
    expect(ask(alice)).toMatchObject({
      response: { decision: "allow", diagnostics: { reason: [`${shareTemplate.id}#l1`] } },
    });
    expect(ask(Entity.ref("User", "eve"))).toMatchObject({ response: { decision: "deny" } });
  });
});
