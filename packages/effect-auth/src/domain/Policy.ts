import * as Schema from "effect/Schema";
import * as Condition from "../Condition.ts";
import * as Policies from "../Policy.ts";
import * as PolicyStore from "../PolicyStore.ts";
import * as Model from "./Model.ts";

/** A condition too deep to decode or evaluate is refused on write, not only when it is read back. */
const bounded = Schema.makeFilter(
  ({ when }: Pick<Policies.DeclarativePolicy, "when">) =>
    when === undefined || Condition.isWithinBounds(when),
  {
    identifier: "BoundedCondition",
    title: "Bounded condition",
    description: "A condition within Condition.maxDepth and Condition.maxNodes",
    expected: "a condition within Condition.maxDepth and Condition.maxNodes",
  },
);

/** The stored policy aggregate. */
export const Policy = Model.wholeRecord("Policy", Policies.DeclarativePolicy.check(bounded), {
  lookups: ["id"],
});

/** The policy template aggregate. */
export const PolicyTemplate = Model.wholeRecord(
  "PolicyTemplate",
  PolicyStore.PolicyTemplate.check(bounded),
  {
    lookups: ["id"],
  },
);

/** The template link aggregate: one instantiation of a template. */
export const TemplateLink = Model.wholeRecord("TemplateLink", PolicyStore.TemplateLink, {
  lookups: ["id", "templateId"],
});
