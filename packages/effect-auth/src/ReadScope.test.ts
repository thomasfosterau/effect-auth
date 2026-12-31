/**
 * The read scope: a policy set compiled over an unbound row.
 *
 * The kernel (`Policy.decidePure`) is the specification. Every test here
 * compiles a policy set once per viewer and requires the compiled scope's
 * single-row form (`ReadScope.matches`) to agree with the kernel's decision on
 * every row of a corpus that includes absent attributes. The SQL projection
 * is held to the same corpus in effect-auth/sql's `ReadScope.test.ts`.
 */
import { assert, describe, expect, it } from "vite-plus/test";
import * as Context from "effect/Context";
import * as Match from "effect/Match";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import * as Guard from "./Guard.ts";
import * as Ladder from "./Ladder.ts";
import * as OwnedAccess from "./OwnedAccess.ts";
import * as Policy from "./Policy.ts";
import * as ReadScope from "./ReadScope.ts";

interface AppUser {
  readonly id: string;
  readonly role: string;
}
/** A viewer of the corpus; `principalType` overrides the guards' own type. */
interface CorpusViewer extends AppUser {
  readonly principalType?: string;
}
class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
  "@test/ReadScope/CurrentViewer",
) {}

const Roles = Ladder.make(["user", "contributor", "moderator", "admin"]);
const Axes = Roles.axes({ viewPrivate: "moderator" });
const guards = Guard.make({ ladder: Roles, viewer: CurrentViewer });
const owned = OwnedAccess.make({ guards, viewPrivate: Axes.viewPrivate });

const read = Entity.ref("Action", "read");
const anonymous = Entity.entity(Entity.ref("Anonymous", "anonymous"));

const { binding } = owned;

/** A row of the corpus, as a database holds it: `null` is a NULL column. */
type CorpusRow = {
  readonly id: string;
  readonly owner: string | null;
  readonly visibility: string | null;
  readonly draft: boolean | null;
  readonly unapproved: boolean | null;
  readonly group: string | null;
};

const users = ["u-admin", "u-moderator", "u-member", "u-other", "u-stranger"] as const;
// `""` is an owner column holding the empty string, which no principal owns.
const corpus: ReadonlyArray<CorpusRow> = Array.flatMap([...users, "", null], (owner) =>
  Array.flatMap(["public", "followers", "group", "private", "unknown", null], (visibility) =>
    Array.flatMap([false, true, null], (draft) =>
      Array.flatMap([false, true, null], (unapproved) =>
        Array.map(["g-club", "g-other", null], (group) => ({
          id: `${owner ?? "none"}/${visibility ?? "none"}/${String(draft)}/${String(unapproved)}/${group ?? "none"}`,
          owner,
          visibility,
          draft,
          unapproved,
          group,
        })),
      ),
    ),
  ),
);

const viewers: ReadonlyArray<CorpusViewer | null> = [
  null,
  { id: "u-admin", role: "admin" },
  { id: "u-moderator", role: "moderator" },
  { id: "u-member", role: "user" },
  { id: "u-other", role: "contributor" },
  // A role off the ladder: the role policy errors for this principal.
  { id: "u-stranger", role: "guest" },
  // An empty id names no principal: refused, even at the top rung.
  { id: "", role: "admin" },
  // An empty type names no principal either: refused, whatever its id or rung.
  { id: "u-member", role: "admin", principalType: "" },
  { id: "", role: "admin", principalType: "" },
];

/** Who follows whom: `u-other` follows `u-member` and `u-admin`. */
const followsEdge = (follower: string, owner: string): boolean =>
  follower === "u-other" && (owner === "u-member" || owner === "u-admin");

/** Who belongs to which group: `u-other` and `u-stranger` are in `g-club`. */
const memberEdge = (account: string, group: string): boolean =>
  group === "g-club" && (account === "u-other" || account === "u-stranger");

const principalOf = (viewer: CorpusViewer | null): Entity.Entity =>
  viewer === null
    ? anonymous
    : viewer.principalType === undefined
      ? guards.principal(viewer)
      : Entity.entity(Entity.ref(viewer.principalType, viewer.id), {
          attributes: { role: viewer.role },
        });

/** The entity type a binding gives the owner column. */
const ownerTypeOf = (scoped: ReadScope.Binding): string => {
  const kind = scoped.attributes["owner"];
  return kind !== undefined && !Predicate.isString(kind) && "entity" in kind
    ? kind.entity
    : guards.principalType;
};

/** A row's present columns as entity attributes: a NULL column is an absent attribute. */
const rowAttributes = (
  row: CorpusRow,
  ownerType: string,
): Readonly<Record<string, Entity.AttributeValue>> =>
  Record.filter(
    {
      owner: row.owner === null ? null : Entity.entityValue(Entity.ref(ownerType, row.owner)),
      visibility: row.visibility,
      draft: row.draft,
      unapproved: row.unapproved,
      group: row.group,
    },
    Predicate.isNotNull,
  );

/** A relation fact: false for anonymous or a NULL column. */
const relation = (
  edge: (account: string, value: string) => boolean,
  viewer: AppUser | null,
  value: string | null,
): boolean => viewer !== null && value !== null && edge(viewer.id, value);

/** The kernel's decision for one row: the specification. */
const kernelAllows = (
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  viewer: CorpusViewer | null,
  row: CorpusRow,
  scoped: ReadScope.Binding = binding,
): boolean => {
  const principal = principalOf(viewer);
  const resource = Entity.entity(Entity.ref(scoped.resourceType, row.id), {
    attributes: rowAttributes(row, ownerTypeOf(scoped)),
  });
  return Policy.decidePure(
    policies,
    Policy.request({
      principal: principal.ref,
      action: read,
      resource: resource.ref,
      context: {
        follows: relation(followsEdge, viewer, row.owner),
        member: relation(memberEdge, viewer, row.group),
      },
    }),
    Entity.slice([principal, resource]),
  ).allowed;
};

const compileFor = (
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  viewer: CorpusViewer | null,
  scoped: ReadScope.Binding = binding,
): ReadScope.Compiled => {
  const principal = principalOf(viewer);
  return ReadScope.compile(policies, scoped, {
    principal: principal.ref,
    action: read,
    slice: Entity.slice([principal]),
  });
};

const exact = (compiled: ReadScope.Compiled): ReadScope.ReadScope => {
  assert(
    Predicate.isTagged(compiled, "Exact"),
    `inexact: ${Predicate.isTagged(compiled, "Inexact") ? compiled.reasons.join("; ") : ""}`,
  );
  return compiled.scope;
};

const scopeAllows = (
  scope: ReadScope.ReadScope,
  viewer: CorpusViewer | null,
  row: CorpusRow,
): boolean =>
  ReadScope.matches(
    scope,
    {
      owner: row.owner,
      visibility: row.visibility,
      draft: row.draft,
      unapproved: row.unapproved,
      group: row.group,
    },
    (set, value) =>
      viewer !== null &&
      Predicate.isString(value) &&
      (set === "following" ? followsEdge(viewer.id, value) : memberEdge(viewer.id, value)),
  );

/** Every (viewer, row) on which the compiled scope and the kernel disagree. */
const disagreementsWith = (
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  scoped: ReadScope.Binding = binding,
): ReadonlyArray<{ readonly viewer: string; readonly row: string; readonly kernel: boolean }> =>
  Array.flatMap(viewers, (viewer) => {
    const scope = exact(compileFor(policies, viewer, scoped));
    return Array.flatMap(corpus, (row) => {
      const kernel = kernelAllows(policies, viewer, row, scoped);
      return scopeAllows(scope, viewer, row) === kernel
        ? []
        : [{ viewer: viewer?.id ?? "anonymous", row: row.id, kernel }];
    });
  });

/** Require the compiled scope and the kernel to agree on every row, for every viewer. */
const expectAgreement = (policies: ReadonlyArray<Policy.DeclarativePolicy>): void => {
  expect(disagreementsWith(policies)).toEqual([]);
};

/** Every text literal a predicate compares with. */
const literalTexts = (predicate: ReadScope.Predicate): ReadonlyArray<string> =>
  Match.valueTags(predicate, {
    And: ({ predicates }) => Array.flatMap(predicates, literalTexts),
    Or: ({ predicates }) => Array.flatMap(predicates, literalTexts),
    Not: ({ predicate: inner }) => literalTexts(inner),
    Eq: ({ value }) => (Predicate.isString(value.value) ? [value.value] : []),
    Compare: ({ value }) => (Predicate.isString(value.value) ? [value.value] : []),
    IsNull: () => [],
    InSet: () => [],
    ArrayOp: ({ values }) =>
      Array.filter(
        Array.map(values, (scalar) => scalar.value),
        Predicate.isString,
      ),
  });

describe("ReadScope.compile", () => {
  it("agrees with the kernel on the owned-material policies, absent attributes included", () => {
    expectAgreement(owned.policies);
  });

  it("agrees with the kernel when the owner column holds empty-type references", () => {
    // Every row's owner is `""::"<id>"`, which names no entity: an owner
    // permit or a literal over it matches no row, for any viewer.
    const untypedOwners: ReadScope.Binding = {
      ...binding,
      attributes: { ...binding.attributes, owner: { entity: "" } },
    };
    const disagreements = disagreementsWith(
      [
        ...owned.policies,
        Policy.permit({
          id: "owner",
          resource: Policy.isType("Owned"),
          when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
        }),
        Policy.permit({
          id: "literal",
          resource: Policy.isType("Owned"),
          when: Condition.eq(
            Condition.attr("resource", "owner"),
            Condition.lit(Entity.entityValue(Entity.ref("", "u-member"))),
          ),
        }),
      ],
      untypedOwners,
    );
    expect(disagreements).toEqual([]);
  });

  it("returns AllowAll for the viewPrivate axis, with no disjunction to render", () => {
    expect(exact(compileFor(owned.policies, { id: "u-moderator", role: "moderator" }))).toEqual(
      ReadScope.allowAll,
    );
  });

  it("returns Deny when no permit applies", () => {
    const policies = [
      Policy.permit({
        id: "admins",
        principal: Policy.isType("Nobody"),
        resource: Policy.isType("Owned"),
      }),
    ];
    expect(exact(compileFor(policies, { id: "u-member", role: "user" }))).toEqual(ReadScope.deny);
  });

  it("compiles the follower and group arms to named sets, never to members", () => {
    const scope = exact(compileFor(owned.policies, { id: "u-other", role: "contributor" }));
    assert(Predicate.isTagged(scope, "Filter"));
    expect(scope.sets).toEqual(["following", "groups"]);
    expect(ReadScope.attributes(scope.predicate)).toEqual([
      "draft",
      "group",
      "owner",
      "unapproved",
      "visibility",
    ]);
    // The follow set travels by name; no member id is inlined as a literal.
    expect(literalTexts(scope.predicate)).not.toContain("u-member");
  });

  it("agrees with the kernel when a forbid reads an absent attribute", () => {
    expectAgreement([
      ...owned.policies,
      Policy.forbid({
        id: "no-unknown",
        resource: Policy.isType("Owned"),
        when: Condition.not(
          Condition.or(
            Condition.eq(Condition.attr("resource", "visibility"), Condition.lit("public")),
            Condition.eq(Condition.attr("resource", "visibility"), Condition.lit("followers")),
            Condition.eq(Condition.attr("resource", "visibility"), Condition.lit("private")),
          ),
        ),
      }),
    ]);
  });

  it("agrees with the kernel on Has and on a forbid over a set fact", () => {
    expectAgreement([
      Policy.permit({
        id: "drafts-known",
        resource: Policy.isType("Owned"),
        when: Condition.has("resource", "draft"),
      }),
      Policy.forbid({
        id: "not-followed",
        resource: Policy.isType("Owned"),
        when: Condition.eq(Condition.attr("context", "follows"), Condition.lit(true)),
      }),
    ]);
  });

  it("flags a policy it can't express as Inexact, with the reason", () => {
    const compiled = compileFor(
      [
        Policy.permit({
          id: "tagged",
          resource: Policy.isType("Owned"),
          when: Condition.contains(Condition.attr("resource", "tags"), Condition.lit("x")),
        }),
      ],
      { id: "u-member", role: "user" },
    );
    assert(Predicate.isTagged(compiled, "Inexact"));
    expect(compiled.reasons.join("\n")).toContain("tagged");
  });

  it("ignores an inexpressible policy whose scopes never apply", () => {
    const compiled = compileFor(
      [
        ...owned.policies,
        Policy.permit({
          id: "elsewhere",
          resource: Policy.isType("Document"),
          when: Condition.contains(Condition.attr("resource", "tags"), Condition.lit("x")),
        }),
      ],
      { id: "u-member", role: "user" },
    );
    expect(compiled._tag).toBe("Exact");
  });
});

describe("ReadScope.compile over array attributes", () => {
  const arrays: ReadScope.Binding = {
    resourceType: "Doc",
    attributes: {
      tags: { array: "Text" },
      owners: { array: { entity: "User" } },
      level: "Integer",
    },
  };
  const viewer = Entity.entity(Entity.ref("User", "u-1"), { attributes: { tags: ["a", "b"] } });
  const compileOne = (when: Condition.Condition) =>
    ReadScope.compile([Policy.permit({ id: "p", resource: Policy.isType("Doc"), when })], arrays, {
      principal: viewer.ref,
      action: Entity.ref("Action", "read"),
      slice: Entity.slice([viewer]),
    });
  const tags = Condition.attr("resource", "tags");

  it("compiles contains over a row array to containsAll of one value", () => {
    const compiled = compileOne(Condition.contains(tags, Condition.lit("a")));
    assert(Predicate.isTagged(compiled, "Exact") && Predicate.isTagged(compiled.scope, "Filter"));
    expect(ReadScope.matches(compiled.scope, { tags: ["a", "z"] })).toBe(true);
    expect(ReadScope.matches(compiled.scope, { tags: ["z"] })).toBe(false);
    expect(ReadScope.matches(compiled.scope, { tags: null })).toBe(false);
  });

  it("binds entity elements as their ids, and only of the bound type", () => {
    const owners = Condition.attr("resource", "owners");
    const own = compileOne(Condition.contains(owners, Condition.principal));
    assert(Predicate.isTagged(own, "Exact"));
    expect(ReadScope.matches(own.scope, { owners: ["u-1"] })).toBe(true);
    const other = compileOne(
      Condition.contains(owners, Condition.entityLit(Entity.ref("Group", "u-1"))),
    );
    assert(Predicate.isTagged(other, "Exact"));
    expect(ReadScope.matches(other.scope, { owners: ["u-1"] })).toBe(false);
  });

  it("refuses what a predicate cannot say, and errors where the kernel would", () => {
    const both = compileOne(Condition.containsAll(tags, tags));
    expect(both._tag).toBe("Inexact");
    const equality = compileOne(Condition.eq(tags, Condition.lit(["a"])));
    expect(equality._tag).toBe("Inexact");
    // A scalar where an array belongs errors on every row: a permit grants nothing.
    const scalar = compileOne(
      Condition.contains(Condition.attr("resource", "level"), Condition.lit(1)),
    );
    expect(scalar).toEqual({ _tag: "Exact", scope: ReadScope.deny });
  });
});

describe("ReadScope.withoutSets", () => {
  it("narrows a positive set reference to nothing", () => {
    const scope = exact(compileFor(owned.policies, { id: "u-other", role: "contributor" }));
    const narrowed = ReadScope.withoutSets(scope, () => false);
    expect(narrowed._tag).toBe("Filter");
    // Every row the narrowed scope admits, the original admits with the set full.
    const widened = Array.filter(
      corpus,
      (row) =>
        ReadScope.matches(narrowed, row, () => true) && !ReadScope.matches(scope, row, () => true),
    );
    expect(widened).toEqual([]);
    expect(
      ReadScope.matches(
        narrowed,
        { owner: "u-member", visibility: "followers", draft: false, unapproved: false },
        () => true,
      ),
    ).toBe(false);
  });

  it("narrows a set under a forbid to Deny rather than dropping the forbid", () => {
    const scope = exact(
      compileFor(
        [
          Policy.permit({ id: "all", resource: Policy.isType("Owned") }),
          Policy.forbid({
            id: "followed",
            resource: Policy.isType("Owned"),
            when: Condition.eq(Condition.attr("context", "follows"), Condition.lit(true)),
          }),
        ],
        { id: "u-member", role: "user" },
      ),
    );
    expect(ReadScope.withoutSets(scope, () => false)).toEqual(ReadScope.deny);
  });
});
