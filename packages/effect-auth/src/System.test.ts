import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Logger from "effect/Logger";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Condition from "./Condition.ts";
import * as AuthorizationModel from "./AuthorizationModel.ts";
import * as Authorizer from "./Authorizer.ts";
import * as Entity from "./Entity.ts";
import * as Errors from "./Errors.ts";
import * as Guard from "./Guard.ts";
import * as Ladder from "./Ladder.ts";
import * as OwnedAccess from "./OwnedAccess.ts";
import * as Policy from "./Policy.ts";
import { protectedField } from "./Protected.ts";
import * as Rbac from "./Rbac.ts";
import * as System from "./System.ts";
import { expectFailTag, expectFailTagResult } from "./testing/ResultAssertions.ts";

interface AppUser {
  readonly id: string;
  readonly role: string;
}

class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
  "@test/System/CurrentViewer",
) {}

const Roles = Ladder.make(["user", "contributor", "moderator", "admin"]);
const Axes = Roles.axes({ corpusWrite: "contributor" });
const guards = Guard.make({ ladder: Roles, viewer: CurrentViewer });

const billing = System.ref("billing-cron");
const retry = System.ref("billing-retry");
const alice = Entity.ref("User", "alice");
const billingUser = Entity.ref("User", "billing-cron");
const systemAlice = System.ref("alice");
const invoice = Entity.ref("Invoice", "inv-1");
const refund = Entity.ref("Refund", "ref-1");

/** The grant under test: billing may charge invoices, and nothing else. */
const chargeInvoices = System.grant("billing-cron", {
  id: "billing-cron:charge-invoices",
  action: "invoice:charge",
  resource: Policy.isType("Invoice"),
});

/** The model a deployment declares. `System` is declared so the grants validate. */
const model = AuthorizationModel.make({
  entities: {
    User: {},
    System: System.declaration,
    Invoice: {},
    Refund: {},
  },
  actions: {
    "invoice:charge": { appliesTo: { principal: ["System"], resource: ["Invoice"] } },
    "invoice:void": { appliesTo: { principal: ["User"], resource: ["Invoice"] } },
    "refund:issue": { appliesTo: { principal: ["System", "User"], resource: ["Refund"] } },
  },
});

/** Decide `action` on `resource` as `principal`, under `policies`, with `resolved` entities. */
const checkAs = (
  principal: Entity.EntityRef,
  policies: ReadonlyArray<Policy.Policy>,
  action: string,
  resource: Entity.EntityRef,
  resolved: ReadonlyArray<Entity.Entity> = [],
  declared: AuthorizationModel.Model = model,
) =>
  Effect.gen(function* () {
    const authorizer = yield* Authorizer.Authorizer;
    return yield* authorizer.check({ action, resource });
  }).pipe(
    Authorizer.CurrentPrincipal.provide(principal),
    Effect.provide(Authorizer.Authorizer.layer({ policies, model: declared })),
    Effect.provideService(Authorizer.EntityResolver, Authorizer.memoryEntityResolver(resolved)),
  );

/** Run `authorize` as `principal`, returning the failure (if any) for inspection. */
const authorizeAs = (
  principal: Entity.EntityRef,
  policies: ReadonlyArray<Policy.Policy>,
  action: string,
  resource: Entity.EntityRef,
) =>
  Effect.gen(function* () {
    const authorizer = yield* Authorizer.Authorizer;
    return yield* authorizer.authorize({ action, resource });
  }).pipe(
    Authorizer.CurrentPrincipal.provide(principal),
    Effect.provide(Authorizer.Authorizer.layer({ policies, model })),
    Effect.result,
  );

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

/** Collect every log record emitted while `effect` runs. */
const captureLogs = <A, E>(effect: Effect.Effect<A, E>) => {
  const records: Array<{ readonly level: string; readonly text: string }> = [];
  const collector = Logger.make((options) => {
    records.push({
      level: options.logLevel,
      text: encodeJson(options.message),
    });
  });
  return Effect.runPromise(effect.pipe(Effect.provide(Logger.layer([collector])))).then(
    () => records,
  );
};

/** The error tag of a failed exit, or `undefined`. */
/** A failure's `_tag`; a failure without one fails the test. */
const decodeTagged = Schema.decodeUnknownSync(Schema.Struct({ _tag: Schema.String }));

/** The tag of the exit's typed failure, `"success"` or `"defect"` without one. */
const tagOf = (exit: Exit.Exit<unknown, unknown>): string =>
  Exit.isFailure(exit)
    ? Option.match(Exit.findErrorOption(exit), {
        onNone: () => "defect",
        onSome: (error) => decodeTagged(error)._tag,
      })
    : "success";

/** The principal the current execution holds. */
const currentPrincipal = Effect.service(Authorizer.CurrentPrincipal);

describe("System.ref", () => {
  it("names the reserved System type, with the given name as its id", () => {
    expect(System.ref("billing-cron")).toEqual({ type: "System", id: "billing-cron" });
    expect(System.entityType).toBe("System");
  });

  it("tells system principals from user principals by type alone", () => {
    expect(System.isSystem(billing)).toBe(true);
    expect(System.isSystem(alice)).toBe(false);
  });

  it("refuses an empty or blank name", () => {
    expect(() => System.ref("")).toThrow(/non-empty name/);
    expect(() => System.ref("   ")).toThrow(/non-empty name/);
  });
});

describe("providing a system principal", () => {
  it.effect(
    "System.provide makes CurrentPrincipal the System entity, with no session or user",
    () =>
      Effect.gen(function* () {
        const principal = yield* currentPrincipal.pipe(System.provide("billing-cron"));
        expect(principal).toEqual(billing);
      }),
  );

  it.effect("System.layer provides the same principal to a runtime", () =>
    Effect.gen(function* () {
      const principal = yield* currentPrincipal.pipe(Effect.provide(System.layer("billing-cron")));
      expect(principal).toEqual(billing);
    }),
  );
});

describe("a system principal is denied by default", () => {
  it.effect("with no policy naming it, it is allowed nothing", () =>
    Effect.gen(function* () {
      expect(yield* checkAs(billing, [], "invoice:charge", invoice)).toBe(false);
    }),
  );

  it.effect("a denial names the system principal and the reason", () =>
    Effect.gen(function* () {
      const failure = yield* authorizeAs(billing, [], "invoice:charge", invoice);
      expect(failure._tag).toBe("Failure");
      assert(Result.isFailure(failure));
      expect(failure.failure._tag).toBe("AuthorizationDeniedError");
      assert(Predicate.isTagged(failure.failure, "AuthorizationDeniedError"));
      expect(failure.failure.message).toContain('System::"billing-cron"');
      expect(failure.failure.message).toContain("default-deny");
      expect(failure.failure.decision.determining).toEqual([]);
    }),
  );

  it.effect("a user-scoped permit for every action does not reach it", () =>
    Effect.gen(function* () {
      const everythingForUsers = Policy.permit({
        id: "users-may-do-anything",
        principal: Policy.isType("User"),
      });
      expect(yield* checkAs(billing, [everythingForUsers], "invoice:charge", invoice)).toBe(false);
    }),
  );
});

describe("a system principal is allowed exactly what its grant names", () => {
  it.effect("is allowed the granted action on the granted resource type", () =>
    Effect.gen(function* () {
      expect(yield* checkAs(billing, [chargeInvoices], "invoice:charge", invoice)).toBe(true);
    }),
  );

  it.effect("is refused a different action on the same resource", () =>
    Effect.gen(function* () {
      expect(yield* checkAs(billing, [chargeInvoices], "invoice:void", invoice)).toBe(false);
    }),
  );

  it.effect("is refused the granted action on a resource outside the grant's scope", () =>
    Effect.gen(function* () {
      expect(yield* checkAs(billing, [chargeInvoices], "invoice:charge", refund)).toBe(false);
    }),
  );

  it.effect("another system principal is not covered by this grant", () =>
    Effect.gen(function* () {
      expect(yield* checkAs(retry, [chargeInvoices], "invoice:charge", invoice)).toBe(false);
    }),
  );

  it.effect("a grant may carry a condition that must also hold on the request", () =>
    Effect.gen(function* () {
      const withMfa = System.grant("billing-cron", {
        id: "billing-cron:charge-with-mfa",
        action: "invoice:charge",
        resource: Policy.isType("Invoice"),
        when: Condition.eq(Condition.attr("context", "mfa"), Condition.lit(true)),
      });
      const checkWithContext = (context: Record<string, boolean>) =>
        Effect.gen(function* () {
          const authorizer = yield* Authorizer.Authorizer;
          return yield* authorizer.check({
            action: "invoice:charge",
            resource: invoice,
            context,
          });
        }).pipe(
          Authorizer.CurrentPrincipal.provide(billing),
          Effect.provide(Authorizer.Authorizer.layer({ policies: [withMfa], model })),
        );
      expect(yield* checkWithContext({ mfa: true })).toBe(true);
      expect(yield* checkWithContext({ mfa: false })).toBe(false);
    }),
  );
});

describe("the principal types stay separate", () => {
  it.effect("a user policy naming the same id does not grant the system principal", () =>
    Effect.gen(function* () {
      // `refund:issue` applies to both principal types, so the policy validates.
      const userPolicy = Policy.permit({
        id: "user-policy",
        principal: Policy.eq(billingUser),
        action: Policy.eq(Entity.ref("Action", "refund:issue")),
      });
      expect(yield* checkAs(billing, [userPolicy], "refund:issue", refund)).toBe(false);
      expect(yield* checkAs(billingUser, [userPolicy], "refund:issue", refund)).toBe(true);
    }),
  );

  it.effect("a system policy does not grant a user with the same name", () =>
    Effect.gen(function* () {
      const systemGrantForAlice = System.grant("alice", {
        id: "alice-system-grant",
        action: "invoice:charge",
        resource: Policy.any,
      });
      expect(yield* checkAs(alice, [systemGrantForAlice], "invoice:charge", invoice)).toBe(false);
      expect(yield* checkAs(systemAlice, [systemGrantForAlice], "invoice:charge", invoice)).toBe(
        true,
      );
    }),
  );

  it.effect("a Guard rung policy does not match a system principal carrying a rung attribute", () =>
    Effect.gen(function* () {
      // The resolver gives the system entity a top-rung `role`. The policy is the
      // one `Guard` builds for users; it must not grant the system principal.
      const rungPolicies = guards.policies.roleAtLeast(Axes.corpusWrite);
      const systemWithRung = Entity.entity(billing, { attributes: { role: "admin" } });
      const userWithRung = Entity.entity(alice, { attributes: { role: "admin" } });
      expect(
        yield* checkAs(billing, rungPolicies, "role:corpusWrite", invoice, [systemWithRung]),
      ).toBe(false);
      expect(yield* checkAs(alice, rungPolicies, "role:corpusWrite", invoice, [userWithRung])).toBe(
        true,
      );
    }),
  );

  it.effect("a Guard ownership policy does not treat a system principal as the owner", () =>
    Effect.gen(function* () {
      // A system principal named like the owning user is not that user.
      const ownerPolicies = guards.policies.ownerOrRole(Axes.corpusWrite);
      const ownedByAlice = Entity.entity(Entity.ref("Owned", "doc-1"), {
        attributes: { owner: Entity.entityValue(alice) },
      });
      const systemNamedAlice = Entity.entity(systemAlice, { attributes: { role: "user" } });
      const ownedModel = AuthorizationModel.make({
        entities: { User: {}, System: System.declaration, Owned: {} },
        actions: {},
      });
      expect(
        yield* checkAs(
          systemAlice,
          ownerPolicies,
          "owner-or-role:corpusWrite",
          ownedByAlice.ref,
          [ownedByAlice, systemNamedAlice],
          ownedModel,
        ),
      ).toBe(false);
      // Control: the owning user is the owner.
      const userNamedAlice = Entity.entity(alice, { attributes: { role: "user" } });
      expect(
        yield* checkAs(
          alice,
          ownerPolicies,
          "owner-or-role:corpusWrite",
          ownedByAlice.ref,
          [ownedByAlice, userNamedAlice],
          ownedModel,
        ),
      ).toBe(true);
    }),
  );

  it("Guard refuses System as a viewer's principal type", () => {
    expect(() =>
      Guard.make({ ladder: Roles, viewer: CurrentViewer, principalType: "System" }),
    ).toThrow(/reserved for system principals/);
  });
});

describe("grants validate against a model that declares System", () => {
  it("a grant validates when the model declares System", () => {
    expect(AuthorizationModel.validatePolicies(model, [chargeInvoices])).toEqual([]);
  });

  it("a grant fails validation when the model does not declare System", () => {
    const withoutSystem = AuthorizationModel.make({
      entities: { User: {}, Invoice: {} },
      actions: {
        "invoice:charge": { appliesTo: { principal: ["User"], resource: ["Invoice"] } },
      },
    });
    const issues = AuthorizationModel.validatePolicies(withoutSystem, [chargeInvoices]);
    expect(issues.map((issue) => issue.policyId)).toContain("billing-cron:charge-invoices");
  });
});

describe("a runtime providing no principal is refused", () => {
  it("a rung gate with no viewer and no system principal fails Unauthorized", () => {
    const exit = Effect.runSyncExit(
      guards
        .requireRoleAtLeast(Axes.corpusWrite)
        .pipe(Effect.provideService(CurrentViewer, Option.none())),
    );
    expectFailTag(exit, "Unauthorized");
    expect(tagOf(exit)).toBe("Unauthorized");
  });
});

describe("decisions about a system principal are audited by name", () => {
  it.effect(
    "an allow is logged at info with the principal, the action and the granting policy",
    () =>
      Effect.gen(function* () {
        const records = yield* Effect.promise(() =>
          captureLogs(
            Effect.gen(function* () {
              const authorizer = yield* Authorizer.Authorizer;
              return yield* authorizer.check({ action: "invoice:charge", resource: invoice });
            }).pipe(
              Authorizer.CurrentPrincipal.provide(billing),
              Effect.provide(Authorizer.Authorizer.layer({ policies: [chargeInvoices], model })),
            ),
          ),
        );
        const decision = records.find((record) => record.text.includes("authorization.decision"));
        expect(decision?.level).toBe("Info");
        expect(decision?.text).toContain('System::\\"billing-cron\\"');
        expect(decision?.text).toContain("billing-cron:charge-invoices");
        expect(decision?.text).toContain('"allowed":true');
      }),
  );

  it.effect("a denial is logged at warning with the principal and the default-deny reason", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() =>
        captureLogs(
          Effect.gen(function* () {
            const authorizer = yield* Authorizer.Authorizer;
            return yield* authorizer.check({ action: "invoice:charge", resource: invoice });
          }).pipe(
            Authorizer.CurrentPrincipal.provide(billing),
            Effect.provide(Authorizer.Authorizer.layer({ policies: [], model })),
          ),
        ),
      );
      const decision = records.find((record) => record.text.includes("authorization.decision"));
      expect(decision?.level).toBe("Warn");
      expect(decision?.text).toContain('System::\\"billing-cron\\"');
      expect(decision?.text).toContain("default-deny");
    }),
  );

  it.effect("a human's decision is not logged by this module", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() =>
        captureLogs(
          Effect.gen(function* () {
            const authorizer = yield* Authorizer.Authorizer;
            return yield* authorizer.check({ action: "invoice:void", resource: invoice });
          }).pipe(
            Authorizer.CurrentPrincipal.provide(alice),
            Effect.provide(Authorizer.Authorizer.layer({ policies: [], model })),
          ),
        ),
      );
      expect(records.some((record) => record.text.includes("authorization.decision"))).toBe(false);
    }),
  );
});

// ---------------------------------------------------------------------------
// Default deny under every library-shipped policy set and helper default
// ---------------------------------------------------------------------------

/** Every action a probe asks about: reads, writes, and one no policy mentions. */
const everyAction = ["read", "update", "delete", "invoice:charge", "owned:purge"] as const;

/**
 * Decide `action` on `resource` as `principal` under `policies`, with no model
 * (library policy sets name attributes and types a test model need not
 * declare) and `resolved` as the entity graph.
 */
const decideAs = (
  principal: Entity.EntityRef,
  policies: ReadonlyArray<Policy.Policy>,
  action: string,
  resource: Entity.EntityRef,
  resolved: ReadonlyArray<Entity.Entity> = [],
  context: Readonly<Record<string, Entity.AttributeValue>> = {},
) =>
  Effect.gen(function* () {
    const authorizer = yield* Authorizer.Authorizer;
    return yield* authorizer.check({ action, resource, context });
  }).pipe(
    Authorizer.CurrentPrincipal.provide(principal),
    Effect.provide(Authorizer.Authorizer.layer({ policies })),
    Effect.provideService(Authorizer.EntityResolver, Authorizer.memoryEntityResolver(resolved)),
  );

/** The actions in {@link everyAction} that `principal` is allowed on `resource`. */
const allowedActions = async (
  principal: Entity.EntityRef,
  policies: ReadonlyArray<Policy.Policy>,
  resource: Entity.EntityRef,
  resolved: ReadonlyArray<Entity.Entity> = [],
  context: Readonly<Record<string, Entity.AttributeValue>> = {},
): Promise<ReadonlyArray<string>> => {
  const allowed: string[] = [];
  await Array.reduce(everyAction, Promise.resolve(), async (previous, action) => {
    await previous;
    if (
      await Effect.runPromise(decideAs(principal, policies, action, resource, resolved, context))
    ) {
      allowed.push(action);
    }
  });
  return allowed;
};

/** The system principal as the resolver sees it: a top rung, so rung conditions would hold. */
const billingAsAdmin = Entity.entity(billing, { attributes: { role: "admin" } });
const aliceAsAdmin = Entity.entity(alice, { attributes: { role: "admin" } });

/** An owned row with the given visibility, owned by `owner`. */
const ownedRow = (
  id: string,
  owner: Entity.EntityRef,
  visibility: OwnedAccess.Visibility,
  draft = false,
) =>
  Entity.entity(Entity.ref("Owned", id), {
    attributes: { owner: Entity.entityValue(owner), visibility, draft, unapproved: false },
  });

describe("a system principal is denied under every library policy set with no grant", () => {
  const owned = OwnedAccess.make({ guards, viewPrivate: Axes.corpusWrite });

  it("OwnedAccess.policies: no action on a public, followers, private or draft row", async () => {
    // Every arm's condition holds for the system principal: the row is public,
    // it is the owner, it holds the viewPrivate rung, and it follows the owner.
    await Array.reduce(
      [
        ["public", false],
        ["followers", false],
        ["private", false],
        ["public", true],
      ] as const,
      Promise.resolve(),
      async (previous, [visibility, draft]) => {
        await previous;
        const ownedBySystem = ownedRow("by-system", billing, visibility, draft);
        expect(
          await allowedActions(
            billing,
            owned.policies,
            ownedBySystem.ref,
            [ownedBySystem, billingAsAdmin],
            { follows: true },
          ),
        ).toEqual([]);
      },
    );
  });

  it.effect("OwnedAccess.policies: a user is allowed reads on owned rows and no other action", () =>
    Effect.gen(function* () {
      const publicRow = ownedRow("public", Entity.ref("User", "carol"), "public");
      const privateRow = ownedRow("private", Entity.ref("User", "carol"), "private");
      const bob = Entity.entity(Entity.ref("User", "bob"), { attributes: { role: "user" } });
      // The owned:* permits are read-scoped: `owned:public` admits bob's read of a
      // public row, and nothing else on it.
      expect(
        yield* Effect.promise(() =>
          allowedActions(bob.ref, owned.policies, publicRow.ref, [publicRow, bob]),
        ),
      ).toEqual(["read"]);
      expect(
        yield* Effect.promise(() =>
          allowedActions(bob.ref, owned.policies, privateRow.ref, [privateRow, bob]),
        ),
      ).toEqual([]);
      // alice holds the viewPrivate rung, so `owned:view-private` admits her read of a
      // private row, and still nothing else.
      expect(
        yield* Effect.promise(() =>
          allowedActions(alice, owned.policies, privateRow.ref, [privateRow, aliceAsAdmin]),
        ),
      ).toEqual(["read"]);
    }),
  );

  it.effect("Guard policies: neither the rung nor the owner policy reaches it", () =>
    Effect.gen(function* () {
      const ownedBySystem = ownedRow("by-system", billing, "private");
      const guardPolicies = [
        ...guards.policies.roleAtLeast("user"),
        ...guards.policies.ownerOrRole("user"),
      ];
      expect(
        yield* Effect.promise(() =>
          allowedActions(billing, guardPolicies, ownedBySystem.ref, [
            ownedBySystem,
            billingAsAdmin,
          ]),
        ),
      ).toEqual([]);
      expect(
        yield* Effect.promise(() =>
          allowedActions(alice, guardPolicies, ownedBySystem.ref, [ownedBySystem, aliceAsAdmin]),
        ),
      ).toEqual(everyAction);
    }),
  );

  it.effect("Rbac: a role permit never reaches it, even when a resolver gives it the role", () =>
    Effect.gen(function* () {
      const config = {
        userRoles: { alice: ["admin"] },
        rolePermissions: { admin: [{ resource: "*", action: "*" }] },
      };
      const policies = Rbac.policies(config);
      // An application resolver that (wrongly) makes the system principal an admin.
      const systemAdmin = Entity.entity(billing, { parents: [Rbac.roleRef("admin")] });
      const resolved = [...Rbac.entities(config), systemAdmin];
      expect(
        yield* Effect.promise(() => allowedActions(billing, policies, invoice, resolved)),
      ).toEqual([]);
      expect(
        yield* Effect.promise(() => allowedActions(alice, policies, invoice, resolved)),
      ).toEqual(everyAction);
    }),
  );

  it("Rbac refuses System as the principal type", () => {
    const config = {
      userRoles: { "billing-cron": ["admin"] },
      rolePermissions: { admin: [{ resource: "*", action: "*" }] },
      principalType: "System",
    };
    expect(() => Rbac.entities(config)).toThrow(/reserved for system principals/);
    expect(() => Rbac.model(config)).toThrow(/reserved for system principals/);
    expect(() => Rbac.layer(config)).toThrow(/reserved for system principals/);
  });

  it.effect('Policy.permission({ action: "*", resource: "*" }) is not an allow-all for it', () =>
    Effect.gen(function* () {
      const everything = [Policy.permission({ action: "*", resource: "*" })];
      expect(yield* Effect.promise(() => allowedActions(billing, everything, invoice))).toEqual([]);
      expect(yield* Effect.promise(() => allowedActions(alice, everything, invoice))).toEqual(
        everyAction,
      );
    }),
  );

  it.effect("Policy.action's default principal scope does not reach it", () =>
    Effect.gen(function* () {
      const charge = [Policy.action("invoice:charge")];
      expect(yield* Effect.promise(() => allowedActions(billing, charge, invoice))).toEqual([]);
      expect(yield* Effect.promise(() => allowedActions(alice, charge, invoice))).toEqual([
        "invoice:charge",
      ]);
    }),
  );

  it.effect(
    "Policy.roleAtLeast's default principal scope does not reach it, whatever its role",
    () =>
      Effect.gen(function* () {
        const ladder = [Policy.roleAtLeast(Roles, "user")];
        expect(
          yield* Effect.promise(() => allowedActions(billing, ladder, invoice, [billingAsAdmin])),
        ).toEqual([]);
        expect(
          yield* Effect.promise(() => allowedActions(alice, ladder, invoice, [aliceAsAdmin])),
        ).toEqual(everyAction);
      }),
  );

  it.effect("a bare Policy.permit and a Policy.custom permit do not reach it", () =>
    Effect.gen(function* () {
      const bare = [Policy.permit({ id: "everything" })];
      const custom: ReadonlyArray<Policy.Policy> = [
        Policy.custom({ id: "always", predicate: () => Effect.succeed(true) }),
      ];
      expect(yield* Effect.promise(() => allowedActions(billing, bare, invoice))).toEqual([]);
      expect(yield* Effect.promise(() => allowedActions(billing, custom, invoice))).toEqual([]);
      expect(yield* Effect.promise(() => allowedActions(alice, bare, invoice))).toEqual(
        everyAction,
      );
      expect(yield* Effect.promise(() => allowedActions(alice, custom, invoice))).toEqual(
        everyAction,
      );
    }),
  );

  it.effect("protectedField: an unscoped policy neither shows nor accepts the field", () =>
    Effect.gen(function* () {
      const View = Schema.Struct({
        id: Schema.String,
        secret: protectedField(Schema.String, {
          policies: Policy.permission({ action: "*", resource: "*" }),
          action: "account:read-secret",
          resource: invoice,
        }),
      });
      const value = { id: "a-1", secret: "s3cret" };
      expect(yield* as(Schema.encodeEffect(View)(value), billing)).toEqual({
        id: "a-1",
      });
      const refused = yield* as(Effect.result(Schema.decodeEffect(View)(value)), billing);
      expectFailTagResult(refused, "SchemaError");
      expect(yield* as(Schema.encodeEffect(View)(value), alice)).toEqual(value);
    }),
  );
});

const as = <A, E>(
  effect: Effect.Effect<A, E, Authorizer.CurrentPrincipal>,
  who: Entity.EntityRef,
) => effect.pipe(Authorizer.CurrentPrincipal.provide(who));

describe("with an explicit grant, a system principal gets exactly that", () => {
  const owned = OwnedAccess.make({ guards, viewPrivate: Axes.corpusWrite });
  const row = Entity.entity(Entity.ref("Owned", "row-1"), {
    attributes: {
      owner: Entity.entityValue(billing),
      visibility: "public",
      draft: false,
      unapproved: false,
    },
  });
  const purge = System.grant("billing-cron", {
    id: "billing-cron:purge-owned",
    action: "owned:purge",
    resource: Policy.isType("Owned"),
  });

  it.effect("beside every library policy set, only the granted action is allowed", () =>
    Effect.gen(function* () {
      const policies = [
        ...owned.policies,
        ...guards.policies.ownerOrRole("user"),
        ...Rbac.policies({
          userRoles: {},
          rolePermissions: { admin: [{ resource: "*", action: "*" }] },
        }),
        Policy.permission({ action: "*", resource: "*" }),
        Policy.action("delete"),
        Policy.roleAtLeast(Roles, "user"),
        purge,
      ];
      const resolved = [
        row,
        Entity.entity(billing, { attributes: { role: "admin" }, parents: [Rbac.roleRef("admin")] }),
      ];
      expect(
        yield* Effect.promise(() =>
          allowedActions(billing, policies, row.ref, resolved, { follows: true }),
        ),
      ).toEqual(["owned:purge"]);
      // Another system principal gets nothing from billing's grant.
      expect(yield* Effect.promise(() => allowedActions(retry, policies, row.ref, [row]))).toEqual(
        [],
      );
    }),
  );

  it.effect(
    "a permit scoped to the System type, or to a group of system principals, reaches it",
    () =>
      Effect.gen(function* () {
        const anyJob = Policy.permit({
          id: "jobs:read",
          principal: Policy.isType(System.entityType),
          action: Policy.eq(Entity.ref("Action", "read")),
        });
        const jobs = Entity.ref(System.entityType, "jobs");
        const groupJobs = Policy.permit({
          id: "jobs-group:update",
          principal: Policy.inScope(jobs),
          action: Policy.eq(Entity.ref("Action", "update")),
        });
        const inGroup = Entity.entity(billing, { parents: [jobs] });
        expect(
          yield* Effect.promise(() =>
            allowedActions(billing, [anyJob, groupJobs], invoice, [inGroup]),
          ),
        ).toEqual(["read", "update"]);
        expect(
          yield* Effect.promise(() => allowedActions(retry, [anyJob, groupJobs], invoice)),
        ).toEqual(["read"]);
        expect(
          yield* Effect.promise(() => allowedActions(alice, [anyJob, groupJobs], invoice)),
        ).toEqual([]);
      }),
  );

  it.effect("an unscoped forbid still binds it, declarative or custom", () =>
    Effect.gen(function* () {
      const charge = [chargeInvoices];
      expect(yield* decideAs(billing, charge, "invoice:charge", invoice)).toBe(true);
      const freeze = Policy.forbid({
        id: "freeze",
        action: Policy.eq(Entity.ref("Action", "invoice:charge")),
      });
      expect(yield* decideAs(billing, [...charge, freeze], "invoice:charge", invoice)).toBe(false);
      const customFreeze: Policy.Policy = Policy.custom({
        id: "custom-freeze",
        effect: "forbid",
        predicate: () => Effect.succeed(true),
      });
      expect(yield* decideAs(billing, [...charge, customFreeze], "invoice:charge", invoice)).toBe(
        false,
      );
    }),
  );

  it.effect("protectedField: a grant for the field's action shows and accepts it", () =>
    Effect.gen(function* () {
      const View = Schema.Struct({
        id: Schema.String,
        secret: protectedField(Schema.String, {
          policies: [
            Policy.permission({ action: "*", resource: "*" }),
            System.grant("billing-cron", {
              id: "billing-cron:read-secret",
              action: "account:read-secret",
              resource: Policy.isType("Invoice"),
            }),
          ],
          action: "account:read-secret",
          resource: invoice,
        }),
      });
      const value = { id: "a-1", secret: "s3cret" };
      expect(yield* as(Schema.encodeEffect(View)(value), billing)).toEqual(value);
      expect(yield* as(Schema.decodeEffect(View)(value), billing)).toEqual(value);
      expect(yield* as(Schema.encodeEffect(View)(value), retry)).toEqual({
        id: "a-1",
      });
    }),
  );
});

const field = (policies: ReadonlyArray<Policy.Policy>) =>
  Schema.Struct({
    secret: protectedField(Schema.String, {
      policies,
      action: "invoice:charge",
      resource: invoice,
    }),
  });

const encodeLogged = (policies: ReadonlyArray<Policy.Policy>, who: Entity.EntityRef) =>
  captureLogs(
    Schema.encodeEffect(field(policies))({ secret: "s" }).pipe(
      Authorizer.CurrentPrincipal.provide(who),
    ),
  );

describe("protectedField decisions about a system principal are audited by name", () => {
  it.effect("an allow is logged at info with the granting policy", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() => encodeLogged([chargeInvoices], billing));
      const decision = records.find((record) => record.text.includes("authorization.decision"));
      expect(decision?.level).toBe("Info");
      expect(decision?.text).toContain('System::\\"billing-cron\\"');
      expect(decision?.text).toContain("billing-cron:charge-invoices");
    }),
  );

  it.effect("a denial is logged at warning", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() =>
        encodeLogged([Policy.permission({ action: "*", resource: "*" })], billing),
      );
      const decision = records.find((record) => record.text.includes("authorization.decision"));
      expect(decision?.level).toBe("Warn");
      expect(decision?.text).toContain("default-deny");
    }),
  );

  it.effect("a resolver failure denies and is logged at warning", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() =>
        captureLogs(
          Schema.encodeEffect(field([chargeInvoices]))({ secret: "s" }).pipe(
            Authorizer.CurrentPrincipal.provide(billing),
            Effect.provideService(Authorizer.EntityResolver, {
              resolve: () => Effect.fail(new Errors.AuthError({ message: "down" })),
            }),
          ),
        ),
      );
      const decision = records.find((record) => record.text.includes("authorization.decision"));
      expect(decision?.level).toBe("Warn");
      expect(decision?.text).toContain("resolver-error");
    }),
  );

  it.effect("a human's field decision is not logged", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() => encodeLogged([chargeInvoices], alice));
      expect(records.some((record) => record.text.includes("authorization.decision"))).toBe(false);
    }),
  );
});
