import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Layer from "effect/Layer";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Entity from "./Entity.ts";
import * as Condition from "./Condition.ts";
import * as Policy from "./Policy.ts";
import * as AuthorizationModel from "./AuthorizationModel.ts";
import * as Authorizer from "./Authorizer.ts";
import * as PolicyStore from "./PolicyStore.ts";

const alice = Entity.ref("User", "alice");
const bob = Entity.ref("User", "bob");
const readDoc = Entity.ref("Action", "doc:read");
const deleteDoc = Entity.ref("Action", "doc:delete");
const doc1 = Entity.ref("Document", "doc-1");

// ---------------------------------------------------------------------------
// memoryEntityResolver
// ---------------------------------------------------------------------------

describe("memoryEntityResolver", () => {
  it.effect("returns requested entities plus their transitive ancestors", () =>
    Effect.gen(function* () {
      const team = Entity.ref("Team", "eng");
      const org = Entity.ref("Org", "acme");
      const resolver = Authorizer.memoryEntityResolver([
        Entity.entity(alice, { parents: [team] }),
        Entity.entity(team, { parents: [org] }),
        Entity.entity(org),
      ]);
      const result = yield* resolver.resolve([alice]);
      const refs = result.map((entry) => entry.ref);
      expect(refs).toContainEqual(alice);
      expect(refs).toContainEqual(team);
      expect(refs).toContainEqual(org);
      expect(result).toHaveLength(3);
    }),
  );

  it.effect("omits unknown refs", () =>
    Effect.gen(function* () {
      const resolver = Authorizer.memoryEntityResolver([Entity.entity(alice)]);
      const result = yield* resolver.resolve([alice, bob]);
      expect(result.map((entry) => entry.ref)).toEqual([alice]);
    }),
  );

  it.effect("handles a cyclic parent hierarchy without hanging", () =>
    Effect.gen(function* () {
      const firstRefResult = Entity.ref("Group", "a");
      const secondRefResult = Entity.ref("Group", "b");
      const resolver = Authorizer.memoryEntityResolver([
        Entity.entity(firstRefResult, { parents: [secondRefResult] }),
        Entity.entity(secondRefResult, { parents: [firstRefResult] }),
      ]);
      const result = yield* resolver.resolve([firstRefResult]);
      expect(
        Array.sort(
          result.map((entry) => entry.ref),
          Order.mapInput(Order.String, (ref: Entity.EntityRef) => ref.id),
        ),
      ).toEqual([firstRefResult, secondRefResult]);
    }),
  );
});

// ---------------------------------------------------------------------------
// requestRefs
// ---------------------------------------------------------------------------

describe("requestRefs", () => {
  it("collects principal/action/resource plus eq/in scope refs and condition literals, deduplicated", () => {
    const owner = Entity.ref("User", "owner");
    const team = Entity.ref("Team", "eng");
    const policies: ReadonlyArray<Policy.Policy> = [
      Policy.permit({
        id: "p1",
        principal: Policy.inScope(team),
        action: Policy.eq(readDoc),
        resource: Policy.eq(doc1), // duplicate of request.resource
        when: Condition.eq(Condition.attr("resource", "owner"), Condition.entityLit(owner)),
      }),
      Policy.permit({ id: "p2", principal: Policy.any }), // any scope contributes nothing
    ];
    const request = Policy.request({ principal: alice, action: readDoc, resource: doc1 });
    const refs = Authorizer.requestRefs(policies, request);

    expect(refs).toContainEqual(alice);
    expect(refs).toContainEqual(readDoc);
    expect(refs).toContainEqual(doc1);
    expect(refs).toContainEqual(team);
    expect(refs).toContainEqual(owner);

    // Deduplicated: doc1 appears both as request.resource and the eq scope ref.
    const keys = refs.map(Entity.refKey);
    expect(MutableHashSet.size(MutableHashSet.fromIterable(keys))).toBe(keys.length);
    expect(refs).toHaveLength(5);
  });

  it("ignores custom policies (no scopes to inspect)", () => {
    const custom = Policy.custom({
      id: "c1",
      predicate: () => Effect.succeed(true),
    });
    const request = Policy.request({ principal: alice, action: readDoc, resource: doc1 });
    const refs = Authorizer.requestRefs([custom], request);
    expect(refs).toEqual([alice, readDoc, doc1]);
  });
});

// ---------------------------------------------------------------------------
// The Authorizer service
// ---------------------------------------------------------------------------

describe("Authorizer", () => {
  const ownerPolicy = Policy.permit({
    id: "owner-can-read",
    action: Policy.eq(readDoc),
    when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
  });

  it.effect("authorize succeeds for an owner policy resolved through the resolver", () =>
    Effect.gen(function* () {
      const resolver = Authorizer.memoryEntityResolver([
        Entity.entity(doc1, { attributes: { owner: Entity.entityValue(alice) } }),
      ]);
      const layer = Authorizer.Authorizer.layer({ policies: [ownerPolicy] }).pipe(
        Layer.provide(Layer.succeed(Authorizer.EntityResolver)(resolver)),
      );
      const program = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) => authorizer.authorize({ action: readDoc, resource: doc1 })),
        Authorizer.CurrentPrincipal.provide(alice),
      );
      const decision = yield* Effect.provide(program, layer);
      expect(decision.allowed).toBe(true);
    }),
  );

  it.effect(
    "authorize fails with AuthorizationDeniedError carrying the decision trace on default deny",
    () =>
      Effect.gen(function* () {
        const layer = Authorizer.Authorizer.layer({ policies: [] });
        const program = Authorizer.Authorizer.pipe(
          Effect.flatMap((authorizer) => authorizer.authorize({ action: readDoc, resource: doc1 })),
          Authorizer.CurrentPrincipal.provide(bob),
        );
        const error = yield* Effect.provide(program, layer).pipe(Effect.flip);
        expect(error._tag).toBe("AuthorizationDeniedError");
        // `authorize` can also fail with `AuthError`; narrowing to the denial reads
        // the decision trace off it.
        assert.instanceOf(error, Policy.AuthorizationDeniedError);
        const denied = error;
        expect(denied.decision.reason).toBe("default-deny");
        expect(denied.decision.allowed).toBe(false);
      }),
  );

  it.effect("check returns booleans without failing", () =>
    Effect.gen(function* () {
      const resolver = Authorizer.memoryEntityResolver([
        Entity.entity(doc1, { attributes: { owner: Entity.entityValue(alice) } }),
      ]);
      const layer = Authorizer.Authorizer.layer({ policies: [ownerPolicy] }).pipe(
        Layer.provide(Layer.succeed(Authorizer.EntityResolver)(resolver)),
      );
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const authorizer = yield* Authorizer.Authorizer;
          const allowed = yield* authorizer
            .check({ action: readDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(alice));
          const denied = yield* authorizer
            .check({ action: readDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(bob));

          return { allowed, denied };
        }),
        layer,
      );
      expect(result.allowed).toBe(true);
      expect(result.denied).toBe(false);
    }),
  );

  it.effect("decideRequest works with an explicit request, no CurrentPrincipal needed", () =>
    Effect.gen(function* () {
      const resolver = Authorizer.memoryEntityResolver([
        Entity.entity(doc1, { attributes: { owner: Entity.entityValue(alice) } }),
      ]);
      const layer = Authorizer.Authorizer.layer({ policies: [ownerPolicy] }).pipe(
        Layer.provide(Layer.succeed(Authorizer.EntityResolver)(resolver)),
      );
      const program = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) =>
          authorizer.decideRequest(
            Policy.request({ principal: alice, action: readDoc, resource: doc1 }),
          ),
        ),
      );
      const decision = yield* Effect.provide(program, layer);
      expect(decision.allowed).toBe(true);
      expect(decision.reason).toBe("permit");
    }),
  );

  it.effect("RBAC via the model + resolver: principal with Role::admin parent", () =>
    Effect.gen(function* () {
      const model: AuthorizationModel.Model = AuthorizationModel.make({
        entities: { User: {}, Document: {}, Role: {} },
        actions: {
          "doc:read": { appliesTo: { principal: ["User"], resource: ["Document"] } },
        },
      });
      const adminPolicy = Policy.role("admin", { resource: Policy.isType("Document") });
      const resolver = Authorizer.memoryEntityResolver([
        Entity.entity(alice, { parents: [Entity.ref("Role", "admin")] }),
      ]);
      const layer = Authorizer.Authorizer.layer({ policies: [adminPolicy], model }).pipe(
        Layer.provide(Layer.succeed(Authorizer.EntityResolver)(resolver)),
      );
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const authorizer = yield* Authorizer.Authorizer;
          const allowedForAdmin = yield* authorizer
            .check({ action: readDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(alice));
          const deniedForNonAdmin = yield* authorizer
            .check({ action: readDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(bob));

          return { allowedForAdmin, deniedForNonAdmin };
        }),
        layer,
      );
      expect(result.allowedForAdmin).toBe(true);
      expect(result.deniedForNonAdmin).toBe(false);
    }),
  );

  it.effect(
    "action groups: a member action is allowed via an in-scope group policy, without the resolver knowing about actions",
    () =>
      Effect.gen(function* () {
        const model: AuthorizationModel.Model = AuthorizationModel.make({
          entities: { User: {}, Document: {} },
          actions: {
            "doc:read": {
              appliesTo: { principal: ["User"], resource: ["Document"] },
              memberOf: ["doc:all"],
            },
          },
        });
        const groupPolicy = Policy.permit({
          id: "group-permit",
          action: Policy.inScope(Entity.ref("Action", "doc:all")),
        });
        // No resolver in context at all — model action entities are merged into every slice.
        const layer = Authorizer.Authorizer.layer({ policies: [groupPolicy], model });
        const program = Authorizer.Authorizer.pipe(
          Effect.flatMap((authorizer) => authorizer.check({ action: readDoc, resource: doc1 })),
          Authorizer.CurrentPrincipal.provide(alice),
        );
        const allowed = yield* Effect.provide(program, layer);
        expect(allowed).toBe(true);
      }),
  );

  it.effect("CurrentPrincipal.provide supplies the principal for authorize/check", () =>
    Effect.gen(function* () {
      const layer = Authorizer.Authorizer.layer({ policies: [Policy.permit({ id: "allow-all" })] });
      const program = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) => authorizer.check({ action: readDoc, resource: doc1 })),
      );
      const allowed = yield* Effect.provide(
        program.pipe(Authorizer.CurrentPrincipal.provide(alice)),
        layer,
      );
      expect(allowed).toBe(true);
    }),
  );

  it.effect(
    "layer construction fails with PolicyValidationError when a policy names an undeclared entity type",
    () =>
      Effect.gen(function* () {
        const model: AuthorizationModel.Model = AuthorizationModel.make({
          entities: { User: {} },
          actions: {},
        });
        const badPolicy = Policy.permit({ id: "bad", principal: Policy.isType("Robot") });
        const layer = Authorizer.Authorizer.layer({ policies: [badPolicy], model });
        const program = Authorizer.Authorizer.pipe(
          Effect.flatMap((authorizer) => authorizer.check({ action: readDoc, resource: doc1 })),
          Authorizer.CurrentPrincipal.provide(alice),
        );
        const error = yield* Effect.provide(program, layer).pipe(Effect.flip);
        expect(error._tag).toBe("PolicyValidationError");
        expect(error.message).toContain("Robot");
      }),
  );

  it.effect(
    "without an EntityResolver, pure-context policies still work and hierarchy checks see no parents",
    () =>
      Effect.gen(function* () {
        const contextOnlyPermit = Policy.permit({
          id: "mfa-permit",
          when: Condition.eq(Condition.attr("context", "mfa"), Condition.lit(true)),
        });
        const layer = Authorizer.Authorizer.layer({ policies: [contextOnlyPermit] });
        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const authorizer = yield* Authorizer.Authorizer;
            const allowed = yield* authorizer
              .check({ action: readDoc, resource: doc1, context: { mfa: true } })
              .pipe(Authorizer.CurrentPrincipal.provide(alice));
            const denied = yield* authorizer
              .check({ action: readDoc, resource: doc1, context: { mfa: false } })
              .pipe(Authorizer.CurrentPrincipal.provide(alice));

            return { allowed, denied };
          }),
          layer,
        );
        expect(result.allowed).toBe(true);
        expect(result.denied).toBe(false);

        // Hierarchy check with no resolver: no parents are ever seen, so an
        // `in`-scoped policy on a role never matches even reflexively for
        // another entity.
        const rolePolicy = Policy.role("admin");
        const roleLayer = Authorizer.Authorizer.layer({ policies: [rolePolicy] });
        const roleProgram = Authorizer.Authorizer.pipe(
          Effect.flatMap((authorizer) => authorizer.check({ action: readDoc, resource: doc1 })),
          Authorizer.CurrentPrincipal.provide(alice),
        );
        const roleAllowed = yield* Effect.provide(roleProgram, roleLayer);
        expect(roleAllowed).toBe(false);
      }),
  );
});

// ---------------------------------------------------------------------------
// CurrentCredential
// ---------------------------------------------------------------------------

describe("Authorizer + CurrentCredential", () => {
  const mintKey = Entity.ref("Action", "ApiKey.create");
  const keyResource = Entity.ref("ApiKey", "any");
  const interactiveOnly = Policy.permit({
    id: "mint-key-requires-interactive-session",
    action: Policy.eq(mintKey),
    when: Condition.eq(Condition.attr("context", "credentialClass"), Condition.lit("interactive")),
  });

  it.effect("permits a session-derived (interactive) principal to mint a key", () =>
    Effect.gen(function* () {
      const layer = Authorizer.Authorizer.layer({ policies: [interactiveOnly] });
      const program = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) =>
          authorizer.check({ action: mintKey, resource: keyResource }),
        ),
        Authorizer.CurrentPrincipal.provide(alice),
        Authorizer.CurrentCredential.provide("interactive"),
      );
      expect(yield* Effect.provide(program, layer)).toBe(true);
    }),
  );

  it.effect("denies an API-key-derived (machine) principal from minting another key", () =>
    Effect.gen(function* () {
      const layer = Authorizer.Authorizer.layer({ policies: [interactiveOnly] });
      const program = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) =>
          authorizer.check({ action: mintKey, resource: keyResource }),
        ),
        Authorizer.CurrentPrincipal.provide(alice),
        Authorizer.CurrentCredential.provide("machine"),
      );
      expect(yield* Effect.provide(program, layer)).toBe(false);
    }),
  );

  it.effect(
    "denies a request with no CurrentCredential in context at all (fail-closed default)",
    () =>
      Effect.gen(function* () {
        const layer = Authorizer.Authorizer.layer({ policies: [interactiveOnly] });
        const program = Authorizer.Authorizer.pipe(
          Effect.flatMap((authorizer) =>
            authorizer.check({ action: mintKey, resource: keyResource }),
          ),
          Authorizer.CurrentPrincipal.provide(alice),
        );
        expect(yield* Effect.provide(program, layer)).toBe(false);
      }),
  );

  it.effect(
    "the ambient CurrentCredential overrides a caller-supplied context.credentialClass (not spoofable)",
    () =>
      Effect.gen(function* () {
        const layer = Authorizer.Authorizer.layer({ policies: [interactiveOnly] });
        const program = Authorizer.Authorizer.pipe(
          Effect.flatMap((authorizer) =>
            authorizer.check({
              action: mintKey,
              resource: keyResource,
              // A machine caller cannot talk its way into "interactive" by
              // passing it in `context` directly — `requestFrom` applies the
              // ambient `CurrentCredential` last.
              context: { credentialClass: "interactive" },
            }),
          ),
          Authorizer.CurrentPrincipal.provide(alice),
          Authorizer.CurrentCredential.provide("machine"),
        );
        expect(yield* Effect.provide(program, layer)).toBe(false);
      }),
  );
});

// ---------------------------------------------------------------------------
// CurrentAuthentication
// ---------------------------------------------------------------------------

describe("Authorizer + CurrentAuthentication", () => {
  const exportDoc = Entity.ref("Action", "Document.export");
  const doc = Entity.ref("Document", "d-1");
  // "A passkey proof within the last 15 minutes", as stored policy data.
  const recentPasskey = Policy.permit({
    id: "export-needs-recent-passkey",
    action: Policy.eq(exportDoc),
    when: Condition.and(
      Condition.contains(
        Condition.attr("context", "authenticationMethods"),
        Condition.lit("passkey"),
      ),
      Condition.lte(Condition.attr("context", "authenticationAge"), Condition.lit(15 * 60 * 1000)),
    ),
  });
  const layer = Authorizer.Authorizer.layer({ policies: [recentPasskey] });

  /** Decide with a proof by `methods` made `ago` milliseconds before now, or none. */
  const decide = (
    proof: Option.Option<{ readonly ago: number; readonly methods: ReadonlyArray<string> }>,
    context?: Readonly<Record<string, Entity.AttributeValue>>,
  ) =>
    Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis;
      const authorizer = yield* Authorizer.Authorizer;
      return yield* authorizer
        .check({ action: exportDoc, resource: doc, ...(context !== undefined && { context }) })
        .pipe(
          Authorizer.provideAuthentication(
            Option.map(proof, ({ ago, methods }) => ({ at: now - ago, methods })),
          ),
        );
    }).pipe(Authorizer.CurrentPrincipal.provide(alice), Effect.provide(layer));

  it.effect("permits a passkey proof within the window", () =>
    Effect.gen(function* () {
      expect(yield* decide(Option.some({ ago: 60_000, methods: ["passkey"] }))).toBe(true);
    }),
  );

  it.effect("denies a proof by another method", () =>
    Effect.gen(function* () {
      expect(yield* decide(Option.some({ ago: 60_000, methods: ["password", "totp"] }))).toBe(
        false,
      );
    }),
  );

  it.effect("denies a passkey proof older than the window", () =>
    Effect.gen(function* () {
      expect(yield* decide(Option.some({ ago: 60 * 60 * 1000, methods: ["passkey"] }))).toBe(false);
    }),
  );

  it.effect("denies when no proof is known (machine, impersonation, no session)", () =>
    Effect.gen(function* () {
      expect(yield* decide(Option.none())).toBe(false);
    }),
  );

  it.effect("a call site cannot supply the proof itself", () =>
    Effect.gen(function* () {
      const spoofed = { authenticationMethods: ["passkey"], authenticationAge: 0 };
      expect(yield* decide(Option.none(), spoofed)).toBe(false);
      expect(
        yield* decide(Option.some({ ago: 60 * 60 * 1000, methods: ["password"] }), spoofed),
      ).toBe(false);
    }),
  );

  it.effect("puts the proof in the request context", () =>
    Effect.gen(function* () {
      const { at, request } = yield* Effect.gen(function* () {
        const provedAt = (yield* Clock.currentTimeMillis) - 1_000;
        const built = yield* Authorizer.requestForCurrent({
          action: exportDoc,
          resource: doc,
        }).pipe(
          Authorizer.provideAuthentication(
            Option.some({ at: provedAt, methods: ["passkey", "totp"] }),
          ),
        );

        return { at: provedAt, request: built };
      }).pipe(Authorizer.CurrentPrincipal.provide(alice));
      expect(request.context["authenticationMethods"]).toEqual(["passkey", "totp"]);
      expect(request.context["authenticatedAt"]).toBe(at);
      expect(request.context["authenticationAge"]).toBeGreaterThanOrEqual(1_000);
    }),
  );
});

// ---------------------------------------------------------------------------
// PolicyStore integration
// ---------------------------------------------------------------------------

describe("Authorizer + PolicyStore", () => {
  const shareTemplate = PolicyStore.template({
    id: "share-doc",
    effect: "permit",
    action: Policy.eq(readDoc),
    principal: PolicyStore.eqSlot,
    resource: PolicyStore.eqSlot,
  });

  const makeStoreLayer = () => {
    const store = PolicyStore.memoryPolicyStore();
    return {
      store,
      seed: Effect.gen(function* () {
        yield* store.createTemplate(shareTemplate);
        yield* store.createLink(
          PolicyStore.makeLink({
            id: "l1",
            templateId: "share-doc",
            principal: bob,
            resource: doc1,
            now: DateTime.nowUnsafe(),
          }),
        );
        yield* store.createPolicy(
          Policy.forbid({ id: "stored-deny-delete", action: Policy.eq(deleteDoc) }),
        );
      }),
      layer: Layer.succeed(PolicyStore.PolicyStore)(store),
    };
  };

  it.effect("stored policies and template links join every decision", () =>
    Effect.gen(function* () {
      const { seed, layer: storeLayer } = makeStoreLayer();
      const authorizerLayer = Authorizer.Authorizer.layer({ policies: [] }).pipe(
        Layer.provideMerge(storeLayer),
      );
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          yield* seed;
          const authorizer = yield* Authorizer.Authorizer;
          const bobAllowed = yield* authorizer
            .check({ action: readDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(bob));
          const aliceAllowed = yield* authorizer
            .check({ action: readDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(alice));

          // The stored forbid overrides a static allow-all permit.
          return { bobAllowed, aliceAllowed };
        }),
        authorizerLayer,
      );
      expect(result.bobAllowed).toBe(true);
      expect(result.aliceAllowed).toBe(false);
    }),
  );

  it.effect("stored forbid overrides a static permit; edits apply immediately", () =>
    Effect.gen(function* () {
      const { store, seed, layer: storeLayer } = makeStoreLayer();
      const authorizerLayer = Authorizer.Authorizer.layer({
        policies: [Policy.permit({ id: "allow-all" })],
      }).pipe(Layer.provideMerge(storeLayer));
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          yield* seed;
          const authorizer = yield* Authorizer.Authorizer;
          const check = authorizer
            .check({ action: deleteDoc, resource: doc1 })
            .pipe(Authorizer.CurrentPrincipal.provide(alice));
          const denied = yield* check;
          yield* store.deletePolicy("stored-deny-delete");
          const allowedAfterDelete = yield* check;

          return { denied, allowedAfterDelete };
        }),
        authorizerLayer,
      );
      expect(result.denied).toBe(false);
      expect(result.allowedAfterDelete).toBe(true);
    }),
  );

  it.effect("useStore: false ignores the store in context", () =>
    Effect.gen(function* () {
      const { seed, layer: storeLayer } = makeStoreLayer();
      const authorizerLayer = Authorizer.Authorizer.layer({ policies: [], useStore: false }).pipe(
        Layer.provideMerge(storeLayer),
      );
      expect(
        yield* Effect.provide(
          Effect.gen(function* () {
            yield* seed;
            const authorizer = yield* Authorizer.Authorizer;
            return yield* authorizer
              .check({ action: readDoc, resource: doc1 })
              .pipe(Authorizer.CurrentPrincipal.provide(bob));
          }),
          authorizerLayer,
        ),
      ).toBe(false);
    }),
  );
});
