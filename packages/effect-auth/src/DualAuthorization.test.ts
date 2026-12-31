/**
 * `DualAuthorizationService` against the kernel: approvals decided per
 * approver, the quorum decided by policy at execution, at most one run, and
 * the refusals (self-approval, repeats, settled and expired requests,
 * impersonations, machine credentials, spoofed context).
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Ref from "effect/Ref";
import * as TestClock from "effect/testing/TestClock";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Authorizer from "./Authorizer.ts";
import * as Condition from "./Condition.ts";
import {
  DualAuthorizationService,
  DualAuthorizationStore,
  type DualAuthorizationEvent,
} from "./DualAuthorization.ts";
import * as Entity from "./Entity.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as Policy from "./Policy.ts";
import { CurrentSession } from "./SessionContext.ts";
import { memoryDualAuthorizationStore } from "./testing/MemoryStores.ts";
import type * as Types from "./Types.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";

const user = (id: string, clearance: number) =>
  Entity.entity(Entity.ref("User", id), { attributes: { clearance } });

const alice = user("alice", 3);
const bob = user("bob", 3);
const dave = user("dave", 3);
const carol = user("carol", 1);
const vault = Entity.entity(Entity.ref("Account", "vault"));

const requester = Condition.attr("context", "requester");

const policies: ReadonlyArray<Policy.DeclarativePolicy> = [
  // Approvers and rejecters: cleared to 3, and not the requester.
  Policy.permit({
    id: "approve",
    action: Policy.eq(Entity.ref("Action", "approve")),
    resource: Policy.isType("Account"),
    when: Condition.and(
      Condition.gte(Condition.attr("principal", "clearance"), Condition.lit(3)),
      Condition.ne(Condition.principal, requester),
    ),
  }),
  Policy.permit({
    id: "reject",
    action: Policy.eq(Entity.ref("Action", "reject")),
    resource: Policy.isType("Account"),
    when: Condition.gte(Condition.attr("principal", "clearance"), Condition.lit(3)),
  }),
  // The transfer itself: by its requester, with two approvals.
  Policy.permit({
    id: "transfer",
    action: Policy.eq(Entity.ref("Action", "transfer")),
    resource: Policy.isType("Account"),
    when: Condition.and(
      Condition.eq(Condition.principal, requester),
      Condition.gte(Condition.attr("context", "approvalCount"), Condition.lit(2)),
    ),
  }),
];

const services = (events?: Ref.Ref<ReadonlyArray<DualAuthorizationEvent>>) =>
  DualAuthorizationService.layer({
    expiresIn: 60_000,
    ...(events !== undefined && {
      onEvent: (event: DualAuthorizationEvent) => Ref.update(events, (all) => [...all, event]),
    }),
  }).pipe(
    Layer.provideMerge(Authorizer.Authorizer.layer({ policies })),
    Layer.provideMerge(
      Layer.succeed(
        Authorizer.EntityResolver,
        Authorizer.memoryEntityResolver([alice, bob, dave, carol, vault]),
      ),
    ),
    Layer.provideMerge(Layer.succeed(DualAuthorizationStore, memoryDualAuthorizationStore())),
    Layer.provideMerge(PlatformCrypto.layer),
  );

const as =
  (who: Entity.Entity) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Authorizer.CurrentPrincipal.provide(who.ref)(effect);

const run = <A, E>(
  effect: Effect.Effect<A, E, DualAuthorizationService | DualAuthorizationStore>,
) => Effect.provide(effect, services());

const failure = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.flip(effect).pipe(
    Effect.map((error): string =>
      Predicate.hasProperty(error, "code") && Predicate.isString(error.code)
        ? error.code
        : Predicate.hasProperty(error, "_tag") && Predicate.isString(error._tag)
          ? error._tag
          : "unknown",
    ),
  );

const instant = (ms: number): DateTime.Utc => DateTime.makeUnsafe(ms);

const buildWith = (config: Parameters<typeof DualAuthorizationService.layer>[0]) =>
  Effect.runSyncExit(
    Layer.build(DualAuthorizationService.layer(config)).pipe(
      Effect.scoped,
      Effect.provide(
        Layer.mergeAll(
          Authorizer.Authorizer.layer({ policies }),
          Layer.succeed(DualAuthorizationStore, memoryDualAuthorizationStore()),
          PlatformCrypto.layer,
        ),
      ),
    ),
  );

const transfer = { action: "transfer", resource: vault.ref, context: { amount: 100 } } as const;

describe("DualAuthorizationService", () => {
  it.effect("runs the action once two cleared principals other than the requester approve", () =>
    Effect.gen(function* () {
      const ran = yield* run(
        Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const counter = yield* Ref.make(0);
          const held = yield* service.request(transfer).pipe(as(alice));
          expect(held.status).toBe("pending");
          expect(held.action).toEqual(Entity.ref("Action", "transfer"));

          yield* service.approve(held.id).pipe(as(bob));
          // One approval: the policy's quorum refuses, and nothing runs.
          expect(
            yield* failure(
              service
                .execute(held.id, () => Ref.update(counter, (count) => count + 1))
                .pipe(as(alice)),
            ),
          ).toBe("AuthorizationDeniedError");
          const approved = yield* service.approve(held.id).pipe(as(dave));
          expect(approved.approvals.map((approval) => approval.approver.id)).toEqual([
            "bob",
            "dave",
          ]);

          const result = yield* service
            .execute(held.id, (request) =>
              Ref.updateAndGet(counter, (count) => count + 1).pipe(Effect.as(request.status)),
            )
            .pipe(as(alice));
          expect(result).toBe("executed");
          // A second execution is refused, so the action ran once.
          expect(
            yield* failure(
              service
                .execute(held.id, () => Ref.update(counter, (count) => count + 1))
                .pipe(as(alice)),
            ),
          ).toBe("NOT_PENDING");
          return yield* Ref.get(counter);
        }),
      );
      expect(ran).toBe(1);
    }),
  );

  it.effect("refuses the requester's own approval, a repeat and an uncleared approver", () =>
    Effect.gen(function* () {
      const codes = yield* run(
        Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const held = yield* service.request(transfer).pipe(as(alice));
          const self = yield* failure(service.approve(held.id).pipe(as(alice)));
          yield* service.approve(held.id).pipe(as(bob));
          const repeat = yield* failure(service.approve(held.id).pipe(as(bob)));
          const uncleared = yield* failure(service.approve(held.id).pipe(as(carol)));
          const stored = yield* service.get(held.id);

          return { self, repeat, uncleared, approvals: stored.approvals.length };
        }),
      );
      expect(codes).toEqual({
        self: "SELF_APPROVAL",
        repeat: "ALREADY_APPROVED",
        uncleared: "AuthorizationDeniedError",
        approvals: 1,
      });
    }),
  );

  it.effect("holds even an approval-free policy to minimumApprovals", () =>
    Effect.gen(function* () {
      const open = Policy.permit({ id: "open", resource: Policy.isType("Account") });
      const code = yield* Effect.gen(function* () {
        const service = yield* DualAuthorizationService;
        const held = yield* service.request(transfer).pipe(as(alice));
        return yield* failure(service.execute(held.id, () => Effect.void).pipe(as(alice)));
      }).pipe(
        Effect.provide(
          DualAuthorizationService.layer().pipe(
            Layer.provideMerge(Authorizer.Authorizer.layer({ policies: [open] })),
            Layer.provideMerge(
              Layer.succeed(DualAuthorizationStore, memoryDualAuthorizationStore()),
            ),
            Layer.provideMerge(PlatformCrypto.layer),
          ),
        ),
      );
      expect(code).toBe("INSUFFICIENT_APPROVALS");
    }),
  );

  it.effect("ends a request on a rejection or the requester's cancellation", () =>
    Effect.gen(function* () {
      const outcome = yield* run(
        Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const rejected = yield* service.request(transfer).pipe(as(alice));
          const settled = yield* service.reject(rejected.id, "not today").pipe(as(bob));
          const afterReject = yield* failure(service.approve(rejected.id).pipe(as(dave)));

          const cancelled = yield* service.request(transfer).pipe(as(alice));
          const byOther = yield* failure(service.cancel(cancelled.id).pipe(as(bob)));
          const selfReject = yield* failure(service.reject(cancelled.id).pipe(as(alice)));
          const done = yield* service.cancel(cancelled.id).pipe(as(alice));
          const pending = yield* service.listPending;

          return {
            status: settled.status,
            reason: settled.reason,
            decidedBy: settled.decidedBy?.id,
            afterReject,
            byOther,
            selfReject,
            cancelled: done.status,
            pending: pending.length,
          };
        }),
      );
      expect(outcome).toEqual({
        status: "rejected",
        reason: "not today",
        decidedBy: "bob",
        afterReject: "NOT_PENDING",
        byOther: "NOT_REQUESTER",
        selfReject: "SELF_APPROVAL",
        cancelled: "cancelled",
        pending: 0,
      });
    }),
  );

  it.effect("refuses every step on an expired request", () =>
    Effect.gen(function* () {
      const codes = yield* Effect.gen(function* () {
        const service = yield* DualAuthorizationService;
        const held = yield* service.request(transfer).pipe(as(alice));
        yield* service.approve(held.id).pipe(as(bob));
        yield* service.approve(held.id).pipe(as(dave));
        yield* TestClock.adjust(60_001);

        return [
          yield* failure(service.execute(held.id, () => Effect.void).pipe(as(alice))),
          yield* failure(service.reject(held.id).pipe(as(bob))),
          yield* failure(service.get("missing")),
        ];
      }).pipe(Effect.provide(Layer.merge(services(), TestClock.layer())));
      expect(codes).toEqual(["EXPIRED", "EXPIRED", "NOT_FOUND"]);
    }),
  );

  it.effect("ignores approvals a call site claims in its own context", () =>
    Effect.gen(function* () {
      const allowed = yield* run(
        Effect.gen(function* () {
          const authorizer = yield* Authorizer.Authorizer;
          return yield* authorizer
            .check({
              action: "transfer",
              resource: vault.ref,
              context: { approvalCount: 5, requester: Entity.entityValue(alice.ref) },
            })
            .pipe(as(alice));
        }).pipe(Effect.provide(Authorizer.Authorizer.layer({ policies }))),
      );
      expect(allowed).toBe(false);
    }),
  );

  it.effect("drops reserved keys from a request's stored context", () =>
    Effect.gen(function* () {
      const context = yield* run(
        Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const held = yield* service
            .request({ ...transfer, context: { amount: 100, approvalCount: 9 } })
            .pipe(as(alice));

          return held.context;
        }),
      );
      expect(context).toEqual({ amount: 100 });
    }),
  );

  it.effect("records how each approver last proved who they are", () =>
    Effect.gen(function* () {
      const session: Types.Session = {
        id: "s-bob",
        userId: "bob",
        expiresAt: instant(10_000_000),
        createdAt: instant(0),
        lastActivityAt: instant(0),
        attributes: { authenticationMethods: ["passkey"], authenticatedAt: 42 },
      };
      const approval = yield* run(
        Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const held = yield* service.request(transfer).pipe(as(alice));
          const approved = yield* service
            .approve(held.id)
            .pipe(as(bob), Effect.provideService(CurrentSession, session));

          return approved.approvals[0];
        }),
      );
      expect(approval?.authenticationMethods).toEqual(["passkey"]);
      expect(approval?.authenticatedAt).toEqual(DateTime.makeUnsafe(42));
    }),
  );

  it.effect("lets an approval policy require the approver's own recent passkey", () =>
    Effect.gen(function* () {
      const passkeyOnly = Policy.permit({
        id: "approve-with-passkey",
        action: Policy.eq(Entity.ref("Action", "approve")),
        resource: Policy.isType("Account"),
        when: Condition.contains(
          Condition.attr("context", "authenticationMethods"),
          Condition.lit("passkey"),
        ),
      });
      const outcome = yield* Effect.gen(function* () {
        const service = yield* DualAuthorizationService;
        const held = yield* service.request(transfer).pipe(as(alice));
        const withPassword = yield* failure(
          service
            .approve(held.id)
            .pipe(
              as(bob),
              Authorizer.provideAuthentication(Option.some({ at: 0, methods: ["password"] })),
            ),
        );
        const approved = yield* service
          .approve(held.id)
          .pipe(
            as(dave),
            Authorizer.provideAuthentication(Option.some({ at: 0, methods: ["passkey"] })),
          );

        return { withPassword, methods: approved.approvals[0]?.authenticationMethods };
      }).pipe(
        Effect.provide(
          DualAuthorizationService.layer().pipe(
            Layer.provideMerge(Authorizer.Authorizer.layer({ policies: [passkeyOnly] })),
            Layer.provideMerge(
              Layer.succeed(DualAuthorizationStore, memoryDualAuthorizationStore()),
            ),
            Layer.provideMerge(PlatformCrypto.layer),
          ),
        ),
      );
      expect(outcome).toEqual({ withPassword: "AuthorizationDeniedError", methods: ["passkey"] });
    }),
  );

  it.effect("refuses an impersonation and a machine credential at every step", () =>
    Effect.gen(function* () {
      const impersonation: Types.Session = {
        id: "s-imp",
        userId: "bob",
        expiresAt: instant(10_000_000),
        createdAt: instant(0),
        lastActivityAt: instant(0),
        attributes: { impersonatedBy: "admin-1" },
      };
      const codes = yield* run(
        Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const held = yield* service.request(transfer).pipe(as(alice));

          return [
            yield* failure(
              service
                .approve(held.id)
                .pipe(as(bob), Effect.provideService(CurrentSession, impersonation)),
            ),
            yield* failure(
              service
                .approve(held.id)
                .pipe(as(bob), Effect.provideService(Authorizer.CurrentCredential, "machine")),
            ),
            yield* failure(
              service
                .request(transfer)
                .pipe(as(bob), Effect.provideService(Authorizer.CurrentCredential, "machine")),
            ),
          ];
        }),
      );
      expect(codes).toEqual([
        "IMPERSONATION_FORBIDDEN",
        "INTERACTIVE_SESSION_REQUIRED",
        "INTERACTIVE_SESSION_REQUIRED",
      ]);
    }),
  );

  it.effect("reports every step, refusals included", () =>
    Effect.gen(function* () {
      const steps = yield* Effect.gen(function* () {
        const events = yield* Ref.make<ReadonlyArray<DualAuthorizationEvent>>([]);
        yield* Effect.gen(function* () {
          const service = yield* DualAuthorizationService;
          const held = yield* service.request(transfer).pipe(as(alice));
          yield* Effect.exit(service.approve(held.id).pipe(as(alice)));
          yield* service.approve(held.id).pipe(as(bob));
          yield* service.approve(held.id).pipe(as(dave));
          yield* service.execute(held.id, () => Effect.void).pipe(as(alice));
        }).pipe(Effect.provide(services(events)));

        return (yield* Ref.get(events)).map((event) =>
          [event.step, event.principal.id, event.reason ?? ""].join(":"),
        );
      });
      expect(steps).toEqual([
        "requested:alice:",
        "refused:alice:SELF_APPROVAL",
        "approved:bob:",
        "approved:dave:",
        "executed:alice:",
      ]);
    }),
  );

  it("refuses a configuration it cannot honour", () => {
    expectFailTag(buildWith({ minimumApprovals: 0 }), "DualAuthorizationConfigError");
    expectFailTag(
      buildWith({ expiresIn: Number.POSITIVE_INFINITY }),
      "DualAuthorizationConfigError",
    );
    expect(Exit.isSuccess(buildWith({ minimumApprovals: 2 }))).toBe(true);
  });
});
