/**
 * The zero-IO guards, ported from the applications' guard suite
 * (gardeneria `packages/database/tests/guards.test.ts`, website's equivalent):
 * `requireRoleAtLeast` and the named gates built on it, `requireUser`,
 * `requireOwnerOrRole`, the read-path predicates, and the capability hooks
 * (gardeneria `apps/api/src/document.ts`'s `roleCapabilities` /
 * `ownedCapabilities`).
 *
 * Every rung is driven through every gate. The library-side additions: the
 * gates run with no `EntityResolver` (or `Authorizer`) in context, and a gate,
 * its predicate, and an `Authorizer` handed the kit's own policies agree on
 * every viewer.
 */
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { expectFailTag } from "./testing/ResultAssertions.ts";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Authorizer from "./Authorizer.ts";
import * as Entity from "./Entity.ts";
import * as Guard from "./Guard.ts";
import * as Ladder from "./Ladder.ts";
import * as Policy from "./Policy.ts";
import * as System from "./System.ts";
import * as SessionContext from "./SessionContext.ts";
import type * as Types from "./Types.ts";

const encodeJson = Schema.encodeUnknownSync(Schema.fromJsonString(Schema.Unknown));

interface AppUser {
  readonly id: string;
  readonly role: string;
  readonly email: string;
}

class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
  "@test/CurrentViewer",
) {}

const Roles = Ladder.make(["user", "contributor", "moderator", "admin"]);
const Axes = Roles.axes({
  corpusWrite: "contributor",
  moderate: "moderator",
  viewPrivate: "moderator",
  viewDeleted: "moderator",
});
const guards = Guard.make({ ladder: Roles, viewer: CurrentViewer });

// The applications' named gates, bound once.
const requireContributor = guards.requireRoleAtLeast(Axes.corpusWrite);
const requireModerator = guards.requireRoleAtLeast(Axes.moderate);
const requireAdmin = guards.requireRoleAtLeast("admin");

const user = (role: string, id = `u-${role}`): AppUser => ({ id, role, email: `${id}@b.test` });
const admin = user("admin");
const moderator = user("moderator");
const contributor = user("contributor");
const member = user("user", "u-member");
const otherMember = user("user", "u-other");

/** The signed-out viewer. */
const anonymous = Option.none<AppUser>();

/** A viewer as the gates' pure deciders take it. */
const viewing = (viewer: AppUser | Option.Option<AppUser>): Option.Option<AppUser> =>
  Option.isOption(viewer) ? viewer : Option.some(viewer);

const as = (viewer: AppUser | Option.Option<AppUser>) =>
  SessionContext.viewerLayer(CurrentViewer, viewer);

const run = <A>(
  effect: Effect.Effect<A, never, CurrentViewer>,
  viewer: AppUser | Option.Option<AppUser>,
): A => Effect.runSync(effect.pipe(Effect.provide(as(viewer))));

const runGate = <A, E>(
  gate: Effect.Effect<A, E, CurrentViewer>,
  viewer: AppUser | Option.Option<AppUser>,
) => Effect.runSyncExit(gate.pipe(Effect.provide(as(viewer))));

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

describe("requireRoleAtLeast", () => {
  it("admits every rung at or above the minimum and refuses the rest", () => {
    Array.forEach(Roles.rungs, (min, minIndex) => {
      Array.forEach(Roles.rungs, (held, heldIndex) => {
        const exit = runGate(guards.requireRoleAtLeast(min), user(held));
        // At or above the minimum succeeds; below it fails with `Forbidden`.
        const admitted = heldIndex >= minIndex;
        expect(
          admitted ? Exit.isSuccess(exit) : tagOf(exit),
          admitted ? `${held} ≥ ${min}` : `${held} < ${min}`,
        ).toBe(admitted ? true : "Forbidden");
      });
    });
  });

  it("yields the viewer itself — the application's own type — on success", () => {
    const exit = runGate(guards.requireRoleAtLeast("contributor"), moderator);
    expect(Exit.isSuccess(exit) && exit.value).toBe(moderator);
  });

  it("fails Unauthorized (not Forbidden) for an anonymous request, at every rung", () => {
    Array.forEach(Roles.rungs, (min) => {
      expect(tagOf(runGate(guards.requireRoleAtLeast(min), anonymous))).toBe("Unauthorized");
    });
  });

  it("refuses a role string that is not on the ladder even at the lowest rung", () => {
    expect(tagOf(runGate(guards.requireRoleAtLeast("user"), user("not-a-rung")))).toBe("Forbidden");
  });
});

describe("the named gates", () => {
  const cases = [
    ["requireContributor", requireContributor, ["contributor", "moderator", "admin"]],
    ["requireModerator", requireModerator, ["moderator", "admin"]],
    ["requireAdmin", requireAdmin, ["admin"]],
  ] as const;

  Array.forEach(cases, ([name, gate, admitted]) => {
    it(`${name} admits exactly ${admitted.join(" / ")}`, () => {
      Array.forEach(Roles.rungs, (held) => {
        expect(Exit.isSuccess(runGate(gate, user(held))), `${name} for ${held}`).toBe(
          admitted.some((rung) => rung === held),
        );
      });
      expect(tagOf(runGate(gate, anonymous))).toBe("Unauthorized");
      expect(tagOf(runGate(gate, user("superadmin")))).toBe("Forbidden");
    });
  });
});

describe("requireUser", () => {
  it("returns the viewer for every rung — no ladder comparison", () => {
    Array.forEach(Roles.rungs, (role) => {
      const viewer = user(role);
      const exit = runGate(guards.requireUser, viewer);
      expect(Exit.isSuccess(exit) && exit.value).toBe(viewer);
    });
  });

  it("admits a signed-in viewer whose role is off the ladder: signed in is not a rung", () => {
    expect(Exit.isSuccess(runGate(guards.requireUser, user("")))).toBe(true);
  });

  it("fails Unauthorized when no viewer is on the request", () => {
    expect(tagOf(runGate(guards.requireUser, anonymous))).toBe("Unauthorized");
  });
});

describe("requireOwnerOrRole (the owned-material write gate)", () => {
  const gate = guards.requireOwnerOrRole(member.id, Axes.moderate);

  it("admits the owner whatever their rung", () => {
    const exit = runGate(gate, member);
    expect(Exit.isSuccess(exit) && exit.value).toBe(member);
    // …even an owner whose role has fallen off the ladder.
    expect(Exit.isSuccess(runGate(gate, { ...member, role: "retired-rung" }))).toBe(true);
  });

  it("admits the named rung and above acting on someone else's row", () => {
    expect(Exit.isSuccess(runGate(gate, moderator))).toBe(true);
    expect(Exit.isSuccess(runGate(gate, admin))).toBe(true);
  });

  it("refuses another member below the rung — Forbidden, not NotFound", () => {
    expect(tagOf(runGate(gate, otherMember))).toBe("Forbidden");
    expect(tagOf(runGate(gate, contributor))).toBe("Forbidden");
  });

  it("fails Unauthorized for an anonymous request", () => {
    expect(tagOf(runGate(gate, anonymous))).toBe("Unauthorized");
  });
});

describe("the read-path predicates", () => {
  it("hasRoleAtLeast answers each axis, and false for anonymous (never fails)", () => {
    // canViewDeletedE / canViewPrivateE in the applications: moderator and above.
    Array.forEach([Axes.viewDeleted, Axes.viewPrivate], (axis) => {
      expect(run(guards.hasRoleAtLeast(axis), admin)).toBe(true);
      expect(run(guards.hasRoleAtLeast(axis), moderator)).toBe(true);
      expect(run(guards.hasRoleAtLeast(axis), contributor)).toBe(false);
      expect(run(guards.hasRoleAtLeast(axis), member)).toBe(false);
      expect(run(guards.hasRoleAtLeast(axis), anonymous)).toBe(false);
    });
  });

  it("isAdminViewer asks for the admin rung literally — no lower rung satisfies it", () => {
    const isAdminViewer = guards.hasRoleAtLeast("admin");
    expect(run(isAdminViewer, admin)).toBe(true);
    Array.forEach([moderator, contributor, member, anonymous], (viewer) => {
      expect(run(isAdminViewer, viewer)).toBe(false);
    });
  });

  it("isOwnerOrRole mirrors requireOwnerOrRole without failing", () => {
    const predicate = guards.isOwnerOrRole(member.id, Axes.moderate);
    expect(run(predicate, member)).toBe(true);
    expect(run(predicate, moderator)).toBe(true);
    expect(run(predicate, otherMember)).toBe(false);
    expect(run(predicate, anonymous)).toBe(false);
  });

  it("isSignedIn and viewer read the viewer, anonymous as a value", () => {
    expect(run(guards.isSignedIn, member)).toBe(true);
    expect(run(guards.isSignedIn, anonymous)).toBe(false);
    expect(run(guards.viewer, member)).toEqual(Option.some(member));
    expect(run(guards.viewer, anonymous)).toEqual(Option.none());
  });
});

const decideWithAuthorizer = (
  viewer: AppUser,
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  resource: Entity.Entity,
) =>
  Effect.runSync(
    Effect.gen(function* () {
      const authorizer = yield* Authorizer.Authorizer;
      return yield* authorizer.check({ action: "write", resource: resource.ref });
    }).pipe(
      Authorizer.CurrentPrincipal.provide(Entity.ref("User", viewer.id)),
      Effect.provide(Authorizer.Authorizer.layer({ policies })),
      Effect.provideService(
        Authorizer.EntityResolver,
        Authorizer.memoryEntityResolver([
          Entity.entity(Entity.ref("User", viewer.id), { attributes: { role: viewer.role } }),
          resource,
        ]),
      ),
    ),
  );

describe("guards and the policy kernel", () => {
  const viewers = [admin, moderator, contributor, member, user("superadmin"), anonymous];

  it("run with no EntityResolver, Authorizer or PolicyStore in context", () => {
    // The gate's only requirement is the viewer service: the type says so,
    // and running it with nothing else provided proves it.
    const exit = Effect.runSyncExit(
      Effect.provide(requireContributor, SessionContext.viewerLayer(CurrentViewer, contributor)),
    );
    expect(Exit.isSuccess(exit)).toBe(true);
  });

  it("each gate and its predicate agree on every viewer and every axis", () => {
    Array.forEach(Record.values(Axes), (axis) => {
      Array.forEach(viewers, (viewer) => {
        const gateAdmits = Exit.isSuccess(runGate(guards.requireRoleAtLeast(axis), viewer));
        expect(run(guards.hasRoleAtLeast(axis), viewer)).toBe(gateAdmits);
        expect(guards.decideRole(viewing(viewer), axis)).toBe(gateAdmits);
      });
      Array.forEach(viewers, (viewer) => {
        const gateAdmits = Exit.isSuccess(
          runGate(guards.requireOwnerOrRole(member.id, axis), viewer),
        );
        expect(run(guards.isOwnerOrRole(member.id, axis), viewer)).toBe(gateAdmits);
      });
    });
  });

  it("an Authorizer handed the kit's own policies decides exactly as the gates do", () => {
    const doc = Entity.entity(Entity.ref("Owned", "doc-1"), {
      attributes: { owner: Entity.entityValue(Entity.ref("User", member.id)) },
    });
    Array.forEach(Record.values(Axes), (axis) => {
      Array.forEach(viewers, (viewer) => {
        if (Option.isOption(viewer)) return;
        expect(decideWithAuthorizer(viewer, guards.policies.roleAtLeast(axis), doc)).toBe(
          guards.decideRole(Option.some(viewer), axis),
        );
        expect(decideWithAuthorizer(viewer, guards.policies.ownerOrRole(axis), doc)).toBe(
          guards.decideOwnerOrRole(Option.some(viewer), Option.some(member.id), axis),
        );
      });
    });
  });
});

describe("the capability hooks", () => {
  it("roleCapabilities advertises exactly what the rung gate admits", () => {
    const hook = guards.roleCapabilities(Axes.corpusWrite);
    expect(hook(Option.some(contributor))).toEqual({ canEdit: true, canDelete: true });
    expect(hook(Option.some(member))).toEqual({ canEdit: false, canDelete: false });
    expect(hook(anonymous)).toEqual({ canEdit: false, canDelete: false });
  });

  it("roleCapabilities follows its axis: a family gated above corpus-write says so", () => {
    // `pages` gates on moderate; inheriting the corpus-write
    // default advertised canEdit to a contributor the operation refused.
    expect(guards.roleCapabilities(Axes.moderate)(Option.some(contributor)).canEdit).toBe(false);
    expectFailTag(runGate(requireModerator, contributor), "Forbidden");
  });

  it("ownedCapabilities is requireOwnerOrRole restated as meta", () => {
    const hook = guards.ownedCapabilities(Axes.moderate, (resource: { readonly owner?: string }) =>
      Option.fromUndefinedOr(resource.owner),
    );
    const mine = { owner: member.id };
    expect(hook(mine, Option.some(member))).toEqual({ canEdit: true, canDelete: true });
    expect(hook(mine, Option.some(moderator))).toEqual({ canEdit: true, canDelete: true });
    expect(hook(mine, Option.some(otherMember))).toEqual({ canEdit: false, canDelete: false });
    expect(hook(mine, anonymous)).toEqual({ canEdit: false, canDelete: false });
    // No owner on the representation: nothing for a stranger, still the rung.
    expect(hook({}, Option.some(otherMember))).toEqual({ canEdit: false, canDelete: false });
    expect(hook({}, Option.some(moderator))).toEqual({ canEdit: true, canDelete: true });
  });
});

const libraryUser = (attributes: Types.User["attributes"]): Types.SessionWithUser => ({
  session: {
    id: "s1",
    userId: "u1",
    expiresAt: DateTime.makeUnsafe(0),
    createdAt: DateTime.makeUnsafe(0),
    lastActivityAt: DateTime.makeUnsafe(0),
    attributes: {},
  },
  user: {
    id: "u1",
    createdAt: DateTime.makeUnsafe(0),
    updatedAt: DateTime.makeUnsafe(0),
    attributes,
  },
});

describe("the viewer seam (SessionContext)", () => {
  class LibraryViewer extends Context.Service<
    LibraryViewer,
    Option.Option<SessionContext.UserWithRole>
  >()("@test/LibraryViewer") {}
  const libraryGuards = Guard.make({ ladder: Roles, viewer: LibraryViewer });

  const fromSession = (resolved: Types.SessionWithUser | Option.Option<Types.SessionWithUser>) =>
    SessionContext.viewerFromSession(LibraryViewer, SessionContext.withRole()).pipe(
      Layer.provide(SessionContext.layer(resolved)),
    );

  it("lifts the rung out of the library user's attributes", () => {
    const exit = Effect.runSyncExit(
      libraryGuards
        .requireRoleAtLeast(Axes.moderate)
        .pipe(Effect.provide(fromSession(libraryUser({ role: "moderator" })))),
    );
    expect(Exit.isSuccess(exit) && exit.value.role).toBe("moderator");
  });

  it("a user with no role attribute is signed in but holds no rung", () => {
    const layer = fromSession(libraryUser({}));
    expect(
      Exit.isSuccess(Effect.runSyncExit(Effect.provide(libraryGuards.requireUser, layer))),
    ).toBe(true);
    expect(
      tagOf(Effect.runSyncExit(Effect.provide(libraryGuards.requireRoleAtLeast("user"), layer))),
    ).toBe("Forbidden");
  });

  it("an anonymous session is an anonymous viewer", () => {
    expect(
      tagOf(
        Effect.runSyncExit(Effect.provide(libraryGuards.requireUser, fromSession(Option.none()))),
      ),
    ).toBe("Unauthorized");
  });

  it("viewerLayer accepts the app's user or an Option of one", () => {
    Array.forEach([member, Option.some(member)], (given) => {
      const layer = SessionContext.viewerLayer(CurrentViewer, given);
      expect(Effect.runSync(Effect.provide(guards.viewer, layer))).toEqual(Option.some(member));
    });
    const layer = SessionContext.viewerLayer(CurrentViewer, anonymous);
    expect(Effect.runSync(Effect.provide(guards.viewer, layer))).toEqual(Option.none());
  });
});

describe("the errors", () => {
  it.effect(
    "are the HTTP tier's own classes, so a guard failure encodes at the edge untranslated",
    () =>
      Effect.gen(function* () {
        const Http = yield* Effect.promise(() => import("./http/HttpApiSchema.ts"));
        expect(Http.Unauthorized).toBe(Guard.Unauthorized);
        expect(Http.Forbidden).toBe(Guard.Forbidden);
      }),
  );
});

describe("requireSystem", () => {
  const page = Entity.ref("Page", "p-1");
  const policies = [
    System.grant("translation-pipeline", {
      id: "translation-pipeline:write-pages",
      action: "page:write",
      resource: Policy.isType("Page"),
    }),
    // An unscoped permit never reaches a system principal.
    Policy.permit({ id: "everyone:read", action: Policy.eq(Entity.ref("Action", "page:read")) }),
  ];
  const authorizer = Authorizer.Authorizer.layer({ policies });
  const gate = (action: string) => Guard.requireSystem({ action, resource: page });

  const runAuthorized = <A, E>(effect: Effect.Effect<A, E, Authorizer.Authorizer>) =>
    Effect.exit(effect.pipe(Effect.provide(authorizer)));

  it.effect("admits a granted system principal and yields its ref", () =>
    Effect.gen(function* () {
      const exit = yield* runAuthorized(
        gate("page:write").pipe(System.provide("translation-pipeline")),
      );
      expect(exit).toEqual(Exit.succeed(System.ref("translation-pipeline")));
    }),
  );

  it.effect("refuses a system principal no policy grants the action with Forbidden", () =>
    Effect.gen(function* () {
      expect(
        tagOf(yield* runAuthorized(gate("page:write").pipe(System.provide("billing-cron")))),
      ).toBe("Forbidden");
      expect(
        tagOf(yield* runAuthorized(gate("page:read").pipe(System.provide("translation-pipeline")))),
      ).toBe("Forbidden");
    }),
  );

  it.effect("refuses a missing principal, and a user principal, with Unauthorized", () =>
    Effect.gen(function* () {
      expect(tagOf(yield* runAuthorized(gate("page:write")))).toBe("Unauthorized");
      expect(
        tagOf(
          yield* runAuthorized(
            gate("page:read").pipe(Authorizer.CurrentPrincipal.provide(Entity.ref("User", "u-1"))),
          ),
        ),
      ).toBe("Unauthorized");
    }),
  );

  it.effect("logs the decision with the system principal's name", () =>
    Effect.gen(function* () {
      const records: Array<string> = [];
      const collector = Logger.make((options) => void records.push(encodeJson(options.message)));
      yield* gate("page:write").pipe(
        System.provide("translation-pipeline"),
        Effect.provide(Layer.merge(authorizer, Logger.layer([collector]))),
      );
      expect(records.some((record) => record.includes("authorization.decision"))).toBe(true);
      expect(records.some((record) => record.includes("translation-pipeline"))).toBe(true);
    }),
  );
});
