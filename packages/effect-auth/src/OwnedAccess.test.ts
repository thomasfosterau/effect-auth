/**
 * Owned-material read access, ported from the applications'
 * guard suite (gardeneria `packages/database/tests/guards.test.ts`:
 * `canViewOwnedE`, `ownedReadScopeE`, the `IsFollower` seam and
 * `isFollowerNever`) with the draft axis.
 *
 * The list-filter half — that the rendered `WHERE` agrees with `canView` on
 * every row — is pinned against a real Postgres in
 * `@thomasfosterau/effect-auth-drizzle`'s `OwnedListFilter.test.ts`.
 */
import { describe, expect, it } from "vite-plus/test";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Authorizer from "./Authorizer.ts";
import * as Entity from "./Entity.ts";
import * as Guard from "./Guard.ts";
import * as Ladder from "./Ladder.ts";
import * as OwnedAccess from "./OwnedAccess.ts";
import * as Policy from "./Policy.ts";
import * as ReferenceAccess from "./ReferenceAccess.ts";
import * as SessionContext from "./SessionContext.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";

interface AppUser {
  readonly id: string;
  readonly role: string;
}
class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
  "@test/OwnedAccess/CurrentViewer",
) {}

const Roles = Ladder.make(["user", "contributor", "moderator", "admin"]);
const Axes = Roles.axes({ viewPrivate: "moderator" });
const guards = Guard.make({ ladder: Roles, viewer: CurrentViewer });
const owned = OwnedAccess.make({ guards, viewPrivate: Axes.viewPrivate });

const admin: AppUser = { id: "u-admin", role: "admin" };
const moderator: AppUser = { id: "u-moderator", role: "moderator" };
const contributor: AppUser = { id: "u-contributor", role: "contributor" };
const member: AppUser = { id: "u-member", role: "user" };
const otherMember: AppUser = { id: "u-other", role: "user" };
/** The signed-out viewer. */
const anonymous = Option.none<AppUser>();

/** `otherMember` follows `member`, and nobody else follows anybody. */
const follows = Layer.succeed(OwnedAccess.IsFollower, {
  isFollower: (followerId, ownerId) =>
    Effect.succeed(followerId === otherMember.id && ownerId === member.id),
  following: (followerId) => OwnedAccess.subquery(`following(${followerId})`),
});
const everyoneFollows = Layer.succeed(OwnedAccess.IsFollower, {
  isFollower: () => Effect.succeed(true),
  following: () => OwnedAccess.subquery("everyone"),
});

const canView = (
  row: OwnedAccess.OwnedRow,
  viewer: AppUser | Option.Option<AppUser>,
  follower?: Layer.Layer<OwnedAccess.IsFollower>,
): boolean => {
  const withViewer = owned
    .canView(row)
    .pipe(Effect.provide(SessionContext.viewerLayer(CurrentViewer, viewer)));
  return Effect.runSync(follower === undefined ? withViewer : Effect.provide(withViewer, follower));
};

const row = (visibility: OwnedAccess.Visibility, draft?: boolean): OwnedAccess.OwnedRow => ({
  ownerId: Option.some(member.id),
  visibility,
  ...definedKeys({ draft }),
});

describe("canView (the owned-material read predicate)", () => {
  it("public: everyone, anonymous included", () => {
    expect(canView(row("public"), anonymous)).toBe(true);
    expect(canView(row("public"), otherMember)).toBe(true);
  });

  it("private: the owner and the viewPrivate axis, nobody else", () => {
    expect(canView(row("private"), member)).toBe(true);
    expect(canView(row("private"), moderator)).toBe(true);
    expect(canView(row("private"), admin)).toBe(true);
    expect(canView(row("private"), otherMember)).toBe(false);
    expect(canView(row("private"), contributor)).toBe(false);
    expect(canView(row("private"), anonymous)).toBe(false);
  });

  it("followers: the owner, the viewPrivate axis, and the owner's followers via the seam", () => {
    expect(canView(row("followers"), member)).toBe(true);
    expect(canView(row("followers"), moderator)).toBe(true);
    expect(canView(row("followers"), otherMember, follows)).toBe(true);
    expect(canView(row("followers"), contributor, follows)).toBe(false);
    expect(canView(row("followers"), anonymous, follows)).toBe(false);
  });

  it("followers: fails closed when no IsFollower layer is provided at all", () => {
    expect(canView(row("followers"), otherMember)).toBe(false);
  });

  it("followers: isFollowerNever is the same fail-closed answer, made explicit", () => {
    expect(canView(row("followers"), otherMember, OwnedAccess.isFollowerNever)).toBe(false);
  });

  it("private never consults the follower seam", () => {
    expect(canView(row("private"), otherMember, everyoneFollows)).toBe(false);
  });

  it("a draft is hidden from everyone but the owner and the viewPrivate axis, whatever its visibility", () => {
    Array.forEach(["public", "followers", "private"] as const, (visibility) => {
      expect(canView(row(visibility, true), member), `owner, ${visibility}`).toBe(true);
      expect(canView(row(visibility, true), moderator), `moderator, ${visibility}`).toBe(true);
      expect(canView(row(visibility, true), otherMember, everyoneFollows)).toBe(false);
      expect(canView(row(visibility, true), anonymous)).toBe(false);
    });
  });

  it("draft: false reads exactly as an omitted draft axis", () => {
    Array.forEach(["public", "followers", "private"] as const, (visibility) => {
      Array.forEach([member, otherMember, moderator, anonymous], (viewer) => {
        expect(canView(row(visibility, false), viewer, follows)).toBe(
          canView(row(visibility), viewer, follows),
        );
      });
    });
  });

  it("an owner whose id matches the anonymous sentinel is still not anonymous's row", () => {
    const sentinel = { ownerId: Option.some("anonymous"), visibility: "private" as const };
    expect(canView(sentinel, anonymous)).toBe(false);
  });
});

/** A follower seam whose store is down. */
const followsDown = Layer.succeed(OwnedAccess.IsFollower, {
  isFollower: () =>
    Effect.fail(new OwnedAccess.RelationLookupError({ relation: "follower", cause: "down" })),
  following: () => OwnedAccess.subquery("down"),
});

const canViewExit = (
  target: OwnedAccess.OwnedRow,
  viewer: AppUser,
  follower: Layer.Layer<OwnedAccess.IsFollower>,
) =>
  Effect.runSyncExit(
    owned
      .canView(target)
      .pipe(
        Effect.provide(Layer.merge(SessionContext.viewerLayer(CurrentViewer, viewer), follower)),
      ),
  );

describe("canView when a provided seam fails", () => {
  it("fails with RelationLookupError rather than reading the failure as a missing row", () => {
    const exit = canViewExit(row("followers"), otherMember, followsDown);
    expectFailTag(exit, "RelationLookupError");
    expect(Exit.findErrorOption(exit).pipe(Option.map((error) => error._tag))).toEqual(
      Option.some("RelationLookupError"),
    );
  });

  it("never asks the seam when the answer is already decided", () => {
    expect(Exit.isSuccess(canViewExit(row("public"), otherMember, followsDown))).toBe(true);
    expect(Exit.isSuccess(canViewExit(row("private"), member, followsDown))).toBe(true);
  });

  it("fails the same way for a reference row", () => {
    const reference = ReferenceAccess.make({ guards, viewPrivate: Axes.viewPrivate });
    const exit = Effect.runSyncExit(
      reference
        .canView({ visibility: "followers", followersOf: member.id })
        .pipe(
          Effect.provide(
            Layer.merge(SessionContext.viewerLayer(CurrentViewer, otherMember), followsDown),
          ),
        ),
    );
    expect(Exit.findErrorOption(exit).pipe(Option.map((error) => error._tag))).toEqual(
      Option.some("RelationLookupError"),
    );
  });

  it("isFollowerOrNobody reads the failure as false, by explicit choice", () => {
    expect(
      canView(row("followers"), otherMember, OwnedAccess.isFollowerOrNobody(followsDown)),
    ).toBe(false);
    expect(canView(row("followers"), otherMember, OwnedAccess.isFollowerOrNobody(follows))).toBe(
      true,
    );
  });
});

const scope = (
  viewer: AppUser | Option.Option<AppUser>,
  follower?: Layer.Layer<OwnedAccess.IsFollower>,
) => {
  const withViewer = owned.readScope.pipe(
    Effect.provide(SessionContext.viewerLayer(CurrentViewer, viewer)),
  );
  return Effect.runSync(follower === undefined ? withViewer : Effect.provide(withViewer, follower));
};

describe("readScope (the owned-material list scope)", () => {
  it("anonymous is public", () => {
    expect(scope(anonymous)).toEqual({ kind: "public" });
  });

  it("the viewPrivate axis and above is all", () => {
    expect(scope(moderator)).toEqual({ kind: "all" });
    expect(scope(admin)).toEqual({ kind: "all" });
  });

  it("a member below the axis carries their id and their follow set", () => {
    expect(scope(contributor, follows)).toEqual({
      kind: "member",
      userId: contributor.id,
      following: OwnedAccess.subquery(`following(${contributor.id})`),
      groups: OwnedAccess.nobody,
    });
  });

  it("the follow set fails closed to nobody when the seam is absent", () => {
    expect(scope(member)).toEqual({
      kind: "member",
      userId: member.id,
      following: OwnedAccess.nobody,
      groups: OwnedAccess.nobody,
    });
    expect(scope(member, OwnedAccess.isFollowerNever)).toEqual({
      kind: "member",
      userId: member.id,
      following: OwnedAccess.nobody,
      groups: OwnedAccess.nobody,
    });
  });
});

describe("the policies canView decides", () => {
  it("are plain declarative policies with stable ids", () => {
    expect(owned.policies.map((policy) => policy.id)).toEqual([
      "owned:public",
      "owned:owner",
      "owned:view-private",
      "owned:follower",
      "owned:group",
    ]);
    Array.forEach(owned.policies, (policy) => {
      expect(policy._tag).toBe("DeclarativePolicy");
    });
  });

  it('are read policies: every permit is scoped to Action::"read"', () => {
    Array.forEach(owned.policies, (policy) => {
      expect(policy.action, policy.id).toEqual(Policy.eq(Entity.ref("Action", "read")));
    });
  });
});

/** `owned.policies` alone, as an application's Authorizer would hold them. */
/** An owned row owned by `member`, as the resolver sees it. */
const ownedByMember = (id: string, visibility: OwnedAccess.Visibility, draft = false) =>
  Entity.entity(Entity.ref("Owned", id), {
    attributes: {
      owner: Entity.entityValue(Entity.ref("User", member.id)),
      visibility,
      draft,
      unapproved: false,
    },
  });

const memberEntity = Entity.entity(Entity.ref("User", member.id), {
  attributes: { role: member.role },
});

/** The decision's principal and the entities it reads, for `viewer` on `resource`. */
const decisionInputs = (resource: Entity.Entity, viewer: Option.Option<AppUser>) => {
  const principal = Option.match(viewer, {
    onNone: () => Entity.ref("Anonymous", "anonymous"),
    onSome: (user) => Entity.ref("User", user.id),
  });
  return {
    principal,
    resolved: [
      resource,
      memberEntity,
      ...Array.fromOption(
        Option.map(viewer, (user) => Entity.entity(principal, { attributes: { role: user.role } })),
      ),
    ],
  };
};

const authorize = (
  principal: Entity.EntityRef,
  action: string,
  resource: Entity.EntityRef,
  resolved: ReadonlyArray<Entity.Entity>,
  viewerFollows: boolean,
): Promise<boolean> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const authorizer = yield* Authorizer.Authorizer;
      return yield* authorizer.check({ action, resource, context: { follows: viewerFollows } });
    }).pipe(
      Authorizer.CurrentPrincipal.provide(principal),
      Effect.provide(Authorizer.Authorizer.layer({ policies: owned.policies })),
      Effect.provideService(Authorizer.EntityResolver, Authorizer.memoryEntityResolver(resolved)),
    ),
  );

describe("handed to an Authorizer, the policies decide reads and nothing else", () => {
  const moderatorEntity = Entity.entity(Entity.ref("User", moderator.id), {
    attributes: { role: moderator.role },
  });
  const otherMemberEntity = Entity.entity(Entity.ref("User", otherMember.id), {
    attributes: { role: otherMember.role },
  });

  it("a user's update and delete on a public row are denied, owner included", async () => {
    const publicRow = ownedByMember("public-row", "public");
    const resolved = [publicRow, memberEntity, otherMemberEntity];
    await Array.reduce(
      [memberEntity, otherMemberEntity],
      Promise.resolve(),
      async (previous, principal) => {
        await previous;
        expect(
          await authorize(principal.ref, "read", publicRow.ref, resolved, false),
          `${principal.ref.id} reads`,
        ).toBe(true);
        await Array.reduce(
          ["update", "delete"],
          Promise.resolve(),
          async (previousAction, action) => {
            await previousAction;
            expect(
              await authorize(principal.ref, action, publicRow.ref, resolved, false),
              `${principal.ref.id} ${action}`,
            ).toBe(false);
          },
        );
      },
    );
  });

  it("the viewPrivate axis reads a private row and still cannot update or delete it", async () => {
    const privateRow = ownedByMember("private-row", "private");
    const resolved = [privateRow, memberEntity, moderatorEntity];
    await Array.reduce(["update", "delete"], Promise.resolve(), async (previous, action) => {
      await previous;
      expect(await authorize(moderatorEntity.ref, action, privateRow.ref, resolved, false)).toBe(
        false,
      );
      expect(await authorize(memberEntity.ref, action, privateRow.ref, resolved, false)).toBe(
        false,
      );
    });
    expect(await authorize(moderatorEntity.ref, "read", privateRow.ref, resolved, false)).toBe(
      true,
    );
    expect(await authorize(memberEntity.ref, "read", privateRow.ref, resolved, false)).toBe(true);
  });

  it("no viewer can update or delete any row, whatever its visibility or draft state", async () => {
    const viewers: ReadonlyArray<Option.Option<AppUser>> = Array.map(
      [member, otherMember, contributor, moderator],
      Option.some,
    ).concat(anonymous);
    // Every (visibility, draft, viewer) row, each under both follower answers
    // (so every follower path is exercised too) and both write actions.
    const cases = Array.flatMap(["public", "followers", "private"] as const, (visibility) =>
      Array.flatMap([false, true], (draft) =>
        Array.flatMap(viewers, (viewer) =>
          Array.flatMap([false, true], (viewerFollows) =>
            Array.map(["update", "delete"], (action) => ({
              visibility,
              draft,
              viewer,
              follows: viewerFollows,
              action,
            })),
          ),
        ),
      ),
    );
    await Array.reduce(
      cases,
      Promise.resolve(),
      async (previous, { visibility, draft, viewer, follows: viewerFollows, action }) => {
        await previous;
        const resource = ownedByMember(`write-${visibility}-${draft}`, visibility, draft);
        const { principal, resolved } = decisionInputs(resource, viewer);
        expect(
          await authorize(principal, action, resource.ref, resolved, viewerFollows),
          `${principal.id} ${action}, ${visibility}, draft=${draft}, follows=${viewerFollows}`,
        ).toBe(false);
      },
    );
  });

  it("read decisions agree with canView, row for row, for every viewer", async () => {
    const viewers: ReadonlyArray<Option.Option<AppUser>> = Array.map(
      [member, otherMember, contributor, moderator],
      Option.some,
    ).concat(anonymous);
    const cases = Array.flatMap(["public", "followers", "private"] as const, (visibility) =>
      Array.flatMap([false, true], (draft) =>
        Array.map(viewers, (viewer) => ({ visibility, draft, viewer })),
      ),
    );
    await Array.reduce(
      cases,
      Promise.resolve(),
      async (previous, { visibility, draft, viewer }) => {
        await previous;
        const resource = ownedByMember(`row-${visibility}-${draft}`, visibility, draft);
        const { principal, resolved } = decisionInputs(resource, viewer);
        const followsOwner = Option.exists(viewer, (user) => user.id === otherMember.id);
        expect(
          await authorize(principal, "read", resource.ref, resolved, followsOwner),
          `${principal.id}, ${visibility}, draft=${draft}`,
        ).toBe(canView(row(visibility, draft), viewer, follows));
      },
    );
  });
});
