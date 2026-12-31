/**
 * Read access to owned material: the `visibility` axis (`public | followers |
 * group | private`), the `draft` and `unapproved` axes that only narrow it, the
 * follower and member seams, the per-row {@link OwnedAccess.canView} and the
 * per-request {@link OwnedAccess.readScope}. Answer a `false` as not found,
 * never `Forbidden`.
 *
 * @module owned-access
 */
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import type { ServeableAxis } from "./Cacheability.ts";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import type * as Guard from "./Guard.ts";
import type * as Ladder from "./Ladder.ts";
import * as Policy from "./Policy.ts";
import type * as ReadScope from "./ReadScope.ts";
import { definedKeys } from "./DefinedKeys.ts";

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

/**
 * The four visibility states of owned (and reference) material.
 *
 * @since 0.1.0
 * @category models
 */
export type Visibility = "public" | "followers" | "group" | "private";

/**
 * The facts a read of one owned row is decided from.
 *
 * @since 0.1.0
 * @category models
 */
export interface OwnedRow {
  /**
   * The owner's id; `None` when the row has no owner (see the module docs):
   * no viewer is its owner, and no seam is asked about it. Read a nullable
   * column with `Option.fromNullishOr`.
   */
  readonly ownerId: Option.Option<string>;
  readonly visibility: Visibility;
  /** Omitted for a leaf that has no draft axis. */
  readonly draft?: boolean;
  /**
   * `true` for a moderated row whose state is anything but approved; it reads
   * exactly as `draft: true`. Omitted (or `false`) for a leaf that has no
   * moderation axis, or an approved row.
   */
  readonly unapproved?: boolean;
  /** The group a `group` row is shared with; omitted or `undefined`: none, so the row reads as `private`. */
  readonly groupId?: string;
}

/**
 * The accounts a viewer follows (or the groups they belong to), in whatever
 * form the adapter that renders the read scope understands.
 *
 * `Nobody` is the fail-closed answer every renderer understands. `Subquery`
 * carries an adapter's own query value — for the drizzle renderer a
 * `SQLWrapper` nested as `owner IN (…)`, so the set is never materialised and
 * never capped. The core never looks inside it; a renderer handed a query it
 * does not recognise must treat it as `Nobody`.
 *
 * @since 0.1.0
 * @category models
 */
export type FollowingSet =
  | { readonly _tag: "Nobody" }
  | { readonly _tag: "Subquery"; readonly query: unknown };

/**
 * The fail-closed follow (or group) set: matches nobody.
 *
 * @since 0.1.0
 * @category constructors
 */
export const nobody: FollowingSet = { _tag: "Nobody" };

/**
 * A follow (or group) set expressed as an adapter's query value.
 *
 * @since 0.1.0
 * @category constructors
 */
export const subquery = (query: unknown): FollowingSet => ({ _tag: "Subquery", query });

/**
 * The viewer's read scope — the set-shaped counterpart of
 * {@link OwnedAccess.canView} (and of `ReferenceAccess.canView`, which returns
 * the same shape):
 *
 * - `all` — the viewer holds the `viewPrivate` axis: no visibility filter;
 * - `public` — anonymous: public, published rows only;
 * - `member` — a signed-in viewer below the axis. For owned rows: public
 *   published rows, OR their own rows (drafts and unapproved rows included),
 *   OR published `followers` rows whose owner is in `following`, OR published
 *   `group` rows whose group is in `groups`. For reference rows: public rows,
 *   OR `followers` rows whose followers-of account is `userId` or in
 *   `following`, OR `group` rows whose group is in `groups`.
 *
 * `following` and `groups` are {@link nobody} when {@link IsFollower} or
 * {@link IsMember} is not provided.
 *
 * @since 0.1.0
 * @category models
 */
export type OwnedReadScope =
  | { readonly kind: "all" }
  | { readonly kind: "public" }
  | {
      readonly kind: "member";
      readonly userId: string;
      readonly following: FollowingSet;
      readonly groups: FollowingSet;
    };

/**
 * The axes a representation of an owned row must satisfy to be stored in, and
 * served from, a viewer-less cache (`Cacheability.publiclyServeable`): the
 * `owned:public` permit — the one arm of {@link OwnedAccess.canView} that
 * admits the anonymous viewer — restated over the wire attributes.
 *
 * `visibility` is **required**: an owned representation missing it is one
 * whose projection dropped the attribute deciding who may see it, and reading
 * that as public is a fail-open. `draft` and `unapproved` are optional, since
 * a leaf without the axis never emits them; when present each must be exactly
 * `false`. `moderationState` is optional too, and when present must be exactly
 * `"approved"` (a wire representation usually carries the state rather than
 * the boolean). `deletedAt` must be absent: a tombstone, `null` included, is
 * never served from a public cache. A `group` row is refused by the
 * `visibility` axis. A publish stamp is time-dependent and stays the
 * application's check.
 *
 * Every axis added since 0.2.0 is optional or an absence check, so a
 * representation that carries none of them is decided as before.
 *
 * @since 0.1.0
 * @category cacheability
 */
export const serveableAxes: ReadonlyArray<ServeableAxis> = [
  { attribute: "visibility", equals: "public" },
  { attribute: "draft", equals: false, optional: true },
  { attribute: "unapproved", equals: false, optional: true },
  { attribute: "moderationState", equals: "approved", optional: true },
  { attribute: "deletedAt", absent: true },
];

// ---------------------------------------------------------------------------
// The follower and member seams
// ---------------------------------------------------------------------------

/**
 * A provided {@link IsFollower} or {@link IsMember} seam could not read its
 * answer (its store failed). The row checks fail with it rather than answer
 * `false`, so an outage is a server error to the caller, never a missing row.
 * An adapter maps its store's failure into it, keeping the cause.
 *
 * @since 0.16.0
 * @category errors
 */
export class RelationLookupError extends Schema.TaggedError<
  RelationLookupError,
  { readonly brand: unique symbol }
>()("RelationLookupError", {
  relation: Schema.Literals(["follower", "member"]),
  cause: Schema.optionalKey(Schema.Unknown),
}) {
  get code(): "RELATION_LOOKUP_FAILED" {
    return "RELATION_LOOKUP_FAILED";
  }

  override get message(): string {
    return `The ${this.relation} relation could not be read`;
  }
}

/**
 * Whether one account follows another — the `followers` state's one external
 * fact — in both of the shapes a read needs: a row check, and the viewer's
 * follow set for a list.
 *
 * The two live on one service so they cannot be provided separately: a runtime
 * that can answer one can answer the other, and a runtime that provides
 * neither fails closed on both.
 *
 * @since 0.1.0
 * @category services
 */
export class IsFollower extends Context.Service<
  IsFollower,
  {
    /** Fails with {@link RelationLookupError} when the answer cannot be read. */
    readonly isFollower: (
      followerId: string,
      ownerId: string,
    ) => Effect.Effect<boolean, RelationLookupError>;
    readonly following: (followerId: string) => FollowingSet;
  }
>()("@effect-auth/IsFollower") {}

/**
 * The fail-closed follower seam: nobody follows anybody. Layer it wherever the
 * absence should be explicit — a queue consumer, a test — so a job never
 * accidentally reads as a follower.
 *
 * @since 0.1.0
 * @category layers
 */
export const isFollowerNever: Layer.Layer<IsFollower> = Layer.succeed(IsFollower, {
  isFollower: () => Effect.succeed(false),
  following: () => nobody,
});

/**
 * Whether an account is a member of a group — the `group` state's one
 * external fact — as a row check and as the viewer's group set for a list
 * (the set a list filter's `group IN (…)` reads). A pending invitation is not
 * membership.
 *
 * Like {@link IsFollower}, both shapes live on one service, and a runtime that
 * provides neither fails closed on both.
 *
 * @since 0.3.0
 * @category services
 */
export class IsMember extends Context.Service<
  IsMember,
  {
    /** Fails with {@link RelationLookupError} when the answer cannot be read. */
    readonly isMember: (
      accountId: string,
      groupId: string,
    ) => Effect.Effect<boolean, RelationLookupError>;
    readonly groupsOf: (accountId: string) => FollowingSet;
  }
>()("@effect-auth/IsMember") {}

/**
 * The fail-closed member seam: nobody belongs to any group.
 *
 * @since 0.3.0
 * @category layers
 */
export const isMemberNever: Layer.Layer<IsMember> = Layer.succeed(IsMember, {
  isMember: () => Effect.succeed(false),
  groupsOf: () => nobody,
});

/** A seam answer that reads a {@link RelationLookupError} as `false`, logging it. */
const orNobody = (answer: Effect.Effect<boolean, RelationLookupError>): Effect.Effect<boolean> =>
  Effect.catchTag(answer, "RelationLookupError", (error) =>
    Effect.as(
      Effect.logWarning("Relation lookup failed; answering false", { relation: error.relation }),
      false,
    ),
  );

/**
 * {@link IsFollower} from `layer`, with a failed row check answered as `false`
 * (logged as a warning) instead of failing the read. This is an explicit
 * choice to turn an outage into 404s; by default a failure reaches the caller.
 *
 * @since 0.16.0
 * @category layers
 */
export const isFollowerOrNobody = <E, R>(
  layer: Layer.Layer<IsFollower, E, R>,
): Layer.Layer<IsFollower, E, R> =>
  Layer.effect(
    IsFollower,
    Effect.map(Effect.service(IsFollower), (seam) => ({
      isFollower: (followerId: string, ownerId: string) =>
        orNobody(seam.isFollower(followerId, ownerId)),
      following: seam.following,
    })),
  ).pipe(Layer.provide(layer));

/**
 * {@link IsMember} from `layer`, with a failed row check answered as `false`
 * (logged as a warning) instead of failing the read. See
 * {@link isFollowerOrNobody}.
 *
 * @since 0.16.0
 * @category layers
 */
export const isMemberOrNobody = <E, R>(
  layer: Layer.Layer<IsMember, E, R>,
): Layer.Layer<IsMember, E, R> =>
  Layer.effect(
    IsMember,
    Effect.map(Effect.service(IsMember), (seam) => ({
      isMember: (accountId: string, groupId: string) => orNobody(seam.isMember(accountId, groupId)),
      groupsOf: seam.groupsOf,
    })),
  ).pipe(Layer.provide(layer));

/**
 * The relationship questions one read may ask of the seams: whether the
 * viewer follows `followersOf`, and whether they belong to `groupId`. A
 * question whose subject is not a string is never asked.
 *
 * @since 0.3.0
 * @category models
 */
export interface RelationQuestions {
  readonly followersOf?: string;
  readonly groupId?: string;
}

/**
 * The seams' answers to {@link RelationQuestions}, as the policies read them:
 * `context.follows` and `context.member`.
 *
 * @since 0.3.0
 * @category models
 */
export interface RelationFacts {
  readonly follows: boolean;
  readonly member: boolean;
}

const noRelations: RelationFacts = { follows: false, member: false };

/** Ask one seam, if it is provided and the subject is a string; `false` otherwise. */
const ask = <I, S>(
  key: Context.Key<I, S>,
  subject: Option.Option<string>,
  question: (seam: S, subject: string) => Effect.Effect<boolean, RelationLookupError>,
): Effect.Effect<boolean, RelationLookupError> =>
  Option.match(Option.filter(subject, Predicate.isString), {
    onNone: () => Effect.succeed(false),
    onSome: (asked) =>
      Effect.flatMap(Effect.serviceOption(key), (seam) =>
        Option.isSome(seam) ? question(seam.value, asked) : Effect.succeed(false),
      ),
  });

/**
 * Ask {@link IsFollower} and {@link IsMember} about `accountId`, failing
 * closed: an unprovided seam answers `false`, and a question whose subject is
 * absent or not a string is never put to the seam at all. A provided seam's
 * {@link RelationLookupError} is passed on, never read as `false`.
 *
 * @since 0.3.0
 * @category seams
 */
export const relationFacts = (
  accountId: string,
  questions: RelationQuestions,
): Effect.Effect<RelationFacts, RelationLookupError> =>
  Effect.all(
    {
      follows: ask(IsFollower, Option.fromUndefinedOr(questions.followersOf), (seam, ownerId) =>
        seam.isFollower(accountId, ownerId),
      ),
      member: ask(IsMember, Option.fromUndefinedOr(questions.groupId), (seam, groupId) =>
        seam.isMember(accountId, groupId),
      ),
    },
    // The two questions are independent; ask them one after the other.
    { concurrency: 1 },
  );

// ---------------------------------------------------------------------------
// Access
// ---------------------------------------------------------------------------

/**
 * The owned-material read access for one guard kit and one `viewPrivate` axis.
 * Build it with {@link make}.
 *
 * @since 0.1.0
 * @category models
 */
export interface OwnedAccess<Id> {
  /**
   * The per-row predicate; `false` is a 404 to the caller. Fails only when a
   * provided seam does ({@link RelationLookupError}), which is a server error,
   * never a 404.
   */
  readonly canView: (row: OwnedRow) => Effect.Effect<boolean, RelationLookupError, Id>;
  /** The per-request read scope a list renders as its `WHERE`. */
  readonly readScope: Effect.Effect<OwnedReadScope, never, Id>;
  /**
   * The declarative policies {@link OwnedAccess.canView} decides, and read
   * policies only: each permit's action scope is `Action::"read"`, so under
   * these policies alone an update or delete of a row is denied, whoever asks.
   * The row is the resource (`owner`, `visibility`, `draft`, `unapproved` and
   * `group` attributes; `owner` and `group` are absent when the row has none,
   * and `draft` and `unapproved` must be present booleans, as a NULL in either
   * reads as unpublished); the seams' answers are `context.follows` and
   * `context.member`. Their principal scopes are unscoped (`any`), which the
   * kernel never lets reach a system principal (`System::"<name>"`), so
   * handing them to an `Authorizer` grants a job nothing.
   */
  readonly policies: ReadonlyArray<Policy.DeclarativePolicy>;
  /**
   * The `ReadScope.Binding` {@link OwnedAccess.policies} compile against: the
   * five row attributes, with `context.follows` as the set `following` over
   * `owner` and `context.member` as the set `groups` over `group`.
   */
  readonly binding: ReadScope.Binding;
}

/**
 * Options for {@link make}.
 *
 * @since 0.1.0
 * @category models
 */
export interface OwnedAccessOptions<Id, User extends Guard.Viewer, Rung extends string> {
  readonly guards: Guard.Guards<Id, User, Rung>;
  /** The axis that sees other members' `private`, `followers` and `group` material, drafts and unapproved rows. */
  readonly viewPrivate: NoInfer<Rung> | Ladder.Axis<NoInfer<Rung>>;
  /** The resource entity type rows are decided as. Defaults to `"Owned"`. */
  readonly ownedType?: string;
}

const anonymousPrincipal = Entity.entity(Entity.ref("Anonymous", "anonymous"));

/**
 * The one action the owned-material policies decide: `Action::"read"`. Every
 * `owned:*` permit is scoped to it, so the policy set answers only "may this
 * viewer read this row", never "may they update or delete it".
 */
const readAction = Entity.ref("Action", "read");
const readActionScope = Policy.eq(readAction);

/** `resource.<name> == <value>`. */
const resourceIs = (name: string, value: Entity.AttributeValue): Condition.Condition =>
  Condition.eq(Condition.attr("resource", name), Condition.lit(value));

/** `context.<fact> == true`. */
const contextHolds = (fact: string): Condition.Condition =>
  Condition.eq(Condition.attr("context", fact), Condition.lit(true));

/** The seam questions an owned row can still be decided by: only published followers and group rows ask. */
const questionsFor = (row: OwnedRow): RelationQuestions => {
  if (row.draft === true || row.unapproved === true) return {};
  if (row.visibility === "followers") {
    return definedKeys({ followersOf: Option.getOrUndefined(row.ownerId) });
  }
  return row.visibility === "group" ? definedKeys({ groupId: row.groupId }) : {};
};

/**
 * Build the owned-material read access.
 *
 * @example The four role axes
 * ```ts
 * import assert from "node:assert/strict"
 * import { Context } from "effect"
 * import * as Option from "effect/Option"
 * import * as Auth from "@thomasfosterau/effect-auth"
 *
 * interface AppUser { readonly id: string; readonly role: string }
 * class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
 *   "@app/CurrentViewer",
 * ) {}
 *
 * const Roles = Auth.Ladder.make(["user", "contributor", "moderator", "admin"])
 * const Axes = Roles.axes({
 *   viewPrivate: "moderator", // OwnedAccess.make / ReferenceAccess.make
 *   viewDeleted: "moderator", // Cacheability.shouldIncludeDeleted
 *   moderate: "moderator", // guards.requireOwnerOrRole(ownerId, Axes.moderate)
 *   writeCorpus: "contributor", // guards.requireRoleAtLeast(Axes.writeCorpus)
 * })
 * const guards = Auth.Guard.make({ ladder: Roles, viewer: CurrentViewer })
 *
 * assert.equal(guards.decideRole(Option.some({ id: "c", role: "contributor" }), Axes.writeCorpus), true)
 * assert.equal(guards.decideRole(Option.some({ id: "c", role: "contributor" }), Axes.moderate), false)
 * // A role outside the ladder holds no axis at all.
 * for (const axis of [Axes.viewPrivate, Axes.viewDeleted, Axes.moderate, Axes.writeCorpus]) {
 *   assert.equal(guards.decideRole(Option.some({ id: "x", role: "superadmin" }), axis), false)
 * }
 * ```
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Context, Effect, Layer } from "effect"
 * import * as Option from "effect/Option"
 * import * as Auth from "@thomasfosterau/effect-auth"
 *
 * interface AppUser { readonly id: string; readonly role: string }
 * class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
 *   "@app/CurrentViewer",
 * ) {}
 *
 * const Roles = Auth.Ladder.make(["user", "contributor", "moderator"])
 * const Axes = Roles.axes({ viewPrivate: "moderator" })
 * const guards = Auth.Guard.make({ ladder: Roles, viewer: CurrentViewer })
 * const owned = Auth.OwnedAccess.make({ guards, viewPrivate: Axes.viewPrivate })
 *
 * // bea belongs to the garden club; nobody follows anybody.
 * const Members = Layer.succeed(Auth.OwnedAccess.IsMember, {
 *   isMember: (accountId, groupId) => Effect.succeed(accountId === "bea" && groupId === "club"),
 *   groupsOf: () => Auth.OwnedAccess.nobody,
 * })
 * const as = (viewer: AppUser | null, row: Auth.OwnedAccess.OwnedRow) =>
 *   Effect.runSync(
 *     owned.canView(row).pipe(
 *       Effect.provide(Layer.merge(Layer.succeed(CurrentViewer, Option.fromNullishOr(viewer)), Members)),
 *     ),
 *   )
 * const ada = { id: "ada", role: "user" }
 * const bea = { id: "bea", role: "user" }
 *
 * const shared = { ownerId: Option.some("ada"), visibility: "group", groupId: "club" } as const
 * assert.equal(as(bea, shared), true)
 * // Pending moderation hides it from the group, not from its owner.
 * assert.equal(as(bea, { ...shared, unapproved: true }), false)
 * assert.equal(as(ada, { ...shared, unapproved: true }), true)
 * // Its group was deleted: the row reads as private.
 * assert.equal(as(bea, { ...shared, groupId: undefined }), false)
 * // A row with no owner is nobody's, not even anonymous's.
 * assert.equal(as(null, { ownerId: Option.none(), visibility: "private" }), false)
 * assert.equal(as(null, { ownerId: Option.none(), visibility: "public" }), true)
 * ```
 *
 * @since 0.1.0
 * @category constructors
 */
export const make = <Id, User extends Guard.Viewer, Rung extends string>(
  options: OwnedAccessOptions<Id, User, Rung>,
): OwnedAccess<Id> => {
  const { guards, viewPrivate } = options;
  const ownedType = options.ownedType ?? "Owned";
  const resourceScope = Policy.isType(ownedType);
  // Published: neither a draft nor unapproved. A NULL in either errors, so the
  // permits that require it fail closed.
  const published = [resourceIs("draft", false), resourceIs("unapproved", false)] as const;

  const policies: ReadonlyArray<Policy.DeclarativePolicy> = [
    Policy.permit({
      id: "owned:public",
      action: readActionScope,
      resource: resourceScope,
      when: Condition.and(resourceIs("visibility", "public"), ...published),
    }),
    Policy.permit({
      id: "owned:owner",
      action: readActionScope,
      resource: resourceScope,
      when: Condition.eq(Condition.principal, Condition.attr("resource", "owner")),
    }),
    Policy.roleAtLeast(guards.ladder, viewPrivate, {
      id: "owned:view-private",
      action: readActionScope,
      resource: resourceScope,
    }),
    Policy.permit({
      id: "owned:follower",
      action: readActionScope,
      resource: resourceScope,
      when: Condition.and(
        resourceIs("visibility", "followers"),
        ...published,
        Condition.has("resource", "owner"),
        contextHolds("follows"),
      ),
    }),
    Policy.permit({
      id: "owned:group",
      action: readActionScope,
      resource: resourceScope,
      when: Condition.and(
        resourceIs("visibility", "group"),
        ...published,
        Condition.has("resource", "group"),
        contextHolds("member"),
      ),
    }),
  ];

  const binding: ReadScope.Binding = {
    resourceType: ownedType,
    attributes: {
      owner: { entity: guards.principalType },
      visibility: "Text",
      draft: "Boolean",
      unapproved: "Boolean",
      group: "Text",
    },
    setFacts: {
      follows: { attribute: "owner", set: "following" },
      member: { attribute: "group", set: "groups" },
    },
  };

  const decide = (viewer: Option.Option<User>, row: OwnedRow, facts: RelationFacts): boolean => {
    const principal = Option.isSome(viewer) ? guards.principal(viewer.value) : anonymousPrincipal;
    const resource = Entity.entity(Entity.ref(ownedType, "row"), {
      attributes: {
        // Always the guards' principal type — never the anonymous principal's,
        // which could otherwise equal a row owned by an id that happens to
        // match the anonymous sentinel. No owner is no attribute, never an
        // empty or sentinel id.
        ...definedKeys({
          owner: Option.getOrUndefined(
            Option.map(row.ownerId, (ownerId) =>
              Entity.entityValue(Entity.ref(guards.principalType, ownerId)),
            ),
          ),
        }),
        visibility: row.visibility,
        draft: row.draft === true,
        unapproved: row.unapproved === true,
        ...definedKeys({ group: Predicate.isString(row.groupId) ? row.groupId : undefined }),
      },
    });
    return Policy.decidePure(
      policies,
      Policy.request({
        principal: principal.ref,
        action: readAction,
        resource: resource.ref,
        context: { follows: facts.follows, member: facts.member },
      }),
      Entity.slice([principal, resource]),
    ).allowed;
  };

  const canView = (row: OwnedRow): Effect.Effect<boolean, RelationLookupError, Id> =>
    Effect.gen(function* () {
      const viewer = yield* guards.viewer;
      if (decide(viewer, row, noRelations)) return true;
      // Only the follower and group permits can still change the answer, and
      // only for a signed-in viewer: ask the seams then, and not before.
      if (Option.isNone(viewer)) return false;
      const facts = yield* relationFacts(viewer.value.id, questionsFor(row));

      return (facts.follows || facts.member) && decide(viewer, row, facts);
    });

  const readScope: Effect.Effect<OwnedReadScope, never, Id> = Effect.flatMap(
    guards.viewer,
    (viewer): Effect.Effect<OwnedReadScope> => {
      if (Option.isNone(viewer)) return Effect.succeed({ kind: "public" });
      if (guards.decideRole(viewer, viewPrivate)) return Effect.succeed({ kind: "all" });
      const userId = viewer.value.id;
      return Effect.map(
        Effect.all(
          {
            follower: Effect.serviceOption(IsFollower),
            member: Effect.serviceOption(IsMember),
          },
          { concurrency: 1 },
        ),
        ({ follower, member }) => ({
          kind: "member",
          userId,
          following: Option.isNone(follower) ? nobody : follower.value.following(userId),
          groups: Option.isNone(member) ? nobody : member.value.groupsOf(userId),
        }),
      );
    },
  );

  return { canView, readScope, policies, binding };
};
