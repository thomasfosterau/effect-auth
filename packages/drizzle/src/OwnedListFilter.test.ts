/**
 * `ownedListFilter` against a real PostgreSQL engine (PGlite).
 *
 * The property the applications engineered for and this renderer exists to
 * keep: **the list filter and the single-row predicate cannot disagree.** Every
 * viewer lists a corpus that spans every owner × visibility × draft
 * combination through the rendered `WHERE`, and the ids that come back must be
 * exactly the rows `Auth.OwnedAccess.canView` admits — with the follower seam
 * backed by the same database, absent, and explicitly `isFollowerNever`. The
 * `items` corpus adds the group and moderation axes (four visibilities, draft,
 * unapproved, an ownerless and a groupless row), with the member seam in the
 * same three modes, and also requires agreement with `ReadScope.compile` over
 * `owned.policies` and `owned.binding`.
 *
 * Ported in spirit from gardeneria `apps/api/tests/integration/
 * owned-target-visibility.test.ts` and `comment-target-visibility-flip.test.ts`
 * (the row-predicate / list-filter pair must answer the same question, and a
 * gate that hides everything is not a fix — so the positive cases are asserted
 * as hard as the negative ones), and website `apps/api/tests/
 * list-visibility-filters.test.ts` (the rendered SQL is pinned as text).
 */
import type { PGlite } from "@electric-sql/pglite";
import { eq } from "drizzle-orm";
import { boolean, pgTable, text } from "drizzle-orm/pg-core";
import { drizzle, type PgliteDatabase } from "drizzle-orm/pglite";
import { PgDialect } from "drizzle-orm/pg-core";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { afterAll, assert, beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import { presentKeys } from "./internal.ts";
import { isFollowerLayer, isMemberLayer, ownedListFilter } from "./OwnedListFilter.ts";
import { migratedPglite } from "./testing/PgliteTemplate.ts";

/** A stored visibility, checked to be one `OwnedAccess` names. */
const decodeVisibility = Schema.decodeUnknownSync(
  Schema.Literals(["public", "followers", "group", "private"]),
);

const posts = pgTable("posts", {
  id: text("id").primaryKey(),
  ownerId: text("owner_id").notNull(),
  visibility: text("visibility").notNull(),
  draft: boolean("draft").notNull(),
});
const gardens = pgTable("gardens", {
  id: text("id").primaryKey(),
  ownerId: text("owner_id").notNull(),
  visibility: text("visibility").notNull(),
});
const follows = pgTable("follows", {
  followerId: text("follower_id").notNull(),
  ownerId: text("owner_id").notNull(),
});
/** Every axis at once: four visibilities, both publication flags, a nullable owner and group. */
const items = pgTable("items", {
  id: text("id").primaryKey(),
  ownerId: text("owner_id"),
  visibility: text("visibility").notNull(),
  draft: boolean("draft").notNull(),
  unapproved: boolean("unapproved").notNull(),
  groupId: text("group_id"),
});
const memberships = pgTable("memberships", {
  accountId: text("account_id").notNull(),
  groupId: text("group_id").notNull(),
});

interface AppUser {
  readonly id: string;
  readonly role: string;
}
class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
  "@test/OwnedListFilter/CurrentViewer",
) {}

const Roles = Auth.Ladder.make(["user", "contributor", "moderator", "admin"]);
const Axes = Roles.axes({ viewPrivate: "moderator" });
const guards = Auth.Guard.make({ ladder: Roles, viewer: CurrentViewer });
const owned = Auth.OwnedAccess.make({ guards, viewPrivate: Axes.viewPrivate });

const OWNERS = ["alice", "bob", "carol"] as const;
const VISIBILITIES = ["public", "followers", "private"] as const;
// bob and dave follow alice; alice follows carol.
const FOLLOWS = [
  ["bob", "alice"],
  ["dave", "alice"],
  ["alice", "carol"],
] as const;

const ITEM_VISIBILITIES = ["public", "followers", "group", "private"] as const;
const GROUPS = ["club", "guild"] as const;
// bob and erin are in the club; carol is in the guild.
const MEMBERSHIPS = [
  ["bob", "club"],
  ["erin", "club"],
  ["carol", "guild"],
] as const;

const VIEWERS: ReadonlyArray<AppUser | null> = [
  null,
  { id: "alice", role: "user" },
  { id: "bob", role: "user" },
  { id: "carol", role: "contributor" },
  { id: "dave", role: "user" },
  { id: "erin", role: "user" },
  { id: "mod", role: "moderator" },
  { id: "root", role: "admin" },
  { id: "odd", role: "superadmin" },
];

/**
 * The file's one in-memory Postgres, opened from the run's migrated template.
 * The tables below are this file's own, applied on top; the rows are
 * only read, so nothing needs emptying between tests.
 */
let client: PGlite;
let db: PgliteDatabase;

beforeAll(async () => {
  client = await migratedPglite();
  await client.exec(`
    create table posts (id text primary key, owner_id text not null, visibility text not null, draft boolean not null);
    create table gardens (id text primary key, owner_id text not null, visibility text not null);
    create table follows (follower_id text not null, owner_id text not null);
    create table items (id text primary key, owner_id text, visibility text not null, draft boolean not null, unapproved boolean not null, group_id text);
    create table memberships (account_id text not null, group_id text not null);
  `);
  db = drizzle({ client });
  const postRows = OWNERS.flatMap((ownerId) =>
    VISIBILITIES.flatMap((visibility) =>
      [false, true].map((draft) => ({
        id: `${ownerId}:${visibility}:${draft ? "draft" : "published"}`,
        ownerId,
        visibility,
        draft,
      })),
    ),
  );
  await db.insert(posts).values(postRows);
  await db
    .insert(gardens)
    .values(
      OWNERS.flatMap((ownerId) =>
        VISIBILITIES.map((visibility) => ({ id: `${ownerId}:${visibility}`, ownerId, visibility })),
      ),
    );
  await db
    .insert(follows)
    .values(FOLLOWS.map(([followerId, ownerId]) => ({ followerId, ownerId })));
  await db.insert(items).values(
    Array.flatMap([...OWNERS, null], (ownerId) =>
      Array.flatMap(ITEM_VISIBILITIES, (visibility) =>
        Array.flatMap([false, true], (draft) =>
          Array.flatMap([false, true], (unapproved) =>
            Array.map([...GROUPS, null], (groupId) => ({
              id: [ownerId ?? "-", visibility, draft, unapproved, groupId ?? "-"].join(":"),
              ownerId,
              visibility,
              draft,
              unapproved,
              groupId,
            })),
          ),
        ),
      ),
    ),
  );
  await db
    .insert(memberships)
    .values(MEMBERSHIPS.map(([accountId, groupId]) => ({ accountId, groupId })));
});

afterAll(async () => {
  await client.close();
});

const databaseFollowers = () =>
  isFollowerLayer({
    isFollower: (followerId, ownerId) =>
      Effect.orDie(
        Effect.tryPromise({
          try: () =>
            db
              .select({ ownerId: follows.ownerId })
              .from(follows)
              .where(eq(follows.followerId, followerId)),
          catch: (cause) => new Auth.Errors.AuthError({ message: "test setup failed", cause }),
        }),
      ).pipe(Effect.map((rows) => rows.some((row) => row.ownerId === ownerId))),
    followingQuery: (followerId) =>
      db.select({ id: follows.ownerId }).from(follows).where(eq(follows.followerId, followerId)),
  });

type Seam = "database" | "absent" | "never";

const withSeam = <A, E>(
  effect: Effect.Effect<A, E, CurrentViewer>,
  viewer: AppUser | null,
  seam: Seam,
) => {
  const provided = effect.pipe(
    Effect.provide(Auth.SessionContext.viewerLayer(CurrentViewer, Option.fromNullishOr(viewer))),
  );
  return Match.value(seam).pipe(
    Match.when("absent", () => provided),
    Match.when("never", () => Effect.provide(provided, Auth.OwnedAccess.isFollowerNever)),
    Match.when("database", () => Effect.provide(provided, databaseFollowers())),
    Match.exhaustive,
  );
};

const describeViewer = (viewer: AppUser | null) =>
  viewer === null ? "anonymous" : `${viewer.id} (${viewer.role})`;

const listFor = async (viewer: AppUser | null) => {
  const scope = await Effect.runPromise(withSeam(owned.readScope, viewer, "database"));
  const rows = await db
    .select({ id: posts.id })
    .from(posts)
    .where(
      ownedListFilter({
        owner: posts.ownerId,
        visibility: posts.visibility,
        draft: posts.draft,
      })(scope),
    );
  return MutableHashSet.fromIterable(rows.map((row) => row.id));
};

describe("ownedListFilter agrees with canView, row for row", () => {
  Array.forEach(["database", "absent", "never"] as const, (seam) => {
    Array.forEach(VIEWERS, (viewer) => {
      it(`posts (with drafts): ${describeViewer(viewer)}, follower seam ${seam}`, async () => {
        const all = await db.select().from(posts);
        const expected = MutableHashSet.empty<string>();
        await Array.reduce(all, Promise.resolve(), async (previous, row) => {
          await previous;
          const visible = await Effect.runPromise(
            withSeam(
              owned.canView({
                ownerId: Option.fromNullishOr(row.ownerId),
                visibility: decodeVisibility(row.visibility),
                draft: row.draft,
              }),
              viewer,
              seam,
            ),
          );
          if (visible) MutableHashSet.add(expected, row.id);
        });
        const scope = await Effect.runPromise(withSeam(owned.readScope, viewer, seam));
        const listed = await db
          .select({ id: posts.id })
          .from(posts)
          .where(
            ownedListFilter({
              owner: posts.ownerId,
              visibility: posts.visibility,
              draft: posts.draft,
            })(scope),
          );
        expect(
          Array.sort(
            listed.map((row) => row.id),
            Order.String,
          ),
        ).toEqual(Array.sort(expected, Order.String));
      });

      it(`gardens (no draft axis): ${describeViewer(viewer)}, follower seam ${seam}`, async () => {
        const all = await db.select().from(gardens);
        const expected = MutableHashSet.empty<string>();
        await Array.reduce(all, Promise.resolve(), async (previous, row) => {
          await previous;
          const visible = await Effect.runPromise(
            withSeam(
              owned.canView({
                ownerId: Option.fromNullishOr(row.ownerId),
                visibility: decodeVisibility(row.visibility),
              }),
              viewer,
              seam,
            ),
          );
          if (visible) MutableHashSet.add(expected, row.id);
        });
        const scope = await Effect.runPromise(withSeam(owned.readScope, viewer, seam));
        const listed = await db
          .select({ id: gardens.id })
          .from(gardens)
          .where(
            ownedListFilter({ owner: gardens.ownerId, visibility: gardens.visibility })(scope),
          );
        expect(
          Array.sort(
            listed.map((row) => row.id),
            Order.String,
          ),
        ).toEqual(Array.sort(expected, Order.String));
      });
    });
  });

  it.effect(
    "is not vacuous: each audience sees what it should, not nothing and not everything",
    () =>
      Effect.gen(function* () {
        // Anonymous: the three published public rows.
        expect(Array.sort(yield* Effect.promise(() => listFor(null)), Order.String)).toEqual([
          "alice:public:published",
          "bob:public:published",
          "carol:public:published",
        ]);
        // bob follows alice: public rows, his own six, and alice's published followers row.
        const bob = yield* Effect.promise(() => listFor({ id: "bob", role: "user" }));
        expect(MutableHashSet.has(bob, "alice:followers:published")).toBe(true);
        expect(MutableHashSet.has(bob, "alice:followers:draft")).toBe(false);
        expect(MutableHashSet.has(bob, "alice:private:published")).toBe(false);
        expect(MutableHashSet.has(bob, "carol:followers:published")).toBe(false);
        expect([...bob].filter((id) => id.startsWith("bob:"))).toHaveLength(6);
        // A moderator sees the whole corpus.
        expect(
          MutableHashSet.size(
            yield* Effect.promise(() => listFor({ id: "mod", role: "moderator" })),
          ),
        ).toBe(18);
      }),
  );
});

const databaseMembers = () =>
  isMemberLayer({
    isMember: (accountId, groupId) =>
      Effect.succeed(
        MEMBERSHIPS.some(([account, group]) => account === accountId && group === groupId),
      ),
    groupsQuery: (accountId) =>
      db
        .select({ id: memberships.groupId })
        .from(memberships)
        .where(eq(memberships.accountId, accountId)),
  });

const withSeams = <A, E>(
  effect: Effect.Effect<A, E, CurrentViewer>,
  viewer: AppUser | null,
  follower: Seam,
  member: Seam,
) => {
  const followed = withSeam(effect, viewer, follower);
  return Match.value(member).pipe(
    Match.when("absent", () => followed),
    Match.when("never", () => Effect.provide(followed, Auth.OwnedAccess.isMemberNever)),
    Match.when("database", () => Effect.provide(followed, databaseMembers())),
    Match.exhaustive,
  );
};

/** `ReadScope.compile` over the owned policies, its sets answered as the seams would. */
const compiledAdmits = (
  viewer: AppUser | null,
  follower: Seam,
  member: Seam,
): ((row: typeof items.$inferSelect) => boolean) => {
  const principal =
    viewer === null
      ? Auth.Entity.entity(Auth.Entity.ref("Anonymous", "anonymous"))
      : guards.principal(viewer);
  const compiled = Auth.ReadScope.compile(owned.policies, owned.binding, {
    principal: principal.ref,
    action: Auth.Entity.ref("Action", "read"),
    slice: Auth.Entity.slice([principal]),
  });
  assert(Predicate.isTagged(compiled, "Exact"), "the owned policies compile to an exact scope");
  return (row) =>
    Auth.ReadScope.matches(
      compiled.scope,
      {
        owner: row.ownerId,
        visibility: row.visibility,
        draft: row.draft,
        unapproved: row.unapproved,
        group: row.groupId,
      },
      (set, value) =>
        viewer !== null &&
        (set === "following"
          ? follower === "database" &&
            FOLLOWS.some(([from, to]) => from === viewer.id && to === value)
          : set === "groups" &&
            member === "database" &&
            MEMBERSHIPS.some(([account, group]) => account === viewer.id && group === value)),
    );
};

const ids = (rows: ReadonlyArray<{ readonly id: string }>) =>
  Array.sort(
    rows.map((row) => row.id),
    Order.String,
  );

const itemColumns = {
  owner: items.ownerId,
  visibility: items.visibility,
  draft: items.draft,
  unapproved: items.unapproved,
  group: items.groupId,
};

const listItems = async (viewer: AppUser | null, follower: Seam, member: Seam) => {
  const scope = await Effect.runPromise(withSeams(owned.readScope, viewer, follower, member));
  const rows = await db
    .select({ id: items.id })
    .from(items)
    .where(ownedListFilter(itemColumns)(scope));
  return Array.sort(
    rows.map((row) => row.id),
    Order.String,
  );
};

describe("ownedListFilter agrees with canView and ReadScope.compile on the group and moderation axes", () => {
  const SEAMS = ["database", "absent", "never"] as const;
  Array.forEach(SEAMS, (follower) => {
    Array.forEach(SEAMS, (member) => {
      Array.forEach(VIEWERS, (viewer) => {
        it.effect(
          `${describeViewer(viewer)}, follower seam ${follower}, member seam ${member}`,
          () =>
            Effect.gen(function* () {
              const all = yield* Effect.promise(() => db.select().from(items));
              const viewed = yield* Effect.filter(all, (row) =>
                withSeams(
                  owned.canView({
                    ownerId: Option.fromNullishOr(row.ownerId),
                    visibility: decodeVisibility(row.visibility),
                    draft: row.draft,
                    unapproved: row.unapproved,
                    ...(row.groupId !== null && { groupId: row.groupId }),
                  }),
                  viewer,
                  follower,
                  member,
                ),
              );
              const compiled = Array.filter(all, compiledAdmits(viewer, follower, member));
              const listed = yield* Effect.promise(() => listItems(viewer, follower, member));
              expect(listed).toEqual(ids(viewed));
              expect(listed).toEqual(ids(compiled));
            }),
        );
      });
    });
  });

  it.effect("is not vacuous: group members see published group rows, nobody else does", () =>
    Effect.gen(function* () {
      const bob = yield* Effect.promise(() =>
        listItems({ id: "bob", role: "user" }, "database", "database"),
      );
      // alice's published club row lists for bob, a club member.
      expect(bob).toContain("alice:group:false:false:club");
      // Not when it is a draft, unapproved, another group's, or names no group.
      expect(bob).not.toContain("alice:group:true:false:club");
      expect(bob).not.toContain("alice:group:false:true:club");
      expect(bob).not.toContain("alice:group:false:false:guild");
      expect(bob).not.toContain("alice:group:false:false:-");
      // An ownerless group row still lists for the group.
      expect(bob).toContain("-:group:false:false:club");
      // His own pending rows list for him, unapproved ones included.
      expect(bob).toContain("bob:private:false:true:-");
      // dave is in no group: no group row but his own.
      const dave = yield* Effect.promise(() =>
        listItems({ id: "dave", role: "user" }, "database", "database"),
      );
      expect(dave.filter((id) => id.includes(":group:"))).toEqual([]);
      // Without the member seam the arm is gone.
      const bobAlone = yield* Effect.promise(() =>
        listItems({ id: "bob", role: "user" }, "database", "absent"),
      );
      expect(bobAlone).not.toContain("alice:group:false:false:club");
      // Anonymous: public rows that are neither drafts nor unapproved.
      const anonymous = yield* Effect.promise(() => listItems(null, "database", "database"));
      expect(anonymous.length).toBeGreaterThan(0);
      expect(
        anonymous.every((id) => id.split(":").slice(1, 4).join(":") === "public:false:false"),
      ).toBe(true);
    }),
  );

  it.effect(
    "without a group column, lists a group row only for its owner (narrower, never wider)",
    () =>
      Effect.gen(function* () {
        const scope = yield* withSeams(
          owned.readScope,
          { id: "bob", role: "user" },
          "database",
          "database",
        );
        const { group: _group, ...withoutGroup } = itemColumns;
        const rows = yield* Effect.promise(() =>
          db.select({ id: items.id }).from(items).where(ownedListFilter(withoutGroup)(scope)),
        );
        expect(
          rows
            .map((row) => row.id)
            .filter((id) => id.includes(":group:") && !id.startsWith("bob:")),
        ).toEqual([]);
      }),
  );
});

describe("ownedListFilter's rendered SQL", () => {
  const dialect = new PgDialect();
  const render = (scope: Auth.OwnedAccess.OwnedReadScope, withDraft = true) => {
    const where = ownedListFilter({
      owner: posts.ownerId,
      visibility: posts.visibility,
      ...presentKeys({ draft: withDraft ? posts.draft : undefined }),
    })(scope);
    if (where === undefined) return undefined;
    const { sql, params } = dialect.sqlToQuery(where);
    return { sql, params };
  };

  it("is no filter at all for the all scope", () => {
    expect(render({ kind: "all" })).toBeUndefined();
  });

  it("is public-and-published for the public scope, and omits draft on a table without one", () => {
    expect(render({ kind: "public" })).toEqual({
      sql: '(("posts"."visibility" = $1) and ("posts"."draft" = $2))',
      params: ["public", false],
    });
    expect(render({ kind: "public" }, false)).toEqual({
      sql: '"posts"."visibility" = $1',
      params: ["public"],
    });
  });

  it("nests the follow set as a subquery — never a materialised list", () => {
    const following = db
      .select({ id: follows.ownerId })
      .from(follows)
      .where(eq(follows.followerId, "bob"));
    const rendered = render({
      kind: "member",
      userId: "bob",
      following: Auth.OwnedAccess.subquery(following),
      groups: Auth.OwnedAccess.nobody,
    });
    expect(rendered?.sql).toContain('"posts"."owner_id" in (select "owner_id" from "follows"');
    expect(rendered?.params).toEqual(["public", false, "bob", "followers", "bob", false]);
  });

  it("renders the unapproved conjunct and the group arm as a subquery", () => {
    const groups = db
      .select({ id: memberships.groupId })
      .from(memberships)
      .where(eq(memberships.accountId, "bob"));
    const where = ownedListFilter(itemColumns)({
      kind: "member",
      userId: "bob",
      following: Auth.OwnedAccess.nobody,
      groups: Auth.OwnedAccess.subquery(groups),
    });
    assert(where !== undefined);
    const { sql, params } = dialect.sqlToQuery(where);
    expect(sql).toContain('"items"."unapproved" = $3');
    expect(sql).toContain('"items"."group_id" in (select "group_id" from "memberships"');
    expect(params).toEqual(["public", false, false, "bob", "group", "bob", false, false]);
    // A group set it cannot nest drops the arm.
    const foreign = ownedListFilter(itemColumns)({
      kind: "member",
      userId: "bob",
      following: Auth.OwnedAccess.nobody,
      groups: Auth.OwnedAccess.subquery(["club"]),
    });
    assert(foreign !== undefined);
    expect(dialect.sqlToQuery(foreign).sql).not.toContain("group_id");
  });

  it("drops the followers arm for nobody, and for a follow set it cannot render (fail closed)", () => {
    const nobody = render({
      kind: "member",
      userId: "bob",
      following: Auth.OwnedAccess.nobody,
      groups: Auth.OwnedAccess.nobody,
    });
    const foreign = render({
      kind: "member",
      userId: "bob",
      following: Auth.OwnedAccess.subquery(["alice", "carol"]),
      groups: Auth.OwnedAccess.nobody,
    });
    Array.forEach([nobody, foreign], (rendered) => {
      expect(rendered?.sql).not.toContain("followers");
      expect(rendered?.params).toEqual(["public", false, "bob"]);
    });
  });
});
