import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Admin from "../Admin.ts";
import * as SessionContext from "../SessionContext.ts";
import * as Types from "../Types.ts";
import * as Testing from "./index.ts";

const uuidV4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe("fixtureUsers", () => {
  it("gives an admin and two distinct non-admins, all with UUID ids", () => {
    const users = Testing.fixtureUsers();

    expect(users.admin.id).toBe(Testing.fixtureUserIds.admin);
    expect(users.member.id).toBe(Testing.fixtureUserIds.member);
    expect(users.otherMember.id).toBe(Testing.fixtureUserIds.otherMember);
    Array.forEach([users.admin, users.member, users.otherMember], (user) => {
      expect(user.id).toMatch(uuidV4);
    });
    expect(
      MutableHashSet.size(
        MutableHashSet.fromIterable([users.admin.id, users.member.id, users.otherMember.id]),
      ),
    ).toBe(3);

    expect(Admin.isAdmin(users.admin)).toBe(true);
    expect(Admin.isAdmin(users.member)).toBe(false);
    expect(Admin.isAdmin(users.otherMember)).toBe(false);
  });

  it("is deterministic", () => {
    expect(Testing.fixtureUsers()).toEqual(Testing.fixtureUsers());
  });

  it("takes id, role and timestamp overrides", () => {
    const createdAt = DateTime.makeUnsafe("2030-01-01T00:00:00.000Z");
    const users = Testing.fixtureUsers({
      ids: { member: "11111111-1111-4111-8111-111111111111" },
      adminRole: "owner",
      memberRole: "reader",
      createdAt,
    });

    expect(users.member.id).toBe("11111111-1111-4111-8111-111111111111");
    expect(users.admin.id).toBe(Testing.fixtureUserIds.admin);
    expect(users.admin.attributes["role"]).toBe("owner");
    expect(users.otherMember.attributes["role"]).toBe("reader");
    expect(users.admin.createdAt).toEqual(createdAt);
    expect(users.admin.updatedAt).toEqual(createdAt);
  });

  it("are valid User records that survive an encode/decode round trip", () => {
    const users = Testing.fixtureUsers();
    Array.forEach([users.admin, users.member, users.otherMember], (user) => {
      const row = Schema.encodeSync(Types.User)(user);
      expect(Schema.decodeSync(Types.User)(row)).toEqual(user);
    });
  });

  it.effect("run as the principal their id names", () =>
    Effect.gen(function* () {
      const users = Testing.fixtureUsers();
      const id = yield* Effect.map(SessionContext.requireCurrentUser, (user) => user.id).pipe(
        Testing.runAs(users.member),
      );
      expect(id).toBe(Testing.fixtureUserIds.member);
    }),
  );
});

describe("fixtureUser", () => {
  it("defaults the id to a fresh UUID", () => {
    const one = Testing.fixtureUser();
    const two = Testing.fixtureUser();

    expect(one.id).toMatch(uuidV4);
    expect(two.id).toMatch(uuidV4);
    expect(one.id).not.toBe(two.id);
    expect(one.createdAt).toEqual(Testing.fixtureEpoch);
    expect(one.attributes).toEqual({});
  });

  it("takes an id, a name, a role and extra attributes", () => {
    const user = Testing.fixtureUser({
      id: "22222222-2222-4222-8222-222222222222",
      name: "Edith",
      role: "editor",
      attributes: { team: "docs", role: "overwritten" },
    });

    expect(user).toEqual({
      id: "22222222-2222-4222-8222-222222222222",
      name: "Edith",
      createdAt: Testing.fixtureEpoch,
      updatedAt: Testing.fixtureEpoch,
      attributes: { team: "docs", role: "editor" },
    });
    const sessionWithUser = Effect.runSync(Testing.sessionFor(user, Testing.fixtureEpoch));
    expect(SessionContext.withRole()(sessionWithUser)).toEqual(
      Option.some({ ...user, role: "editor" }),
    );
  });
});
