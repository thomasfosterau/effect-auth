import { describe, expect, expectTypeOf } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as TestClock from "effect/testing/TestClock";
import * as Authorizer from "../Authorizer.ts";
import * as Condition from "../Condition.ts";
import * as Entity from "../Entity.ts";
import * as Guard from "../Guard.ts";
import * as Ladder from "../Ladder.ts";
import * as Policy from "../Policy.ts";
import * as SessionContext from "../SessionContext.ts";
import type * as Types from "../Types.ts";
import * as Testing from "./index.ts";
import { expectFailTag } from "./FailureAssertions.ts";

const createdAt = DateTime.makeUnsafe("2026-01-01T00:00:00.000Z");
const ada: Types.User = { id: "u-ada", createdAt, updatedAt: createdAt, attributes: {} };

const whoAmI = Effect.all(
  {
    principal: Effect.service(Authorizer.CurrentPrincipal),
    credential: Effect.service(Authorizer.CurrentCredential),
    user: Effect.service(SessionContext.CurrentUser),
    session: Effect.service(SessionContext.CurrentSession),
    maybe: Effect.service(SessionContext.MaybeCurrentSession),
  },
  { concurrency: 1 },
);

describe("runAs", () => {
  it.effect("runs an effect as a signed-in fixture user with the middleware's full context", () =>
    Effect.gen(function* () {
      const seen = yield* whoAmI.pipe(Testing.runAs(ada));

      expect(seen.principal).toEqual(Entity.ref("User", "u-ada"));
      expect(seen.credential).toBe("interactive");
      expect(seen.user).toBe(ada);
      expect(seen.session.userId).toBe("u-ada");
      expect(DateTime.toEpochMillis(seen.session.expiresAt)).toBeGreaterThan(
        DateTime.toEpochMillis(seen.session.createdAt),
      );
      expect(seen.maybe).toEqual(Option.some({ session: seen.session, user: ada }));
    }),
  );

  it.effect("runs an effect anonymously for Option.none()", () =>
    Effect.gen(function* () {
      const seen = yield* Effect.gen(function* () {
        return {
          authenticated: yield* SessionContext.isAuthenticated,
          user: yield* Effect.exit(SessionContext.requireCurrentUser),
        };
      }).pipe(Testing.runAs(Option.none()));

      expect(seen.authenticated).toBe(false);
      expectFailTag(seen.user, "NotAuthenticatedError");
    }),
  );

  it("does not provide a principal to an anonymous run", () => {
    const needsPrincipal = Effect.service(Authorizer.CurrentPrincipal).pipe(
      Testing.runAs(Option.none()),
    );
    expectTypeOf(needsPrincipal).toEqualTypeOf<
      Effect.Effect<Entity.EntityRef, never, Authorizer.CurrentPrincipal>
    >();
    expect(Effect.runSync(Effect.succeed(1).pipe(Testing.runAs(Option.none())))).toBe(1);
  });

  it.effect("takes the credential class and session overrides", () =>
    Effect.gen(function* () {
      const seen = yield* whoAmI.pipe(
        Testing.runAs(ada, {
          credentialClass: "machine",
          session: { id: "s-1", attributes: { device: "ci" } },
        }),
      );

      expect(seen.credential).toBe("machine");
      expect(seen.session.id).toBe("s-1");
      expect(seen.session.attributes).toEqual({ device: "ci" });
      expect(seen.session.userId).toBe("u-ada");
    }),
  );

  it.effect("mints the session from the Clock", () =>
    Effect.gen(function* () {
      const at = DateTime.toEpochMillis(DateTime.makeUnsafe("2030-06-01T00:00:00.000Z"));
      const session = yield* Effect.gen(function* () {
        yield* TestClock.setTime(at);
        return yield* Effect.service(SessionContext.CurrentSession).pipe(Testing.runAs(ada));
      }).pipe(Effect.provide(TestClock.layer()));

      expect(DateTime.toEpochMillis(session.createdAt)).toBe(at);
      expect(DateTime.toEpochMillis(session.lastActivityAt)).toBe(at);
      expect(DateTime.toEpochMillis(session.expiresAt)).toBe(at + 24 * 60 * 60 * 1000);
    }),
  );

  it.effect("drives the policy kernel as the fixture principal", () =>
    Effect.gen(function* () {
      const mintKey = Entity.ref("Action", "mintApiKey");
      const interactiveOnly = Policy.permit({
        id: "mint-key-requires-interactive-session",
        action: Policy.eq(mintKey),
        when: Condition.eq(
          Condition.attr("context", "credentialClass"),
          Condition.lit("interactive"),
        ),
      });
      const mayMint = Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) =>
          authorizer.check({ action: mintKey, resource: Entity.ref("ApiKey", "any") }),
        ),
        Effect.provide(Authorizer.Authorizer.layer({ policies: [interactiveOnly] })),
      );

      expect(yield* mayMint.pipe(Testing.runAs(ada))).toBe(true);
      expect(yield* mayMint.pipe(Testing.runAs(ada, { credentialClass: "machine" }))).toBe(false);
    }),
  );
});

interface AppUser {
  readonly id: string;
  readonly role: string;
}

class CurrentViewer extends Context.Service<CurrentViewer, Option.Option<AppUser>>()(
  "@test/CurrentViewer",
) {}

const Roles = Ladder.make(["user", "moderator", "admin"]);
const guards = Guard.make({ ladder: Roles, viewer: CurrentViewer });
const requireModerator = guards.requireRoleAtLeast("moderator");

const moderator: AppUser = { id: "u-mod", role: "moderator" };
const member: AppUser = { id: "u-member", role: "user" };

describe("runAsViewer", () => {
  it.effect("runs a guard as the app's viewer, signed in or anonymous", () =>
    Effect.gen(function* () {
      const asModerator = yield* Effect.exit(
        requireModerator.pipe(Testing.runAsViewer(CurrentViewer, moderator)),
      );
      const asMember = yield* Effect.exit(
        requireModerator.pipe(Testing.runAsViewer(CurrentViewer, member)),
      );
      const asNobody = yield* Effect.exit(
        requireModerator.pipe(Testing.runAsViewer(CurrentViewer, Option.none())),
      );

      expect(asModerator).toEqual(Exit.succeed(moderator));
      expectFailTag(asMember, "Forbidden");
      expectFailTag(asNobody, "Unauthorized");
    }),
  );

  it.effect("gives the viewer, the session context and the principal one identity", () =>
    Effect.gen(function* () {
      const seen = yield* Effect.gen(function* () {
        const viewer = yield* CurrentViewer;
        const principal = yield* Authorizer.CurrentPrincipal;
        const resolved = yield* SessionContext.MaybeCurrentSession;
        return { viewer, principal, resolved };
      }).pipe(Testing.runAsViewer(CurrentViewer, moderator));

      expect(seen.viewer).toEqual(Option.some(moderator));
      expect(seen.principal).toEqual(Entity.ref("User", "u-mod"));
      // The default projection keeps the viewer's other fields as attributes,
      // so the library's own role projection agrees with the app's viewer.
      expect(Option.flatMap(seen.resolved, SessionContext.withRole())).toEqual(
        Option.some(expect.objectContaining({ id: "u-mod", role: "moderator" })),
      );
    }),
  );

  it.effect("runs anonymously with the viewer and the session context both empty", () =>
    Effect.gen(function* () {
      const seen = yield* Effect.gen(function* () {
        return {
          viewer: yield* CurrentViewer,
          authenticated: yield* SessionContext.isAuthenticated,
        };
      }).pipe(Testing.runAsViewer(CurrentViewer, Option.none()));

      expect(seen).toEqual({ viewer: Option.none(), authenticated: false });
    }),
  );

  it.effect("projects the viewer through toUser when given", () =>
    Effect.gen(function* () {
      const user = yield* Effect.service(SessionContext.CurrentUser).pipe(
        Testing.runAsViewer(CurrentViewer, moderator, {
          toUser: (viewer, now) => ({
            id: `app-${viewer.id}`,
            name: viewer.role,
            createdAt: now,
            updatedAt: now,
            attributes: {},
          }),
        }),
      );

      expect(user.id).toBe("app-u-mod");
      expect(user.name).toBe("moderator");
    }),
  );
});
