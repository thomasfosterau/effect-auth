import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { expectFailTag } from "./testing/ResultAssertions.ts";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Types from "./Types.ts";
import * as SessionContext from "./SessionContext.ts";
import {
  CurrentSession,
  CurrentUser,
  MaybeCurrentSession,
  requireCurrentUser,
} from "./SessionContext.ts";
import * as Entity from "./Entity.ts";
import * as Policy from "./Policy.ts";
import {
  Authorizer,
  CurrentAuthentication,
  CurrentCredential,
  CurrentPrincipal,
} from "./Authorizer.ts";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const USER_ID = "user-42";
const now = DateTime.nowUnsafe();

const testUser: Types.User = {
  id: USER_ID,
  createdAt: now,
  updatedAt: now,
  attributes: { role: "admin" },
};

const testSession: Types.Session = {
  id: "session-1",
  userId: USER_ID,
  expiresAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 60 * 60 * 1000),
  createdAt: now,
  lastActivityAt: now,
  attributes: {},
};

const resolved: Types.SessionWithUser = { session: testSession, user: testUser };

/**
 * One read-path effect, written the way an app's zero-IO guard is: it must
 * answer for an anonymous caller *without* failing. Every context below runs
 * this exact value — that is the property under test.
 */
const canViewDeleted = Effect.map(
  SessionContext.currentUserOption,
  Option.match({
    onNone: () => false,
    onSome: (user) => user.attributes.role === "admin",
  }),
);

// ---------------------------------------------------------------------------
// Providing a resolved session outside HTTP
// ---------------------------------------------------------------------------

/** The `CurrentAuthentication` `authenticatedLayer` provides for `session`. */
const proofOf = (session: Types.Session, credentialClass?: "machine") =>
  Effect.runSync(
    CurrentAuthentication.pipe(
      Effect.provide(
        SessionContext.authenticatedLayer(
          { session, user: testUser },
          credentialClass === undefined ? undefined : { credentialClass },
        ),
      ),
    ),
  );

describe("SessionContext.authenticatedLayer", () => {
  it.effect("runs gated code in a runtime that never saw an HTTP request", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const session = yield* CurrentSession;
        const user = yield* CurrentUser;
        const maybe = yield* MaybeCurrentSession;

        return { sessionId: session.id, userId: user.id, maybe };
      }).pipe(Effect.provide(SessionContext.authenticatedLayer(resolved)));

      expect(result.sessionId).toBe("session-1");
      expect(result.userId).toBe(USER_ID);
      expect(result.maybe).toStrictEqual(Option.some(resolved));
    }),
  );

  it.effect('derives CurrentPrincipal as User::"<user.id>"', () =>
    Effect.gen(function* () {
      const principal = yield* CurrentPrincipal.pipe(
        Effect.provide(SessionContext.authenticatedLayer(resolved)),
      );
      expect(principal).toStrictEqual(Entity.ref("User", USER_ID));
    }),
  );

  it.effect("the derived principal drives an end-to-end Authorizer.check", () =>
    Effect.gen(function* () {
      const authorizerLayer = Authorizer.layer({
        policies: [
          Policy.permit({
            id: "self-read",
            action: Policy.eq(Entity.ref("Action", "profile:read")),
            resource: Policy.eq(Entity.ref("User", USER_ID)),
          }),
        ],
      });

      const result = yield* Effect.gen(function* () {
        const authorizer = yield* Authorizer;

        return {
          allowed: yield* authorizer.check({
            action: "profile:read",
            resource: Entity.ref("User", USER_ID),
          }),
          denied: yield* authorizer.check({
            action: "profile:read",
            resource: Entity.ref("User", "someone-else"),
          }),
        };
      }).pipe(
        Effect.provide(
          Layer.mergeAll(authorizerLayer, SessionContext.authenticatedLayer(resolved)),
        ),
      );

      expect(result.allowed).toBe(true);
      expect(result.denied).toBe(false);
    }),
  );

  it.effect("provides CurrentCredential, defaulting to interactive", () =>
    Effect.gen(function* () {
      const credential = yield* CurrentCredential.pipe(
        Effect.provide(SessionContext.authenticatedLayer(resolved)),
      );
      expect(credential).toBe("interactive");
    }),
  );

  it.effect("a machine caller's credential class is carried, not assumed", () =>
    Effect.gen(function* () {
      // The middleware derives this from the Authorization header; an app edge
      // that provides the context by hand has to be able to say the same thing,
      // or an API key silently reads as an interactive session.
      const credential = yield* CurrentCredential.pipe(
        Effect.provide(SessionContext.authenticatedLayer(resolved, { credentialClass: "machine" })),
      );
      expect(credential).toBe("machine");
    }),
  );

  it("provides the session's last proof only when it is the holder's own", async () => {
    const proved = {
      ...testSession,
      attributes: { authenticationMethods: ["passkey"], authenticatedAt: 1_000 },
    };
    expect(proofOf(proved)).toEqual(Option.some({ at: 1_000, methods: ["passkey"] }));
    expect(Option.isNone(proofOf(proved, "machine"))).toBe(true);
    expect(
      Option.isNone(
        proofOf({ ...proved, attributes: { ...proved.attributes, credentialClass: "machine" } }),
      ),
    ).toBe(true);
    expect(
      Option.isNone(
        proofOf({ ...proved, attributes: { ...proved.attributes, impersonatedBy: "admin-1" } }),
      ),
    ).toBe(true);
  });

  it.effect("the read-path effect sees the resolved user", () =>
    Effect.gen(function* () {
      const allowed = yield* canViewDeleted.pipe(
        Effect.provide(SessionContext.authenticatedLayer(resolved)),
      );
      expect(allowed).toBe(true);
    }),
  );
});

// ---------------------------------------------------------------------------
// The anonymous case is a value, not the absence of a service
// ---------------------------------------------------------------------------

describe("SessionContext.anonymousLayer", () => {
  it.effect("the same read-path effect answers false instead of failing", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        canViewDeleted.pipe(Effect.provide(SessionContext.anonymousLayer)),
      );
      expect(exit).toStrictEqual(Exit.succeed(false));
    }),
  );

  it.effect("currentUserOption is None and isAuthenticated is false", () =>
    Effect.gen(function* () {
      const program = Effect.all(
        [SessionContext.currentUserOption, SessionContext.isAuthenticated],
        {
          concurrency: 1,
        },
      );
      const [user, authenticated] = yield* program.pipe(
        Effect.provide(SessionContext.anonymousLayer),
      );
      expect(user).toStrictEqual(Option.none());
      expect(authenticated).toBe(false);
    }),
  );

  it.effect("requireCurrentUser turns the anonymous branch into NotAuthenticatedError", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        requireCurrentUser.pipe(Effect.provide(SessionContext.anonymousLayer)),
      );
      expectFailTag(exit, "NotAuthenticatedError");
      const error = yield* requireCurrentUser.pipe(
        Effect.provide(SessionContext.anonymousLayer),
        Effect.flip,
      );
      expect(error._tag).toBe("NotAuthenticatedError");
      expect(error.code).toBe("NOT_AUTHENTICATED");
    }),
  );

  it.effect("requireCurrentSession likewise", () =>
    Effect.gen(function* () {
      const error = yield* SessionContext.requireCurrentSession.pipe(
        Effect.provide(SessionContext.anonymousLayer),
        Effect.flip,
      );
      expect(error._tag).toBe("NotAuthenticatedError");
    }),
  );
});

// ---------------------------------------------------------------------------
// The "whatever my edge produced" constructor
// ---------------------------------------------------------------------------

describe("SessionContext.layer", () => {
  it.each<[string, Parameters<typeof SessionContext.layer>[0], boolean]>([
    ["a resolved session", resolved, true],
    ["an Option.some", Option.some(resolved), true],
    ["an Option.none", Option.none<Types.SessionWithUser>(), false],
  ])("normalizes %s", async (_label, input, expected) => {
    const authenticated = await Effect.runPromise(
      SessionContext.isAuthenticated.pipe(Effect.provide(SessionContext.layer(input))),
    );
    expect(authenticated).toBe(expected);
  });

  it("toOption is the same normalization, exposed", () => {
    expect(SessionContext.toOption(resolved)).toStrictEqual(Option.some(resolved));
    expect(SessionContext.toOption(Option.none())).toStrictEqual(Option.none());
  });
});

// ---------------------------------------------------------------------------
// A user with no session record
// ---------------------------------------------------------------------------

describe("SessionContext.userLayer", () => {
  it.effect("provides CurrentUser and CurrentPrincipal without inventing a session", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const user = yield* CurrentUser;
        const principal = yield* CurrentPrincipal;

        return { user, principal };
      }).pipe(Effect.provide(SessionContext.userLayer(testUser)));

      expect(result.user.id).toBe(USER_ID);
      expect(result.principal).toStrictEqual(Entity.ref("User", USER_ID));
    }),
  );
});

describe("SessionContext.userSessionLayer", () => {
  it.effect("is authenticatedLayer from the two halves an edge carries apart", () =>
    Effect.gen(function* () {
      const result = yield* MaybeCurrentSession.pipe(
        Effect.provide(SessionContext.userSessionLayer(testSession, testUser)),
      );
      expect(result).toStrictEqual(Option.some(resolved));
    }),
  );
});
