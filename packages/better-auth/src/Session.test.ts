import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import { fromNow, makeAuth, requestWith, rowOf, run, runExit, signUp } from "./testing/Fixtures.ts";
import { BetterAuthInstance } from "./BetterAuth.ts";
import { BetterAuthSessions, credentialConfig } from "./Session.ts";

const failureTag = (exit: Exit.Exit<unknown, unknown>) =>
  Exit.isFailure(exit) ? Option.getOrUndefined(Exit.findErrorOption(exit)) : undefined;

/** Makes every read of BetterAuth's session table throw, as a failed adapter does. */
const breakSessionTable = (db: ReturnType<typeof makeAuth>["db"]) =>
  Object.defineProperty(db, "session", {
    get: () => {
      throw new TypeError("database down");
    },
  });

describe("BetterAuthSessions.lookup", () => {
  it.effect("resolves a signed-in cookie to the session and user, named by the stored id", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { cookie, token, user } = yield* Effect.promise(() => signUp(auth));
      const lookup = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith({ cookie })),
          ),
        ),
      );
      assert(Option.isSome(lookup.session));
      const found = lookup.session.value;
      expect(found.user.id).toBe(user.id);
      expect(found.user.name).toBe("Ada");
      expect(found.session.userId).toBe(user.id);
      expect(found.session.id).not.toBe(token);
      expect(found.session).not.toHaveProperty("token");
      expect(Record.values(found.session.attributes)).not.toContain(token);
      expect(Auth.Types.sessionCredentialClass(found.session)).toBe("interactive");
    }),
  );

  it.effect("is anonymous without a cookie, and for a cookie whose signature does not verify", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { token } = yield* Effect.promise(() => signUp(auth));
      const anonymous = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith({})),
          ),
        ),
      );
      expect(Option.isNone(anonymous.session)).toBe(true);
      const forged = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith({ cookie: `better-auth.session_token=${token}.forged` })),
          ),
        ),
      );
      expect(Option.isNone(forged.session)).toBe(true);
    }),
  );

  it.effect("marks a bearer caller as a machine credential", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { cookie } = yield* Effect.promise(() => signUp(auth));
      // The bearer plugin takes the signed cookie value as the bearer token.
      const signed = decodeURIComponent(cookie.split("=").slice(1).join("="));
      const lookup = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith({ authorization: `Bearer ${signed}` })),
          ),
        ),
      );
      assert(Option.isSome(lookup.session));
      expect(Auth.Types.sessionCredentialClass(lookup.session.value.session)).toBe("machine");
    }),
  );

  it.effect("reads a banned user as anonymous, until the ban expires", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { cookie, user } = yield* Effect.promise(() => signUp(auth));
      const row = rowOf(db, "user", (input) => input["id"] === user.id);
      row["banned"] = true;
      const lookup = (headers: Record<string, string>) =>
        run(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith(headers)),
          ),
        );
      expect(Option.isNone((yield* Effect.promise(() => lookup({ cookie }))).session)).toBe(true);
      row["banExpires"] = fromNow(-1000);
      expect(Option.isSome((yield* Effect.promise(() => lookup({ cookie }))).session)).toBe(true);
    }),
  );

  it.effect("relays BetterAuth's Set-Cookie when it slides the session", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth({ session: { updateAge: 0 } });
      const { cookie } = yield* Effect.promise(() => signUp(auth));
      const row = rowOf(db, "session");
      row["updatedAt"] = fromNow(-60_000);
      const lookup = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith({ cookie })),
          ),
        ),
      );
      expect(Option.isSome(lookup.session)).toBe(true);
      expect(lookup.setCookie.some((line) => line.startsWith("better-auth.session_token="))).toBe(
        true,
      );
    }),
  );

  it.effect("is a fault, never anonymous, when BetterAuth's adapter fails", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { cookie } = yield* Effect.promise(() => signUp(auth));
      breakSessionTable(db);
      const exit = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
            state.lookup(requestWith({ cookie })),
          ),
        ),
      );
      expect(failureTag(exit)).toBeInstanceOf(Auth.Errors.AuthError);
    }),
  );
});

describe("credentialConfig", () => {
  it.effect("names BetterAuth's cookie as the instance sets it, plain over http", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const config = credentialConfig(yield* Effect.promise(() => auth.$context));
      expect(Auth.SessionCookies.cookieNames(config).session).toBe("better-auth.session_token");
    }),
  );

  it.effect(
    "names the __Secure- cookie over https and a custom prefix, with no __Host- prefix",
    () =>
      Effect.gen(function* () {
        const { auth } = makeAuth({
          baseURL: "https://app.example.test",
          advanced: { cookiePrefix: "app" },
        });
        const config = credentialConfig(yield* Effect.promise(() => auth.$context));
        expect(Auth.SessionCookies.cookieNames(config).session).toBe("__Secure-app.session_token");
      }),
  );

  it.effect("lets the cookieless skip see a signed-in request and skip an anonymous one", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { cookie } = yield* Effect.promise(() => signUp(auth));
      const config = yield* Effect.promise(() =>
        run(
          auth,
          Effect.map(Effect.service(BetterAuthSessions), (state) => state.credentialConfig),
        ),
      );
      const detect = (headers: Record<string, string>) =>
        Auth.SessionResolution.detectCredential(
          Auth.SessionResolution.fromRequest(requestWith(headers)),
          config,
        ).present;
      expect(detect({ cookie })).toBe(true);
      expect(detect({ cookie: "other=1" })).toBe(false);
    }),
  );
});

describe("SessionService over BetterAuth", () => {
  const sessions = Effect.service(Auth.SessionService.SessionService);

  it.effect("validates a raw token, and refuses an unknown, expired or banned one", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { token, user } = yield* Effect.promise(() => signUp(auth));
      const valid = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) => state.validateSession(token)),
        ),
      );
      expect(valid.user.id).toBe(user.id);
      expect(valid.session.id).not.toBe(token);

      const unknown = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(sessions, (state) => state.validateSession("nope")),
        ),
      );
      expect(failureTag(unknown)).toBeInstanceOf(Auth.Errors.SessionNotFoundError);

      const userRow = rowOf(db, "user");
      userRow["banned"] = true;
      const banned = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(sessions, (state) => state.validateSession(token)),
        ),
      );
      expect(failureTag(banned)).toBeInstanceOf(Auth.Errors.UserBannedError);
      userRow["banned"] = false;

      const sessionRow = rowOf(db, "session");
      sessionRow["expiresAt"] = fromNow(-1000);
      const expired = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(sessions, (state) => state.validateSession(token)),
        ),
      );
      expect(failureTag(expired)).toBeInstanceOf(Auth.Errors.SessionExpiredError);
    }),
  );

  it.effect("lists only live sessions, and revokes by stored id or all but one", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const first = yield* Effect.promise(() => signUp(auth));
      const second = yield* Effect.promise(() =>
        auth.api.signInEmail({
          body: { email: first.email, password: first.password },
        }),
      );
      const third = yield* Effect.promise(() =>
        auth.api.signInEmail({
          body: { email: first.email, password: first.password },
        }),
      );
      const userId = first.user.id;
      const stale = rowOf(db, "session", (row) => row["token"] === third.token);
      stale["expiresAt"] = fromNow(-1000);

      const listed = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) => state.listSessions(userId)),
        ),
      );
      expect(listed).toHaveLength(2);

      const keep = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) => state.validateSession(first.token)),
        ),
      );
      expect(
        yield* Effect.promise(() =>
          run(
            auth,
            Effect.flatMap(sessions, (state) => state.revokeSessionById(userId, "no-such-id")),
          ),
        ),
      ).toBe(false);
      expect(
        yield* Effect.promise(() =>
          run(
            auth,
            Effect.flatMap(sessions, (state) =>
              state.revokeSessionById("someone-else", keep.session.id),
            ),
          ),
        ),
      ).toBe(false);

      yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) => state.revokeOtherSessions(userId, keep.session.id)),
        ),
      );
      expect(db["session"]?.map((row) => row["token"])).toEqual([first.token]);
      expect(second.token).not.toBe(first.token);

      expect(
        yield* Effect.promise(() =>
          run(
            auth,
            Effect.flatMap(sessions, (state) => state.revokeSessionById(userId, keep.session.id)),
          ),
        ),
      ).toBe(true);
      expect(db["session"]).toHaveLength(0);
    }),
  );

  it.effect("invalidates one session by token, and every session of a user", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const firstPromiseResult = yield* Effect.promise(() => signUp(auth));
      const secondPromiseResult = yield* Effect.promise(() => signUp(auth));
      yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) => state.invalidateSession(firstPromiseResult.token)),
        ),
      );
      expect(db["session"]?.map((row) => row["token"])).toEqual([secondPromiseResult.token]);
      yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) =>
            state.invalidateUserSessions(secondPromiseResult.user.id),
          ),
        ),
      );
      expect(db["session"]).toHaveLength(0);
    }),
  );

  it.effect("writes declared session columns only, by stored id", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { token } = yield* Effect.promise(() => signUp(auth));
      const { session } = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) => state.validateSession(token)),
        ),
      );
      const updated = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(sessions, (state) =>
            state.setSessionAttributes(session.id, { device: "laptop" }),
          ),
        ),
      );
      expect(updated.attributes["device"]).toBe("laptop");
      expect(updated.id).toBe(session.id);

      const refused = yield* Effect.promise(() =>
        Promise.all(
          Array.map(["undeclared", "userId", "token", "impersonatedBy", "expiresAt"], (key) =>
            runExit(
              auth,
              Effect.flatMap(sessions, (state) =>
                state.setSessionAttributes(session.id, { [key]: "x" }),
              ),
            ),
          ),
        ),
      );
      Array.forEach(refused, (exit) =>
        expect(failureTag(exit)).toBeInstanceOf(Auth.Errors.AuthError),
      );
      const missing = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(sessions, (state) =>
            state.setSessionAttributes("no-such-id", { device: "x" }),
          ),
        ),
      );
      expect(failureTag(missing)).toBeInstanceOf(Auth.Errors.SessionNotFoundError);
    }),
  );

  it.effect("refuses to create a session: BetterAuth's routes issue them", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { user } = yield* Effect.promise(() => signUp(auth));
      const exit = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(sessions, (state) => state.createSession(user.id)),
        ),
      );
      expect(failureTag(exit)).toBeInstanceOf(Auth.Errors.AuthError);
    }),
  );
});

describe("BetterAuthInstance.layer", () => {
  it.effect("takes a plugin-augmented instance, typed structurally", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const context = yield* Effect.provide(
        Effect.service(BetterAuthInstance),
        BetterAuthInstance.layer(auth),
      );
      expect(context.context.tables["user"]?.fields).toHaveProperty("role");
    }),
  );
});
