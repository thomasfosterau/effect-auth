import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import { EmailPasswordStore } from "./email/EmailPassword.ts";
import { type AuthenticateAttempt, makePlugin, Hooks } from "./Hooks.ts";
import { PasswordHasher } from "./password/Password.ts";
import { ReauthenticationService } from "./ReauthenticationService.ts";
import { SessionStore } from "./SessionStore.ts";
import {
  memoryEmailPasswordStore,
  memorySessionStore,
  memoryUserTable,
} from "./testing/MemoryStores.ts";
import type { Session } from "./Types.ts";

/** A failure's `_tag`, if it failed. */
const decodeTagged = Schema.decodeUnknownSync(Schema.Struct({ _tag: Schema.String }));
const tagOf = (exit: Exit.Exit<unknown, unknown>): Option.Option<string> =>
  Option.map(Exit.findErrorOption(exit), (error) => decodeTagged(error)._tag);

const PASSWORD = "correct horse battery staple";

const fakeHasher: typeof PasswordHasher.Service = {
  algorithm: "fake",
  hash: (password) => Effect.succeed({ hash: `fake:${password}`, algorithm: "fake" }),
  verify: (password, hash) => Effect.succeed(hash === `fake:${password}`),
};

const setup = (attributes: Session["attributes"] = {}) => {
  const sessions = MutableHashMap.empty<string, Session>();
  const session: Session = {
    id: "digest-1",
    userId: "u-1",
    createdAt: DateTime.makeUnsafe(0),
    expiresAt: DateTime.makeUnsafe("2999-01-01T00:00:00Z"),
    lastActivityAt: DateTime.makeUnsafe(0),
    attributes: { keep: "me", ...attributes },
  };
  MutableHashMap.set(sessions, session.id, session);
  const table = memoryUserTable();
  MutableHashMap.set(table.passwordHashes, "u-1", `fake:${PASSWORD}`);
  const attempts: Array<AuthenticateAttempt> = [];
  const hooks = makePlugin({
    beforeAuthenticate: (attempt) => Effect.sync(() => (attempts.push(attempt), attempt)),
  }).pipe(Layer.provide(Hooks.Unthrottled));
  const layer = ReauthenticationService.layer.pipe(
    Layer.provide(
      Layer.mergeAll(
        Layer.succeed(SessionStore, memorySessionStore(sessions)),
        Layer.succeed(EmailPasswordStore, memoryEmailPasswordStore(table)),
        Layer.succeed(PasswordHasher, fakeHasher),
        hooks,
      ),
    ),
  );
  const reauthenticate = (target: Session, password: string) =>
    Effect.runPromiseExit(
      Effect.flatMap(Effect.service(ReauthenticationService), (service) =>
        service.reauthenticate(target, { method: "password", password }),
      ).pipe(Effect.provide(layer)),
    );
  return { sessions, session, attempts, reauthenticate };
};

describe("ReauthenticationService", () => {
  it.effect("records a correct password on the stored session and keeps its attributes", () =>
    Effect.gen(function* () {
      const { sessions, session, attempts, reauthenticate } = setup();
      const exit = yield* Effect.promise(() => reauthenticate(session, PASSWORD));
      expect(Exit.isSuccess(exit)).toBe(true);
      const stored = Option.map(
        MutableHashMap.get(sessions, session.id),
        (state) => state.attributes,
      );
      expect(Option.getOrUndefined(stored)).toMatchObject({
        keep: "me",
        authenticationMethods: ["password"],
        authenticatedAt: expect.any(Number),
      });
      expect(attempts.map((attempt) => attempt.method)).toEqual(["email-password"]);
    }),
  );

  it.effect("counts a wrong password as a guess and changes nothing", () =>
    Effect.gen(function* () {
      const { sessions, session, attempts, reauthenticate } = setup();
      const exit = yield* Effect.promise(() => reauthenticate(session, "wrong"));
      expect(tagOf(exit)).toEqual(Option.some("InvalidCredentialsError"));
      expect(attempts).toHaveLength(1);
      expect(
        Option.getOrUndefined(
          Option.map(MutableHashMap.get(sessions, session.id), (state) => state.attributes),
        ),
      ).toEqual({ keep: "me" });
    }),
  );

  it.effect("does not bring back a session revoked during the proof", () =>
    Effect.gen(function* () {
      const { sessions, session, reauthenticate } = setup();
      MutableHashMap.remove(sessions, session.id);
      const exit = yield* Effect.promise(() => reauthenticate(session, PASSWORD));
      expect(tagOf(exit)).toEqual(Option.some("SessionNotFoundError"));
      expect(MutableHashMap.has(sessions, session.id)).toBe(false);
    }),
  );

  it.each([
    ["an impersonation", { impersonatedBy: "admin-1" }, "ImpersonationForbiddenError"],
    ["a machine session", { credentialClass: "machine" }, "InteractiveSessionRequiredError"],
  ])("refuses %s before checking anything", async (_, attributes, tag) => {
    const { session, attempts, reauthenticate } = setup(attributes);
    const exit = await reauthenticate(session, PASSWORD);
    expect(tagOf(exit)).toEqual(Option.some(tag));
    expect(attempts).toHaveLength(0);
  });
});
