import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { admin, phoneNumber, twoFactor } from "better-auth/plugins";
import { fromNow, makeAuth, rowOf, run, runExit, signUp } from "./testing/Fixtures.ts";
import { BetterAuthInstance } from "./BetterAuth.ts";
import { identifierId, rolesOf } from "./Convert.ts";
import { userStoreLayer } from "./Users.ts";

const failure = (exit: Exit.Exit<unknown, unknown>) =>
  Exit.isFailure(exit) ? Option.getOrUndefined(Exit.findErrorOption(exit)) : undefined;

describe("UserStore conformance", () => {
  const { auth } = makeAuth({
    user: {
      additionalFields: {
        role: { type: "string", required: false },
        nested: { type: "json", required: false },
      },
    },
    plugins: [],
  });
  const suite = Testing.userStoreConformance({
    seedUser: (user) =>
      Effect.tryPromise({
        try: async () => {
          const context = await auth.$context;
          await context.adapter.create({
            model: "user",
            forceAllowId: true,
            data: {
              id: user.id,
              name: user.name ?? null,
              image: user.image ?? null,
              email: `${user.id}@example.test`,
              emailVerified: false,
              createdAt: DateTime.toDateUtc(user.createdAt),
              updatedAt: DateTime.toDateUtc(user.updatedAt),
              ...user.attributes,
            },
          });
        },
        catch: (cause) => new Auth.Errors.AuthError({ message: "seeding the user failed", cause }),
      }),
  });
  const layer = userStoreLayer.pipe(Layer.provide(BetterAuthInstance.layer(auth)));
  Array.forEach(suite.cases, (testCase) => {
    it(testCase.name, () =>
      expect(Effect.runPromise(testCase.run.pipe(Effect.provide(layer)))).resolves.toBeUndefined(),
    );
  });
});

describe("UserService over BetterAuth", () => {
  const users = Effect.service(Auth.User.UserService);

  it.effect("reads a user with BetterAuth's columns as attributes, email kept off it", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { user } = yield* Effect.promise(() => signUp(auth));
      const read = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(users, (state) => state.getUser(user.id)),
        ),
      );
      expect(read).toMatchObject({ id: user.id, name: "Ada" });
      expect(read.attributes["role"]).toBe("user");
      expect(read.attributes).not.toHaveProperty("email");
      const missing = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(users, (state) => state.getUser("nobody")),
        ),
      );
      expect(failure(missing)).toBeInstanceOf(Auth.Errors.UserNotFoundError);
    }),
  );

  it.effect("updates the name and image, and declared columns only", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { user } = yield* Effect.promise(() => signUp(auth));
      const renamed = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(users, (state) =>
            state.updateUser(user.id, { name: "Grace", image: "https://x.test/g.png" }),
          ),
        ),
      );
      expect(renamed).toMatchObject({ name: "Grace", image: "https://x.test/g.png" });
      const planned = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(users, (state) => state.updateUserAttributes(user.id, { plan: "pro" })),
        ),
      );
      expect(planned.attributes["plan"]).toBe("pro");
      expect(db["user"]?.[0]?.["plan"]).toBe("pro");

      const undeclared = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(users, (state) =>
            state.updateUserAttributes(user.id, { favourite: "blue" }),
          ),
        ),
      );
      expect(failure(undeclared)).toBeInstanceOf(Auth.Errors.AuthError);
    }),
  );

  it.effect("refuses server-only and standing attributes, as the core does", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { user } = yield* Effect.promise(() => signUp(auth));
      const refused = yield* Effect.promise(() =>
        Promise.all(
          Array.map(["role", "banned", "banExpires"], (key) =>
            runExit(
              auth,
              Effect.flatMap(users, (state) =>
                state.updateUserAttributes(user.id, { [key]: "admin" }),
              ),
            ),
          ),
        ),
      );
      Array.forEach(refused, (exit) =>
        expect(failure(exit)).toBeInstanceOf(Auth.Errors.InvalidInputError),
      );
    }),
  );

  it.effect(
    "refuses the columns BetterAuth's routes refuse a client: input: false and plugin authority",
    () =>
      Effect.gen(function* () {
        const { auth, db } = makeAuth({
          plugins: [admin(), twoFactor()],
          user: {
            additionalFields: { credits: { type: "number", required: false, input: false } },
          },
        });
        db["twoFactor"] = [];
        const { user } = yield* Effect.promise(() => signUp(auth));
        const refused = yield* Effect.promise(() =>
          Promise.all(
            Array.map(
              [{ twoFactorEnabled: false }, { credits: 1_000_000 }, { banReason: "x" }],
              (attributes) =>
                runExit(
                  auth,
                  Effect.flatMap(users, (state) => state.updateUserAttributes(user.id, attributes)),
                ),
            ),
          ),
        );
        Array.forEach(refused, (exit) =>
          expect(failure(exit)).toBeInstanceOf(Auth.Errors.InvalidInputError),
        );
      }),
  );

  it.effect("keeps a Date column unwritten when an unrelated attribute changes", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { user } = yield* Effect.promise(() => signUp(auth));
      const row = rowOf(db, "user");
      const expires = fromNow(60_000);
      row["banExpires"] = expires;
      yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(users, (state) => state.updateUserAttributes(user.id, { plan: "pro" })),
        ),
      );
      expect(row["banExpires"]).toEqual(expires);
    }),
  );

  it.effect(
    "writes a whole user through UserServiceStore.update: changed columns only, undeclared refused",
    () =>
      Effect.gen(function* () {
        const { auth, db } = makeAuth();
        const { user } = yield* Effect.promise(() => signUp(auth));
        const stores = Effect.service(Auth.User.UserServiceStore);
        const updatedAt = DateTime.makeUnsafe("2026-12-01T00:00:00.000Z");
        const current = yield* Effect.promise(() =>
          run(
            auth,
            Effect.flatMap(users, (state) => state.getUser(user.id)),
          ),
        );
        const unchanged = yield* Effect.promise(() =>
          run(
            auth,
            Effect.flatMap(stores, (state) => state.update({ ...current, updatedAt })),
          ),
        );
        expect(unchanged).toEqual(current);
        const renamed = yield* Effect.promise(() =>
          run(
            auth,
            Effect.flatMap(stores, (state) =>
              state.update({
                ...current,
                name: "Grace",
                updatedAt,
                attributes: { ...current.attributes, plan: "pro" },
              }),
            ),
          ),
        );
        expect(renamed).toMatchObject({ name: "Grace", updatedAt, attributes: { plan: "pro" } });
        expect(rowOf(db, "user")["updatedAt"]).toEqual(DateTime.toDateUtc(updatedAt));
        const undeclared = yield* Effect.promise(() =>
          runExit(
            auth,
            Effect.flatMap(stores, (state) =>
              state.update({
                ...current,
                updatedAt,
                attributes: { ...current.attributes, favourite: "blue" },
              }),
            ),
          ),
        );
        expect(failure(undeclared)).toBeInstanceOf(Auth.Errors.AuthError);
        const missing = yield* Effect.promise(() =>
          runExit(
            auth,
            Effect.flatMap(stores, (state) =>
              state.update({ ...current, id: "nobody", updatedAt }),
            ),
          ),
        );
        expect(failure(missing)).toBeInstanceOf(Auth.Errors.AuthError);
      }),
  );

  it.effect("deletes the user, its sessions and its accounts", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const firstPromiseResult = yield* Effect.promise(() => signUp(auth));
      const secondPromiseResult = yield* Effect.promise(() => signUp(auth));
      yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(users, (state) => state.deleteUser(firstPromiseResult.user.id)),
        ),
      );
      expect(db["user"]?.map((row) => row["id"])).toEqual([secondPromiseResult.user.id]);
      expect(db["session"]?.map((row) => row["userId"])).toEqual([secondPromiseResult.user.id]);
      expect(db["account"]?.map((row) => row["userId"])).toEqual([secondPromiseResult.user.id]);
    }),
  );
});

describe("IdentifierStore over BetterAuth", () => {
  const identifiers = Effect.service(Auth.Identifier.IdentifierStore);

  it.effect("derives the email and username identifiers with deterministic ids", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { user, email } = yield* Effect.promise(() => signUp(auth));
      const context = yield* Effect.promise(() => auth.$context);
      yield* Effect.promise(() => context.internalAdapter.updateUser(user.id, { username: "ada" }));
      const listed = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) => state.listByUser(user.id)),
        ),
      );
      expect(listed.map((item) => [item.id, item.type, item.value, item.verified])).toEqual([
        [identifierId(user.id, "email"), "email", email, false],
        [identifierId(user.id, "username"), "username", "ada", true],
      ]);
      const byEmail = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            Auth.Identifier.lookupIdentifier(state, "email", email),
          ),
        ),
      );
      expect(Option.getOrUndefined(byEmail)?.userId).toBe(user.id);
      const byUsername = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            Auth.Identifier.lookupIdentifier(state, "username", "ada"),
          ),
        ),
      );
      expect(Option.getOrUndefined(byUsername)?.userId).toBe(user.id);
      const none = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            Auth.Identifier.lookupIdentifier(state, "phone", "+15550100"),
          ),
        ),
      );
      expect(Option.isNone(none)).toBe(true);
    }),
  );

  it.effect("derives and finds the phoneNumber() plugin's number, and verifies it", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth({ plugins: [phoneNumber()] });
      const { user } = yield* Effect.promise(() => signUp(auth));
      const context = yield* Effect.promise(() => auth.$context);
      yield* Effect.promise(() =>
        context.internalAdapter.updateUser(user.id, { phoneNumber: "+15550100" }),
      );
      const found = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            Auth.Identifier.lookupIdentifier(state, "phone", "+15550100"),
          ),
        ),
      );
      expect(Option.getOrUndefined(found)).toMatchObject({
        id: identifierId(user.id, "phone"),
        verified: false,
      });
      const verified = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            state.setVerified(identifierId(user.id, "phone"), DateTime.nowUnsafe()),
          ),
        ),
      );
      expect(Option.getOrUndefined(verified)?.verified).toBe(true);
      // Without the username() plugin there is no column to look a username up by.
      const none = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            Auth.Identifier.lookupIdentifier(state, "username", "ada"),
          ),
        ),
      );
      expect(Option.isNone(none)).toBe(true);
    }),
  );

  it.effect("marks the email verified", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { user } = yield* Effect.promise(() => signUp(auth));
      const verified = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            state.setVerified(identifierId(user.id, "email"), DateTime.nowUnsafe()),
          ),
        ),
      );
      expect(Option.getOrUndefined(verified)?.verified).toBe(true);
      expect(db["user"]?.[0]?.["emailVerified"]).toBe(true);
      const unknown = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) =>
            state.setVerified("not-derived", DateTime.nowUnsafe()),
          ),
        ),
      );
      expect(Option.isNone(unknown)).toBe(true);
    }),
  );

  it.effect("refuses every write that would skip BetterAuth's verification", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { user, email } = yield* Effect.promise(() => signUp(auth));
      const [current] = yield* Effect.promise(() =>
        run(
          auth,
          Effect.flatMap(identifiers, (state) => state.listByUser(user.id)),
        ),
      );
      assert(current !== undefined, "the email identifier is derived");
      const next = { ...current, id: "other", value: "attacker@example.test" };
      const create = yield* Effect.promise(() =>
        runExit(
          auth,
          Effect.flatMap(identifiers, (state) => state.create(next)),
        ),
      );
      expect(failure(create)).toBeInstanceOf(Auth.Identifier.IdentifierRefusedError);
      const writes: ReadonlyArray<
        (
          s: typeof Auth.Identifier.IdentifierStore.Service,
        ) => Effect.Effect<unknown, Auth.Errors.AuthError>
      > = [
        (state) => state.replace(current, next),
        (state) => state.delete(current.id),
        (state) => state.deleteByUser(user.id),
      ];
      const refused = yield* Effect.promise(() =>
        Promise.all(
          Array.map(writes, (write) => runExit(auth, Effect.flatMap(identifiers, write))),
        ),
      );
      Array.forEach(refused, (exit) => expect(failure(exit)).toBeInstanceOf(Auth.Errors.AuthError));
      expect(db["user"]?.[0]?.["email"]).toBe(email);
    }),
  );
});

const user = (role: Auth.Types.Json): Auth.Types.User => ({
  id: "u",
  createdAt: DateTime.makeUnsafe(0),
  updatedAt: DateTime.makeUnsafe(0),
  attributes: { role },
});

describe("rolesOf", () => {
  it("splits the admin plugin's comma-separated roles", () => {
    expect(rolesOf(user("admin, user"))).toEqual(["admin", "user"]);
    expect(rolesOf(user("admin"))).toEqual(["admin"]);
    expect(rolesOf(user(",,"))).toEqual([]);
    expect(rolesOf(user(null))).toEqual([]);
  });
});
