import { assert, describe, expect, it } from "vite-plus/test";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { twoFactor, username } from "better-auth/plugins";
import { makeAuth, requestWith, rowOf, run, runExit, signUp } from "./testing/Fixtures.ts";
import { BetterAuthCredentials } from "./Credentials.ts";
import { BetterAuthSessions } from "./Session.ts";

const credentials = Effect.service(BetterAuthCredentials);
const headers = () => new Headers();

const failure = (exit: Exit.Exit<unknown, unknown>) =>
  Exit.isFailure(exit) ? Option.getOrUndefined(Exit.findErrorOption(exit)) : undefined;

/** Headers from a client at `ip`, as a proxy forwards them. */
const from = (ip: string) => new Headers({ "x-forwarded-for": ip });

const cookieHeader = (setCookie: ReadonlyArray<string>) =>
  setCookie.map((line) => line.split(";")[0]).join("; ");

describe("BetterAuthCredentials", () => {
  it("signs up and in, answering a Set-Cookie the lookup resolves", async () => {
    const { auth } = makeAuth();
    const email = "ada@example.test";
    const password = "correct horse battery";
    const up = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signUpEmail({ headers: headers(), email, password, name: "Ada" }),
      ),
    );
    expect(up.status).toBe("signed-in");
    const signedIn = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: headers(), email, password }),
      ),
    );
    assert(signedIn.status !== "second-factor", "no second factor is enrolled");
    const lookup = await run(
      auth,
      Effect.flatMap(Effect.service(BetterAuthSessions), (state) =>
        state.lookup(requestWith({ cookie: cookieHeader(signedIn.setCookie) })),
      ),
    );
    assert(Option.isSome(lookup.session));
    expect(lookup.session.value.user.id).toBe(signedIn.user.id);
  });

  it("maps a wrong password, a taken email and an unverified email to typed errors", async () => {
    const { auth } = makeAuth({
      emailAndPassword: { enabled: true, requireEmailVerification: true },
    });
    const email = "ada@example.test";
    const password = "correct horse battery";
    const up = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signUpEmail({ headers: headers(), email, password, name: "Ada" }),
      ),
    );
    expect(up.status).toBe("pending-verification");
    expect(up.setCookie).toEqual([]);

    // BetterAuth answers a duplicate sign-up like a fresh one when it requires
    // verification, so the address is not revealed.
    const again = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signUpEmail({ headers: headers(), email, password, name: "A" }),
      ),
    );
    expect(again.status).toBe("pending-verification");
    const { auth: open } = makeAuth();
    await signUp(open, email);
    const taken = await runExit(
      open,
      Effect.flatMap(credentials, (current) =>
        current.signUpEmail({ headers: headers(), email, password, name: "A" }),
      ),
    );
    expect(failure(taken)).toBeInstanceOf(Auth.Errors.EmailInUseError);

    const wrong = await runExit(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: headers(), email, password: "not the password" }),
      ),
    );
    expect(failure(wrong)).toBeInstanceOf(Auth.Errors.InvalidCredentialsError);

    const unverified = await runExit(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: headers(), email, password }),
      ),
    );
    expect(failure(unverified)).toBeInstanceOf(Auth.Errors.EmailNotVerifiedError);
  });

  it("signs in by username with the username() plugin, and fails without it", async () => {
    const { auth } = makeAuth();
    const { user, password } = await signUp(auth);
    const context = await auth.$context;
    await context.internalAdapter.updateUser(user.id, { username: "ada" });
    const signedIn = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInUsername({ headers: headers(), username: "ada", password }),
      ),
    );
    expect(signedIn.status).toBe("signed-in");
    const wrong = await runExit(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInUsername({ headers: headers(), username: "ada", password: "nope nope nope" }),
      ),
    );
    expect(failure(wrong)).toBeInstanceOf(Auth.Errors.InvalidCredentialsError);

    const { auth: plain } = makeAuth({ plugins: [] });
    const missing = await runExit(
      plain,
      Effect.flatMap(credentials, (current) =>
        current.signInUsername({ headers: headers(), username: "ada", password }),
      ),
    );
    expect(failure(missing)).toBeInstanceOf(Auth.Errors.AuthError);
  });

  it("answers second-factor, with no user, for a sign-in the twoFactor() plugin holds", async () => {
    const { auth, db } = makeAuth({ plugins: [username(), twoFactor()] });
    db["twoFactor"] = [];
    const { user, email, password } = await signUp(auth);
    const row = rowOf(db, "user", (input) => input["id"] === user.id);
    row["twoFactorEnabled"] = true;
    const held = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: headers(), email, password }),
      ),
    );
    expect(held.status).toBe("second-factor");
    expect(held).not.toHaveProperty("user");
    expect(
      held.setCookie.some(
        (line) => line.includes("session_token=;") || line.includes("two_factor"),
      ),
    ).toBe(true);
  });

  it("signs out, clearing the cookie and deleting the session", async () => {
    const { auth, db } = makeAuth();
    const { cookie } = await signUp(auth);
    const cleared = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signOut({ headers: new Headers({ cookie }) }),
      ),
    );
    expect(cleared.some((line) => line.startsWith("better-auth.session_token=;"))).toBe(true);
    expect(db["session"]).toHaveLength(0);
  });
});

describe("BetterAuthCredentials through BetterAuth's router", () => {
  it("is rate limited by BetterAuth's own limiter, per client address", async () => {
    const { auth } = makeAuth({
      rateLimit: { enabled: true, window: 60, max: 3, customRules: {} },
    });
    const { email } = await signUp(auth);
    const attempts = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        Effect.forEach(
          Array.range(1, 6),
          () =>
            Effect.exit(
              current.signInEmail({ headers: from("203.0.113.7"), email, password: "wrong" }),
            ),
          { concurrency: 1 },
        ),
      ),
    );
    const errors = attempts.map(failure);
    expect(
      errors.slice(0, 3).every((error) => error instanceof Auth.Errors.InvalidCredentialsError),
    ).toBe(true);
    expect(
      errors
        .slice(3)
        .map((error) => (error instanceof Auth.Errors.AuthError ? error.message : error)),
    ).toEqual(Array.replicate("BetterAuth rate limit exceeded", 3));
    const other = await runExit(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: from("198.51.100.9"), email, password: "wrong" }),
      ),
    );
    expect(failure(other)).toBeInstanceOf(Auth.Errors.InvalidCredentialsError);
  });

  it("refuses a cookie-bearing call from an untrusted origin (login and sign-out CSRF)", async () => {
    const { auth, db } = makeAuth({
      advanced: { disableOriginCheck: false },
      trustedOrigins: ["https://app.example"],
    });
    const { cookie, email, password } = await signUp(auth);
    const forged = new Headers({ cookie, origin: "https://evil.example" });
    const signOut = await runExit(
      auth,
      Effect.flatMap(credentials, (current) => current.signOut({ headers: forged })),
    );
    expect(failure(signOut)).toBeInstanceOf(Auth.Errors.AuthError);
    expect(db["session"]).toHaveLength(1);
    const signIn = await runExit(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: forged, email, password }),
      ),
    );
    expect(failure(signIn)).toBeInstanceOf(Auth.Errors.AuthError);

    const trusted = await run(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signOut({ headers: new Headers({ cookie, origin: "https://app.example" }) }),
      ),
    );
    expect(trusted.length).toBeGreaterThan(0);
    expect(db["session"]).toHaveLength(0);
  });

  it("needs BetterAuth's baseURL to address its router", async () => {
    const { auth } = makeAuth({ baseURL: "" });
    const exit = await runExit(
      auth,
      Effect.flatMap(credentials, (current) =>
        current.signInEmail({ headers: headers(), email: "a@example.test", password: "x" }),
      ),
    );
    expect(failure(exit)).toBeInstanceOf(Auth.Errors.AuthError);
  });
});
