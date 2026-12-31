import { describe, expect, it } from "vite-plus/test";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Reauthentication from "./Reauthentication.ts";
import { CurrentSession } from "./SessionContext.ts";
import type { Session } from "./Types.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";

const NOW = 1_000_000_000;
const MAX_AGE = 5 * 60 * 1000;

/** A failure's `_tag`, if it failed. */
const decodeTagged = Schema.decodeUnknownSync(Schema.Struct({ _tag: Schema.String }));
const tagOf = (exit: Exit.Exit<unknown, unknown>): Option.Option<string> =>
  Option.map(Exit.findErrorOption(exit), (error) => decodeTagged(error)._tag);

const dateAt = (ms: number): DateTime.Utc => DateTime.makeUnsafe(ms);

const sessionAt = (createdAt: number, attributes: Session["attributes"] = {}): Session => ({
  id: "digest",
  userId: "u-1",
  createdAt: dateAt(createdAt),
  expiresAt: dateAt(NOW + 60_000),
  lastActivityAt: dateAt(createdAt),
  attributes,
});

describe("isRecent", () => {
  it("measures from the last proof, else from the sign-in", () => {
    const fresh = sessionAt(NOW - 1000);
    const stale = sessionAt(NOW - MAX_AGE - 1);
    expect(Reauthentication.isRecent(fresh, NOW, { maxAge: MAX_AGE })).toBe(true);
    expect(Reauthentication.isRecent(stale, NOW, { maxAge: MAX_AGE })).toBe(false);
    const reproved = sessionAt(NOW - 86_400_000, { authenticatedAt: NOW - 1000 });
    expect(Reauthentication.isRecent(reproved, NOW, { maxAge: MAX_AGE })).toBe(true);
  });

  it("never counts a machine session or an impersonation", () => {
    const machine = sessionAt(NOW, { credentialClass: "machine" });
    const impersonation = sessionAt(NOW, { impersonatedBy: "admin-1" });
    expect(Reauthentication.isRecent(machine, NOW, { maxAge: MAX_AGE })).toBe(false);
    expect(Reauthentication.isRecent(impersonation, NOW, { maxAge: MAX_AGE })).toBe(false);
  });

  it("asks for a second factor or a named method when told to", () => {
    const byPassword = sessionAt(NOW, { authenticationMethods: ["password"] });
    const byCode = sessionAt(NOW, { authenticationMethods: ["email-otp"] });
    const withTotp = sessionAt(NOW, { authenticationMethods: ["password", "totp"] });
    const opts = { maxAge: MAX_AGE, secondFactor: true };
    expect(Reauthentication.isRecent(byPassword, NOW, opts)).toBe(false);
    expect(Reauthentication.isRecent(withTotp, NOW, opts)).toBe(true);
    const bound = { maxAge: MAX_AGE, methods: ["password", "passkey"] as const };
    expect(Reauthentication.isRecent(byPassword, NOW, bound)).toBe(true);
    expect(Reauthentication.isRecent(byCode, NOW, bound)).toBe(false);
  });

  it("ignores a malformed record rather than trusting it", () => {
    const forged = sessionAt(NOW - MAX_AGE - 1, {
      authenticatedAt: "now",
      authenticationMethods: "totp",
    });
    expect(Reauthentication.isRecent(forged, NOW, { maxAge: MAX_AGE })).toBe(false);
    expect(Reauthentication.authenticationOf(forged).methods).toEqual([]);
  });
});

const run = (session: Option.Option<Session>) =>
  Effect.runSyncExit(
    Option.match(session, {
      onNone: () => Reauthentication.guardRecentSession(),
      onSome: (state) =>
        Reauthentication.guardRecentSession().pipe(Effect.provideService(CurrentSession, state)),
    }),
  );

describe("guardRecentSession", () => {
  it("lets a call with no session through", () => {
    expect(Exit.isSuccess(run(Option.none()))).toBe(true);
  });

  it("refuses a stale interactive session and leaves a machine session to the HTTP tier", () => {
    const exit = run(Option.some(sessionAt(0)));
    expectFailTag(exit, "ReauthenticationRequiredError");
    expect(tagOf(exit)).toEqual(Option.some("ReauthenticationRequiredError"));
    expect(Exit.isSuccess(run(Option.some(sessionAt(0, { credentialClass: "machine" }))))).toBe(
      true,
    );
  });
});

describe("stampAuthentication", () => {
  it("keeps the other attributes and records each method once", () => {
    expect(Reauthentication.stampAuthentication({ keep: 1 }, ["password", "password"], 42)).toEqual(
      { keep: 1, authenticationMethods: ["password"], authenticatedAt: 42 },
    );
  });
});
