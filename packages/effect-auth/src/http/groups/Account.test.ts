import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as HttpServer from "../HttpServer.ts";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { EmailSender } from "../../Delivery.ts";
import { asSameOriginBrowser } from "../../testing/SameOriginBrowser.ts";
import {
  handlerFor,
  signUp,
  getRequest,
  asCookie,
  collectionBody,
  makeFixture,
  authRequest,
  PW,
  authBody,
  UserIdBody,
  sessionIdFromSetCookie,
  deleteRequest,
  IdListBody,
  metaBody,
  previousTotpFor,
  totpFor,
  UserEmailBody,
  CURRENT_SESSION,
  TotpEnrollmentBody,
  firstValue,
  signIn,
  sessionBody,
  UserEmailVerifiedBody,
} from "../../testing/HttpFixture.ts";

const SecondFactorBody = Schema.Struct({
  secondFactor: Schema.optional(Schema.Struct({ token: Schema.String })),
});

describe("identifier endpoints", () => {
  it.effect("lists the signed-in user's identifiers", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() => handler(getRequest("/identifiers", asCookie(sid))));
      expect(res.status).toBe(200);
      const list = yield* Effect.promise(() =>
        collectionBody(
          res,
          Schema.Array(
            Schema.Struct({
              id: Schema.String,
              kind: Schema.String,
              value: Schema.String,
              verified: Schema.Boolean,
              createdAt: Schema.Finite,
            }),
          ),
        ),
      );
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ kind: "email", value: "a@b.com", verified: false });
    }),
  );

  it.effect("requires authentication to list identifiers", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(getRequest("/identifiers")));
      expect(res.status).toBe(401);
    }),
  );

  it.effect("deletes an identifier but refuses foreign, unknown, and last ones", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(up.status).toBe(201);
      const userId = (yield* Effect.promise(() => authBody(up, UserIdBody))).user.id;
      const sid = sessionIdFromSetCookie(up);
      fixture.registerUsername(userId, "cooluser");
      const otherSid = yield* Effect.promise(() => signUp(handler, "other@b.com"));

      const listRes = yield* Effect.promise(() =>
        handler(getRequest("/identifiers", asCookie(sid))),
      );
      const list = yield* Effect.promise(() =>
        collectionBody(
          listRes,
          Schema.Array(Schema.Struct({ id: Schema.String, kind: Schema.String })),
        ),
      );
      expect(list).toHaveLength(2);
      const username = list.find((identifier) => identifier.kind === "username");
      const email = list.find((identifier) => identifier.kind === "email");
      assert(username !== undefined && email !== undefined, "both identifiers are listed");

      // Another user cannot delete an identifier they do not own.
      const foreign = yield* Effect.promise(() =>
        handler(deleteRequest(`/identifiers/${username.id}`, asCookie(otherSid))),
      );
      expect(foreign.status).toBe(404);

      // Unknown ids get the same 404 (anti-enumeration).
      const unknown = yield* Effect.promise(() =>
        handler(deleteRequest("/identifiers/nope", asCookie(sid))),
      );
      expect(unknown.status).toBe(404);

      // The owner deletes their username identifier.
      const deleted = yield* Effect.promise(() =>
        handler(deleteRequest(`/identifiers/${username.id}`, asCookie(sid))),
      );
      expect(deleted.status).toBe(204);
      const after = yield* Effect.promise(() => handler(getRequest("/identifiers", asCookie(sid))));
      const remaining = yield* Effect.promise(() => collectionBody(after, IdListBody));
      expect(remaining.map((identifier) => identifier.id)).toEqual([email.id]);

      // The account's only remaining identifier cannot be deleted.
      const last = yield* Effect.promise(() =>
        handler(deleteRequest(`/identifiers/${email.id}`, asCookie(sid))),
      );
      expect(last.status).toBe(403);
    }),
  );

  it("tells a removed address it was removed, through the EmailSender in context", async () => {
    const fixture = makeFixture();
    const sent: Array<{ readonly to: string; readonly purpose: string }> = [];
    const handler = asSameOriginBrowser(
      HttpServer.make({
        services: Layer.merge(
          fixture.services,
          Layer.succeed(EmailSender)({
            send: ({ to, purpose }) => Effect.sync(() => void sent.push({ to, purpose })),
          }),
        ),
        ipRateLimit: false,
        cookie: { secure: false },
      }).handler,
    );
    const up = await handler(authRequest("sign-up", { email: "a@b.com", password: PW }));
    const userId = (await authBody(up, UserIdBody)).user.id;
    const sid = sessionIdFromSetCookie(up);
    fixture.registerUsername(userId, "cooluser");
    const list = await collectionBody(
      await handler(getRequest("/identifiers", asCookie(sid))),
      Schema.Array(Schema.Struct({ id: Schema.String, kind: Schema.String })),
    );
    const email = list.find((identifier) => identifier.kind === "email");
    assert(email !== undefined, "the email is listed");
    sent.length = 0;

    const deleted = await handler(deleteRequest(`/identifiers/${email.id}`, asCookie(sid)));
    expect(deleted.status).toBe(204);
    expect(sent).toEqual([{ to: "a@b.com", purpose: "identifier-removed" }]);
  });

  it("never leaves an account with no identifier when its last two are removed at once", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture);
    const up = await handler(authRequest("sign-up", { email: "a@b.com", password: PW }));
    const userId = (await authBody(up, UserIdBody)).user.id;
    const sid = sessionIdFromSetCookie(up);
    fixture.registerUsername(userId, "cooluser");
    const ids = (
      await collectionBody(await handler(getRequest("/identifiers", asCookie(sid))), IdListBody)
    ).map((identifier) => identifier.id);
    expect(ids).toHaveLength(2);

    const statuses = await Promise.all(
      ids.map((id) => handler(deleteRequest(`/identifiers/${id}`, asCookie(sid)))),
    ).then((responses) =>
      responses.map((response) => response.status).toSorted((first, index) => first - index),
    );
    const left = await collectionBody(
      await handler(getRequest("/identifiers", asCookie(sid))),
      IdListBody,
    );
    expect(statuses).toEqual([204, 403]);
    expect(left).toHaveLength(1);
  });

  it.effect("requires authentication to delete an identifier", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(deleteRequest("/identifiers/some-id")));
      expect(res.status).toBe(401);
    }),
  );
});

describe("multi-factor", () => {
  it("enables, confirms, gates sign-in, and redeems a TOTP challenge", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "2fa@example.com");
    fixture.verifyAddress("2fa@example.com");

    // Wrong password cannot enable.
    const denied = await handler(
      authRequest("enable-mfa", { password: "wrong-password" }, asCookie(sid)),
    );
    expect(denied.status).toBe(400);

    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    expect(enable.status).toBe(201);
    const enrollment = await metaBody(
      enable,
      Schema.Struct({
        secret: Schema.String,
        totpUri: Schema.String,
        backupCodes: Schema.Array(Schema.String),
      }),
    );
    expect(enrollment.totpUri).toMatch(/^otpauth:\/\/totp\//);
    expect(enrollment.backupCodes).toHaveLength(10);

    // Until confirmed, sign-in is not gated.
    const ungated = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    expect(ungated.headers.get("set-cookie")).toContain("conduit_session=");

    const confirm = await handler(
      authRequest("confirm-mfa", { code: await previousTotpFor(enrollment.secret) }, asCookie(sid)),
    );
    expect(confirm.status).toBe(200);

    // Sign-in now returns a second-factor challenge and NO session cookie.
    const gated = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    // `202`: the challenge to redeem, and no user until it is redeemed.
    expect(gated.status).toBe(202);
    expect(gated.headers.get("set-cookie")).toBeNull();
    // The challenge's id redeems the second factor.
    expect(gated.headers.get("cache-control")).toBe("no-store");
    const gatedBody = await authBody(
      gated,
      Schema.Struct({
        user: Schema.optional(Schema.Unknown),
        secondFactor: Schema.optional(
          Schema.Struct({ token: Schema.String, expiresAt: Schema.Finite }),
        ),
      }),
    );
    expect(gatedBody.user).toBeUndefined();
    assert(gatedBody.secondFactor !== undefined, "sign-in is gated on the second factor");

    // Wrong TOTP code -> 401 (the challenge remains redeemable).
    const code = await totpFor(enrollment.secret);
    const badCode = code === "000000" ? "111111" : "000000";
    const rejected = await handler(
      authRequest("verify-totp", {
        token: gatedBody.secondFactor.token,
        code: badCode,
      }),
    );
    expect(rejected.status).toBe(401);

    // Correct TOTP code redeems the challenge into a session.
    const verified = await handler(
      authRequest("verify-totp", { token: gatedBody.secondFactor.token, code }),
    );
    expect(verified.status).toBe(201);
    const verifiedBody = await authBody(verified, UserEmailBody);
    expect(verifiedBody.user.email).toBe("2fa@example.com");
    const newSid = sessionIdFromSetCookie(verified);
    expect((await handler(getRequest(CURRENT_SESSION, asCookie(newSid)))).status).toBe(200);

    // The pending token was consumed (one-time use).
    const replay = await handler(
      authRequest("verify-totp", { token: gatedBody.secondFactor.token, code }),
    );
    expect(replay.status).toBe(401);
  });

  it("redeems backup codes exactly once", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "2fa@example.com");
    fixture.verifyAddress("2fa@example.com");

    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const enrollment = await metaBody(enable, TotpEnrollmentBody);
    await handler(
      authRequest("confirm-mfa", { code: await totpFor(enrollment.secret) }, asCookie(sid)),
    );

    const challengeToken = async (): Promise<string> => {
      const res = await handler(
        authRequest("password", { email: "2fa@example.com", password: PW }),
      );
      const body = await authBody(res, SecondFactorBody);
      assert(body.secondFactor !== undefined, "sign-in is gated on the second factor");
      return body.secondFactor.token;
    };

    const backupCode = firstValue(enrollment.backupCodes);
    const first = await handler(
      authRequest("verify-backup-code", {
        token: await challengeToken(),
        code: backupCode,
      }),
    );
    expect(first.status).toBe(201);
    expect(first.headers.get("set-cookie")).toContain("conduit_session=");

    // The same backup code cannot be used again.
    const second = await handler(
      authRequest("verify-backup-code", {
        token: await challengeToken(),
        code: backupCode,
      }),
    );
    expect(second.status).toBe(401);
  });

  it("regenerates backup codes and disables multi-factor with the password", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "2fa@example.com");
    fixture.verifyAddress("2fa@example.com");

    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const enrollment = await metaBody(enable, TotpEnrollmentBody);
    await handler(
      authRequest("confirm-mfa", { code: await totpFor(enrollment.secret) }, asCookie(sid)),
    );

    const regen = await handler(
      authRequest("regenerate-backup-codes", { password: PW }, asCookie(sid)),
    );
    expect(regen.status).toBe(201);
    const regenBody = await metaBody(
      regen,
      Schema.Struct({ backupCodes: Schema.Array(Schema.String) }),
    );
    expect(regenBody.backupCodes).toHaveLength(10);
    expect(regenBody.backupCodes).not.toEqual(enrollment.backupCodes);

    // Old backup codes were invalidated by regeneration.
    const gated = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    const gatedBody = await authBody(gated, SecondFactorBody);
    assert(gatedBody.secondFactor !== undefined, "sign-in is gated on the second factor");
    const staleCode = await handler(
      authRequest("verify-backup-code", {
        token: gatedBody.secondFactor.token,
        code: firstValue(enrollment.backupCodes),
      }),
    );
    expect(staleCode.status).toBe(401);

    // Disable requires the password; afterwards sign-in is no longer gated.
    const disableDenied = await handler(
      authRequest("disable-mfa", { password: "wrong-password" }, asCookie(sid)),
    );
    expect(disableDenied.status).toBe(400);

    const disable = await handler(authRequest("disable-mfa", { password: PW }, asCookie(sid)));
    expect(disable.status).toBe(204);

    const after = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    expect(after.status).toBe(201);
    expect(after.headers.get("set-cookie")).toContain("conduit_session=");
  });
});

describe("HTTP account management (change email / delete user)", () => {
  it.effect("changes a user's email end to end", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));

      const reqRes = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-email",
            { newEmail: "alice2@example.com", currentPassword: PW },
            asCookie(sid),
          ),
        ),
      );
      expect(reqRes.status).toBe(202);
      expect(fixture.sentEmailChangeNotices).toEqual([
        { oldEmail: "alice@example.com", newEmail: "alice2@example.com" },
      ]);
      expect(fixture.sentChangeEmail).toHaveLength(1);
      const [sent] = fixture.sentChangeEmail;
      assert(sent !== undefined);
      const token = sent.token;

      // The link alone confirms nothing: not signed out, and not as another account.
      expect(
        (yield* Effect.promise(() => handler(authRequest("confirm-email-change", { token }))))
          .status,
      ).toBe(401);
      const holder = yield* Effect.promise(() => signUp(handler, "holder@example.com"));
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("confirm-email-change", { token }, asCookie(holder))),
        )).status,
      ).toBe(400);

      const confRes = yield* Effect.promise(() =>
        handler(authRequest("confirm-email-change", { token }, asCookie(sid))),
      );
      expect(confRes.status).toBe(204);

      // Email change revoked the old session; sign in with the new address.
      const newSid = yield* Effect.promise(() => signIn(handler, "alice2@example.com"));
      const sess = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(newSid))),
      );
      expect(sess.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sess, UserEmailVerifiedBody));
      expect(body.user.email).toBe("alice2@example.com");
      expect(body.user.emailVerified).toBe(true);
    }),
  );

  it.effect("answers { status: true } without sending when the target email is taken", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      yield* Effect.promise(() => signUp(handler, "bob@example.com"));
      const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-email",
            { newEmail: "bob@example.com", currentPassword: PW },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(202);
      expect(fixture.sentChangeEmail).toHaveLength(0);
    }),
  );

  it.effect(
    "refuses an email change without the current password (403) or with a wrong one (400)",
    () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));

        const missing = yield* Effect.promise(() =>
          handler(authRequest("change-email", { newEmail: "alice2@example.com" }, asCookie(sid))),
        );
        expect(missing.status).toBe(403);
        expect(yield* Effect.promise(() => missing.text())).toContain("REAUTHENTICATION_REQUIRED");

        const wrong = yield* Effect.promise(() =>
          handler(
            authRequest(
              "change-email",
              { newEmail: "alice2@example.com", currentPassword: "not-the-password" },
              asCookie(sid),
            ),
          ),
        );
        expect(wrong.status).toBe(400);

        expect(fixture.sentEmailChangeNotices).toEqual([]);
        expect(fixture.sentChangeEmail).toEqual([]);
      }),
  );

  it.effect("requires authentication for change-email/request", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("change-email", { newEmail: "x@example.com" })),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("rejects an invalid change-email confirm token with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("confirm-email-change", { token: "nope" }, asCookie(sid))),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("deletes the account end to end (cleanup callback + session revocation)", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const sid = yield* Effect.promise(() => signUp(handler, "carol@example.com"));

      const reqRes = yield* Effect.promise(() =>
        handler(authRequest("delete-account", {}, asCookie(sid))),
      );
      expect(reqRes.status).toBe(202);
      expect(fixture.sentDeleteTokens).toHaveLength(1);
      const [token] = fixture.sentDeleteTokens;
      assert(token !== undefined);

      const confRes = yield* Effect.promise(() =>
        handler(authRequest("confirm-account-deletion", { token })),
      );
      expect(confRes.status).toBe(204);
      expect(fixture.beforeDeleteCalls).toHaveLength(1);

      // Sessions were invalidated and the user is gone.
      const sess = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(sess.status).toBe(401);
    }),
  );

  it.effect("returns 404 when account management is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("confirm-email-change", { token: "whatever" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});
