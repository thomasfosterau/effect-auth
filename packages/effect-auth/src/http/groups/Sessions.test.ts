import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as HttpClient from "../HttpClient.ts";
import { sha256Hex } from "../../testing/Sha256.ts";
import { assert, describe, expect, vi, beforeEach, afterEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import { FetchHttpClient } from "effect/http";
import { verifySequences, wrongCode } from "../../testing/Passwordless.ts";
import {
  handlerFor,
  authRequest,
  PW,
  authBody,
  signUp,
  getRequest,
  CURRENT_SESSION,
  asCookie,
  sessionBody,
  UserEmailBody,
  jsonBody,
  ErrorDocumentBody,
  deleteRequest,
  signIn,
  makeFixture,
  writeRequest,
  signUpDocument,
  toJson,
  collectionBody,
  IdListBody,
  firstValue,
  sessionIdFromSetCookie,
  metaBody,
  TotpEnrollmentBody,
  previousTotpFor,
  totpFor,
  UserEmailVerifiedBody,
  UserIdBody,
  parseJson,
  type Handler,
  observe,
  jsonApiRequest,
} from "../../testing/HttpFixture.ts";

const UserVerificationBody = Schema.Struct({
  user: Schema.Struct({ email: Schema.String, emailVerified: Schema.Boolean }),
  needsEmailVerification: Schema.Boolean,
});

describe("HTTP auth protocol", () => {
  it.effect("signs up, sets a session cookie, and returns the user", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );

      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
      const body = yield* Effect.promise(() => authBody(res, UserVerificationBody));
      expect(body.user.email).toBe("a@b.com");
      expect(body.user.emailVerified).toBe(false);
      expect(body.needsEmailVerification).toBe(false);
    }),
  );

  it.effect("resolves the current session from the cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(res.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(res, UserEmailBody));
      expect(body.user.email).toBe("a@b.com");
    }),
  );

  it.effect("resolves the current session from an Authorization header", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${sid}` })),
      );
      expect(res.status).toBe(200);
    }),
  );

  it.effect("returns 401 for /session without a session", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION)));
      expect(res.status).toBe(401);
    }),
  );

  it.effect("returns 401 for invalid sign-in credentials", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: "wrong-pw" })),
      );
      expect(res.status).toBe(401);
      const body = yield* Effect.promise(() => jsonBody(res, ErrorDocumentBody));
      expect(body.errors[0]?.status).toBe("401");
    }),
  );

  it.effect("signs in an existing user and returns a fresh cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("signs out, clears the cookie, and invalidates the session", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const out = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions/current", asCookie(sid))),
      );
      expect(out.status).toBe(204);
      expect(out.headers.get("set-cookie")).toContain("conduit_session=");

      const after = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      expect(after.status).toBe(401);
    }),
  );

  describe("Clear-Site-Data on sign-out", () => {
    it.effect("asks the browser to clear its cache, cookies and storage", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const out = yield* Effect.promise(() =>
          handler(deleteRequest("/sessions/current", asCookie(sid))),
        );
        expect(out.status).toBe(204);
        expect(out.headers.get("clear-site-data")).toBe('"cache", "cookies", "storage"');
      }),
    );

    it.effect("sends it when the caller names its own session by id", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const out = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid)}`, asCookie(sid))),
        );
        expect(out.status).toBe(204);
        expect(out.headers.get("clear-site-data")).toBe('"cache", "cookies", "storage"');
      }),
    );

    it.effect("never sends it when revoking another session", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
        const one = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
        );
        expect(one.status).toBe(204);
        expect(one.headers.get("clear-site-data")).toBeNull();
        const others = yield* Effect.promise(() =>
          handler(deleteRequest("/sessions", asCookie(sid1))),
        );
        expect(others.headers.get("clear-site-data")).toBeNull();
      }),
    );

    it.effect("sends only the configured directives, and none for false", () =>
      Effect.gen(function* () {
        const narrowed = handlerFor(makeFixture(), { signOutClearSiteData: ["cache"] });
        const sid = yield* Effect.promise(() => signUp(narrowed, "a@b.com"));
        const out = yield* Effect.promise(() =>
          narrowed(deleteRequest("/sessions/current", asCookie(sid))),
        );
        expect(out.headers.get("clear-site-data")).toBe('"cache"');

        const off = handlerFor(makeFixture(), { signOutClearSiteData: false });
        const sid2 = yield* Effect.promise(() => signUp(off, "a@b.com"));
        const none = yield* Effect.promise(() =>
          off(deleteRequest("/sessions/current", asCookie(sid2))),
        );
        expect(none.status).toBe(204);
        expect(none.headers.get("clear-site-data")).toBeNull();
      }),
    );

    it.effect("keeps the device's other accounts under multi-session", () =>
      Effect.gen(function* () {
        const multi = handlerFor(makeFixture(), { multiSession: { maximumSessions: 5 } });
        const sid = yield* Effect.promise(() => signUp(multi, "a@b.com"));
        const out = yield* Effect.promise(() =>
          multi(deleteRequest("/sessions/current", asCookie(sid))),
        );
        expect(out.headers.get("clear-site-data")).toBe('"cache", "storage"');

        const wildcard = handlerFor(makeFixture(), {
          multiSession: { maximumSessions: 5 },
          signOutClearSiteData: ["*"],
        });
        const sid2 = yield* Effect.promise(() => signUp(wildcard, "a@b.com"));
        const all = yield* Effect.promise(() =>
          wildcard(deleteRequest("/sessions/current", asCookie(sid2))),
        );
        expect(all.headers.get("clear-site-data")).toBe(
          '"cache", "storage", "executionContexts", "clientHints"',
        );
      }),
    );
  });

  describe("Referrer-Policy on link-token redemptions", () => {
    const redemptions: ReadonlyArray<readonly [string, () => Request]> = [
      ["magic-link sign-in", () => authRequest("magic-link", { token: "not-a-token" })],
      ["email verification", () => authRequest("verify-email", { token: "not-a-token" })],
      [
        "password reset",
        () => authRequest("reset-password", { token: "not-a-token", newPassword: PW }),
      ],
      ["email change", () => authRequest("confirm-email-change", { token: "not-a-token" })],
      ["account deletion", () => authRequest("confirm-account-deletion", { token: "not-a-token" })],
      [
        "invitation answer",
        () =>
          writeRequest("PATCH", "/invitations/not-an-id", {
            data: {
              type: "invitations",
              id: "not-an-id",
              attributes: { status: "accepted", token: "not-a-token" },
            },
          }),
      ],
    ];

    it.each(redemptions)("%s answers no-referrer, even when refused", async (_name, request) => {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = await handler(request());
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    });

    it.effect("leaves a password sign-in alone", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        );
        expect(res.status).toBe(201);
        expect(res.headers.get("referrer-policy")).toBeNull();
      }),
    );
  });

  it.effect("routes under a mount prefix", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });
      const res = yield* Effect.promise(() =>
        handler(
          writeRequest(
            "POST",
            "/api/auth/users",
            signUpDocument({ email: "a@b.com", password: PW }),
          ),
        ),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("applies __Host- cookie prefix when secure is true", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { secure: true });
      // Use a full https URL so the CSRF origin check passes for the same-origin case.
      const res = yield* Effect.promise(() =>
        handler(
          new Request("https://example.com/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json" },
            body: toJson(signUpDocument({ email: "a@b.com", password: PW })),
          }),
        ),
      );
      expect(res.status).toBe(201);
      const setCookie = res.headers.get("set-cookie");
      expect(setCookie).toContain("__Host-conduit_session=");
      expect(setCookie).toContain("; Secure");
    }),
  );

  it.effect("does not apply __Host- prefix when secure is false", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { secure: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const setCookie = res.headers.get("set-cookie");
      expect(setCookie).toContain("conduit_session=");
      expect(setCookie).not.toContain("__Host-");
    }),
  );

  it.effect("works through the derived typed client (in-memory)", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const fetchImpl: typeof globalThis.fetch = (input, init) => handler(new Request(input, init));
      const ClientLayer = FetchHttpClient.layer.pipe(
        Layer.provide(Layer.succeed(FetchHttpClient.Fetch)(fetchImpl)),
      );

      const program = Effect.gen(function* () {
        const client = yield* HttpClient.client("http://test");
        return yield* client.users.create({
          payload: { data: { type: "users", attributes: { email: "c@d.com", password: PW } } },
        });
      }).pipe(Effect.provide(ClientLayer));

      const result = yield* program;
      // A `201`: the session, its user included.
      assert("included" in result, "sign-up issued a session");
      expect(result.included?.[0]?.attributes.email).toBe("c@d.com");
      expect(result.meta?.needsEmailVerification).toBe(false);
    }),
  );
});

describe("session management endpoints", () => {
  it.effect("lists the user's active sessions", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() => handler(getRequest("/sessions", asCookie(sid1))));
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("application/vnd.api+json");
      const body = yield* Effect.promise(() => collectionBody(res, IdListBody));
      expect(
        Array.sort(
          body.map((state) => state.id),
          Order.String,
        ),
      ).toEqual(Array.sort([sha256Hex(sid1), sha256Hex(sid2)], Order.String));
    }),
  );

  it.effect("requires authentication to list sessions", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(getRequest("/sessions")));
      expect(res.status).toBe(401);
    }),
  );

  it.effect("revokes a single session by id", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      // A session is revoked by the id the list reports (the token's hash).
      const res = yield* Effect.promise(() =>
        handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
      );
      expect(res.status).toBe(204);

      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);
    }),
  );

  it.effect("rejects revoking a session the user does not own", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const otherSid = yield* Effect.promise(() => signUp(handler, "other@b.com"));

      const res = yield* Effect.promise(() =>
        handler(deleteRequest(`/sessions/${sha256Hex(otherSid)}`, asCookie(sid1))),
      );
      expect(res.status).toBe(404);
      expect(
        (yield* Effect.promise(() => jsonBody(res, ErrorDocumentBody))).errors[0]?.status,
      ).toBe("404");
      // The other user's session is untouched.
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(otherSid)))))
          .status,
      ).toBe(200);
    }),
  );

  it.effect("revokes all other sessions but keeps the current one", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
      const sid3 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions?filter[current]=false", asCookie(sid1))),
      );
      expect(res.status).toBe(204);

      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid3))))).status,
      ).toBe(401);
    }),
  );
});

describe("magic link", () => {
  it.effect("sends a link, verifies it into a session, and rejects replays", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "ml@example.com" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentMagicLinkTokens).toHaveLength(1);

      const token = firstValue(fixture.sentMagicLinkTokens);
      const verify = yield* Effect.promise(() => handler(authRequest("magic-link", { token })));
      expect(verify.status).toBe(201);
      const body = yield* Effect.promise(() => authBody(verify, UserVerificationBody));
      // A verified link proves email ownership: the user is auto-created verified.
      expect(body.user.email).toBe("ml@example.com");
      expect(body.user.emailVerified).toBe(true);
      expect(body.needsEmailVerification).toBe(false);

      const sid = sessionIdFromSetCookie(verify);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))))).status,
      ).toBe(200);

      // Tokens are single use.
      const replay = yield* Effect.promise(() => handler(authRequest("magic-link", { token })));
      expect(replay.status).toBe(400);
    }),
  );

  it("answers a reset's too-short password with the policy's code, and keeps the token", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    await signUp(handler, "reset-policy@example.com");
    await handler(authRequest("request-reset", { email: "reset-policy@example.com" }));
    const token = firstValue(fixture.sentResetTokens);
    const refused = await handler(authRequest("reset-password", { token, newPassword: "short" }));
    expect(refused.status).toBe(400);
    const error = (
      await jsonBody(
        refused,
        Schema.Struct({
          errors: Schema.Array(
            Schema.Struct({ meta: Schema.optional(Schema.Struct({ code: Schema.String })) }),
          ),
        }),
      )
    ).errors[0];
    expect(error?.meta?.code).toBe("PASSWORD_TOO_SHORT");
    const reset = await handler(authRequest("reset-password", { token, newPassword: PW }));
    expect(reset.status).toBe(204);
  });

  it("answers an enrolled user's link with a second-factor challenge and no session", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    await signUp(handler, "ml2fa@example.com");
    // A verified address, so the link is not its first proof (which clears the enrolment).
    await handler(authRequest("send-verification", { email: "ml2fa@example.com" }));
    const verified = await handler(
      authRequest("verify-email", { token: firstValue(fixture.sentVerificationTokens) }),
    );
    expect(verified.status).toBe(201);
    // The first proof cleared the sign-up's password: set it again by reset.
    await handler(authRequest("request-reset", { email: "ml2fa@example.com" }));
    const reset = await handler(
      authRequest("reset-password", {
        token: firstValue(fixture.sentResetTokens),
        newPassword: PW,
      }),
    );
    expect(reset.status).toBe(204);
    const sid = await signIn(handler, "ml2fa@example.com");
    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const enrollment = await metaBody(enable, TotpEnrollmentBody);
    const confirm = await handler(
      authRequest("confirm-mfa", { code: await previousTotpFor(enrollment.secret) }, asCookie(sid)),
    );
    expect(confirm.status).toBe(200);

    await handler(authRequest("send-magic-link", { email: "ml2fa@example.com" }));
    const gated = await handler(
      authRequest("magic-link", { token: firstValue(fixture.sentMagicLinkTokens) }),
    );

    expect(gated.status).toBe(202);
    expect(gated.headers.get("set-cookie")).toBeNull();
    expect(gated.headers.get("cache-control")).toBe("no-store");
    const body = await authBody(
      gated,
      Schema.Struct({ secondFactor: Schema.optional(Schema.Struct({ token: Schema.String })) }),
    );
    assert(body.secondFactor !== undefined, "the link is gated on the second factor");
    const redeemed = await handler(
      authRequest("verify-totp", {
        token: body.secondFactor.token,
        code: await totpFor(enrollment.secret),
      }),
    );
    expect(redeemed.status).toBe(201);
  });

  it.effect("rejects unknown tokens with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("magic-link", { token: "nope" })),
      );
      expect(res.status).toBe(400);
    }),
  );
});

describe("email OTP", () => {
  it.effect("sends a sign-in OTP and signs the user in with it", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "otp@example.com", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentOtps).toHaveLength(1);
      expect(firstValue(fixture.sentOtps).purpose).toBe("sign-in");

      const otp = firstValue(fixture.sentOtps).otp;
      const res = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "otp@example.com", otp })),
      );
      expect(res.status).toBe(201);
      const body = yield* Effect.promise(() => authBody(res, UserEmailVerifiedBody));
      expect(body.user.email).toBe("otp@example.com");
      expect(body.user.emailVerified).toBe(true);

      const sid = sessionIdFromSetCookie(res);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))))).status,
      ).toBe(200);
    }),
  );

  it.effect("binds a sign-in code to the browser that asked for it under requesterBinding", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ otpRequesterBinding: true });
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "bound@example.com", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      const setCookie = send.headers.get("set-cookie") ?? "";
      expect(setCookie).toMatch(/^conduit_session_otp_email=[^;]+;/);
      expect(setCookie).toContain("HttpOnly");
      expect(send.headers.get("cache-control")).toContain("no-store");
      const attempt = setCookie.split(";")[0] ?? "";

      const otp = firstValue(fixture.sentOtps).otp;
      const elsewhere = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "bound@example.com", otp })),
      );
      expect(elsewhere.status).toBe(400);
      const here = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "bound@example.com", otp }, { cookie: attempt })),
      );
      expect(here.status).toBe(201);
    }),
  );

  it.effect("sets no attempt cookie without requesterBinding", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const send = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "plain@example.com", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      expect(send.headers.get("set-cookie")).toBeNull();
    }),
  );

  it.effect("rejects wrong OTP attempts with 400", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "otp@example.com", purpose: "sign-in" })),
      );
      const otp = firstValue(fixture.sentOtps).otp;
      const wrong = otp === "000000" ? "111111" : "000000";

      const res = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "otp@example.com", otp: wrong })),
      );
      expect(res.status).toBe(400);

      // The correct code still works after a single failed attempt.
      const ok = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "otp@example.com", otp })),
      );
      expect(ok.status).toBe(201);
    }),
  );
});

describe("HTTP username sign-in", () => {
  it.effect("signs in with a username + password", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      // Create the account (email/password) and register a username for it.
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u@example.com", password: PW })),
      );
      const user = (yield* Effect.promise(() => authBody(up, UserIdBody))).user;
      fixture.registerUsername(user.id, "cooluser");

      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "cooluser", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("returns 401 for a wrong password or unknown username", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u2@example.com", password: PW })),
      );
      const user = (yield* Effect.promise(() => authBody(up, UserIdBody))).user;
      fixture.registerUsername(user.id, "someone");

      const wrong = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "someone", password: "nope" })),
      );
      expect(wrong.status).toBe(401);
      const unknown = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "ghost", password: PW })),
      );
      expect(unknown.status).toBe(401);
    }),
  );

  it.effect("returns 404 when username sign-in is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "x", password: PW })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

describe("HTTP phone OTP", () => {
  it.effect("sends an OTP and signs in a new phone user end to end", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-phone-otp", { phoneNumber: "+15551234567", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentPhoneOtps).toHaveLength(1);
      const [sent] = fixture.sentPhoneOtps;
      assert(sent !== undefined);
      const otp = sent.otp;

      const signInResponse = yield* Effect.promise(() =>
        handler(authRequest("phone-otp", { phoneNumber: "+15551234567", otp })),
      );
      expect(signInResponse.status).toBe(201);
      const sid = sessionIdFromSetCookie(signInResponse);

      const sess = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(sess.status).toBe(200);

      // The phone number was claimed as a verified `phone` identifier.
      const identifiers = yield* Effect.promise(() =>
        handler(getRequest("/identifiers", asCookie(sid))),
      );
      expect(identifiers.status).toBe(200);
      const list = yield* Effect.promise(() =>
        collectionBody(
          identifiers,
          Schema.Array(
            Schema.Struct({ kind: Schema.String, value: Schema.String, verified: Schema.Boolean }),
          ),
        ),
      );
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ kind: "phone", value: "+15551234567", verified: true });
    }),
  );

  it.effect("rejects a wrong OTP with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      yield* Effect.promise(() =>
        handler(authRequest("send-phone-otp", { phoneNumber: "+15550000000", purpose: "sign-in" })),
      );
      const res = yield* Effect.promise(() =>
        handler(authRequest("phone-otp", { phoneNumber: "+15550000000", otp: "000000" })),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("returns 404 when phone OTP is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("send-phone-otp", { phoneNumber: "+15551234567", purpose: "sign-in" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

/** The message of a JSON:API error document: its first error's `detail`. */
const messageOf = (response: { readonly body: string }) =>
  Schema.decodeUnknownSync(ErrorDocumentBody)(parseJson(response.body)).errors[0]?.detail;

/** A fixture with one account, holding `member@example.com` and `+15557770001`. */
const setUp = async (disableSignUp: boolean) => {
  const fixture = makeFixture({ passwordless: { disableSignUp } });
  const handler = handlerFor(fixture, { features: true });
  const up = await handler(authRequest("sign-up", { email: "member@example.com", password: PW }));
  expect(up.status).toBe(201);
  const user = (await authBody(up, UserIdBody)).user;
  fixture.registerPhone(user.id, "+15557770001");
  return { fixture, handler };
};

// Where a passwordless send hides whether the address has an account,
// the verify endpoint must answer an address that holds an outstanding code
// exactly as it answers one that holds a marker record or nothing at all:
// through wrong codes, the attempt limit and expiry.
describe("passwordless verify where send hides the account", () => {
  const expiresIn = 5 * 60 * 1000;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const flows = [
    {
      flow: "email OTP sign-in",
      send: "send-email-otp",
      verify: "email-otp",
      sendPayload: (email: string, _phone: string) => ({ email, purpose: "sign-in" }),
      verifyPayload: (email: string, _phone: string) => ({ email, otp: wrongCode }),
    },
    {
      flow: "phone OTP sign-in",
      send: "send-phone-otp",
      verify: "phone-otp",
      sendPayload: (_email: string, phoneNumber: string) => ({ phoneNumber, purpose: "sign-in" }),
      verifyPayload: (_email: string, phoneNumber: string) => ({ phoneNumber, otp: wrongCode }),
    },
  ] as const;

  /** Run `sequence` for one address, requesting a code first when `send` is set. */
  const run = async (
    handler: Handler,
    { send, verify, sendPayload, verifyPayload }: (typeof flows)[number],
    sequence: (typeof verifySequences)[number],
    address: { readonly email: string; readonly phone: string; readonly send: boolean },
  ) => {
    const steps: Array<Awaited<ReturnType<typeof observe>>> = [];
    if (address.send) {
      steps.push(
        await observe(await handler(authRequest(send, sendPayload(address.email, address.phone)))),
      );
    }
    if (sequence === "expired code") {
      vi.setSystemTime(DateTime.toEpochMillis(DateTime.nowUnsafe()) + expiresIn + 1);
    }
    const tries = sequence === "wrong codes" ? 4 : 2;
    await Array.reduce(Array.range(1, tries), Promise.resolve(), async (previous) => {
      await previous;
      steps.push(
        await observe(
          await handler(authRequest(verify, verifyPayload(address.email, address.phone))),
        ),
      );
    });
    return steps;
  };

  it.each(
    flows.flatMap((flow) =>
      verifySequences.map((sequence) => Object.assign({}, flow, { sequence })),
    ),
  )(
    "answers $sequence alike for every address: $flow (disableSignUp: true)",
    async ({ sequence, ...flow }) => {
      const { fixture, handler } = await setUp(true);

      const known = await run(handler, flow, sequence, {
        email: "member@example.com",
        phone: "+15557770001",
        send: true,
      });
      const unknown = await run(handler, flow, sequence, {
        email: "missing@example.com",
        phone: "+15557770002",
        send: true,
      });
      const unrequested = await run(handler, flow, sequence, {
        email: "absent@example.com",
        phone: "+15557770003",
        send: false,
      });

      expect(unknown).toEqual(known);
      expect(unrequested).toEqual(known.slice(1));
      expect(known[0]?.status).toBe(202);
      expect(known.slice(1).map((response) => [response.status, messageOf(response)])).toEqual(
        known.slice(1).map(() => [400, "Invalid or expired OTP"]),
      );
      // Only the account holder was sent a code.
      expect(fixture.sentOtps.length + fixture.sentPhoneOtps.length).toBe(1);
    },
  );

  it.each(flows)(
    "keeps the expiry and attempt-limit answers where sign-up is enabled: $flow",
    async (flow) => {
      const { handler } = await setUp(false);
      const member = { email: "member@example.com", phone: "+15557770001", send: true };

      const wrong = await run(handler, flow, "wrong codes", member);
      const expired = await run(handler, flow, "expired code", member);

      expect(wrong.slice(1).map(messageOf)).toEqual([
        "Invalid or expired OTP",
        "Invalid or expired OTP",
        "Too many attempts",
        "Invalid or expired OTP",
      ]);
      expect(expired.slice(1).map(messageOf)).toEqual([
        "OTP has expired",
        "Invalid or expired OTP",
      ]);
    },
  );
});

describe("HTTP anonymous sign-in", () => {
  it.effect("creates a guest user + session and returns 404 when unconfigured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = yield* Effect.promise(() => handler(authRequest("anonymous")));
      expect(res.status).toBe(201);
      const sid = sessionIdFromSetCookie(res);

      const sess = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(sess.status).toBe(200);
      const body = yield* Effect.promise(() =>
        sessionBody(
          sess,
          Schema.Struct({
            user: Schema.Struct({
              email: Schema.optional(Schema.String),
              attributes: Schema.Record(Schema.String, Schema.Json),
            }),
          }),
        ),
      );
      // Guest users have no login handle, so no derived email fields.
      expect(body.user.email).toBeUndefined();
      expect(body.user.attributes["isAnonymous"]).toBe(true);
    }),
  );

  it.effect("returns 404 when anonymous sign-in is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() => handler(authRequest("anonymous")));
      expect(res.status).toBe(404);
    }),
  );
});

const setCookieValue = (res: Response, name: string): Option.Option<string> =>
  Array.findFirst(res.headers.getSetCookie(), (character) =>
    Option.fromNullishOr(new RegExp(`^${name}=([^;]*)`).exec(character)?.[1]),
  );

const requireSetCookie = (res: Response, name: string): string => {
  const value = setCookieValue(res, name);
  assert(Option.isSome(value), `the response sets ${name}`);
  return value.value;
};

describe("HTTP multi-session", () => {
  it.effect("accumulates sessions, lists, switches active, and revokes", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 5 } });

      // Sign in account A.
      const firstResponse = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@example.com", password: PW })),
      );
      const sidA = requireSetCookie(firstResponse, "conduit_session");
      const multiA = requireSetCookie(firstResponse, "conduit_session_multi");
      expect(multiA).toBe(sidA);

      // Sign in account B, carrying account A's device list.
      const secondResponse = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "b@example.com", password: PW },
            { cookie: `conduit_session_multi=${multiA}` },
          ),
        ),
      );
      const sidB = requireSetCookie(secondResponse, "conduit_session");
      const multiB = requireSetCookie(secondResponse, "conduit_session_multi");
      expect(Array.sort(multiB.split("."), Order.String)).toEqual(
        Array.sort([sidA, sidB], Order.String),
      );

      const deviceCookie = `conduit_session=${sidB}; conduit_session_multi=${multiB}`;

      // List returns both accounts, by their stored ids (never the tokens), B active.
      const list = yield* Effect.promise(() =>
        handler(getRequest("/device-sessions", { cookie: deviceCookie })),
      );
      expect(list.status).toBe(200);
      expect(list.headers.get("content-type")).toContain("application/vnd.api+json");
      const listed = yield* Effect.promise(() =>
        jsonBody(
          list.clone(),
          Schema.Struct({
            data: Schema.Array(
              Schema.Struct({
                type: Schema.Literal("device-sessions"),
                id: Schema.String,
                attributes: Schema.Struct({ active: Schema.Boolean }),
              }),
            ),
            included: Schema.Array(
              Schema.Struct({ attributes: Schema.Struct({ email: Schema.String }) }),
            ),
          }),
        ),
      );
      expect(
        Array.sort(
          listed.data.map((datum) => datum.id),
          Order.String,
        ),
      ).toEqual(Array.sort([sha256Hex(sidA), sha256Hex(sidB)], Order.String));
      expect(listed.data.find((datum) => datum.attributes.active)?.id).toBe(sha256Hex(sidB));
      expect(
        Array.sort(
          listed.included.map((input) => input.attributes.email),
          Order.String,
        ),
      ).toEqual(["a@example.com", "b@example.com"]);
      const listedText = yield* Effect.promise(() => list.text());
      expect(listedText).not.toContain(sidA);
      expect(listedText).not.toContain(sidB);

      // Set active -> A: primary cookie swaps to A.
      const setActive = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/device-sessions/active",
            { data: { type: "device-sessions", id: sha256Hex(sidA) } },
            { cookie: deviceCookie },
          ),
        ),
      );
      expect(setActive.status).toBe(204);
      expect(setCookieValue(setActive, "conduit_session")).toEqual(Option.some(sidA));

      // A session the device does not hold cannot be switched to or revoked.
      const foreign = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/device-sessions/active",
            { data: { type: "device-sessions", id: sha256Hex("not-on-this-device") } },
            { cookie: deviceCookie },
          ),
        ),
      );
      expect(foreign.status).toBe(400);
      expect(
        (yield* Effect.promise(() =>
          handler(deleteRequest("/device-sessions/unknown", { cookie: deviceCookie })),
        )).status,
      ).toBe(404);

      // Revoke B (the session this request carries): it drops from the list and
      // the session cookie is cleared; A remains valid.
      const revoke = yield* Effect.promise(() =>
        handler(deleteRequest(`/device-sessions/${sha256Hex(sidB)}`, { cookie: deviceCookie })),
      );
      expect(revoke.status).toBe(204);
      const newMulti = requireSetCookie(revoke, "conduit_session_multi");
      expect(newMulti.split(".").filter(Boolean)).toEqual([sidA]);
      expect(setCookieValue(revoke, "conduit_session")).toEqual(Option.some(""));
      // B's session is now invalid, A still works.
      expect(
        (yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { cookie: `conduit_session=${sidB}` })),
        )).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { cookie: `conduit_session=${sidA}` })),
        )).status,
      ).toBe(200);
    }),
  );

  it("caps the device list at maximumSessions", async () => {
    const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 2 } });
    let multi = "";
    let last = "";
    await Array.reduce(
      ["1@e.com", "2@e.com", "3@e.com"],
      Promise.resolve(),
      async (previous, email) => {
        await previous;
        const res = await handler(
          authRequest(
            "sign-up",
            { email, password: PW },
            { cookie: `conduit_session_multi=${multi}` },
          ),
        );
        multi = requireSetCookie(res, "conduit_session_multi");
        last = requireSetCookie(res, "conduit_session");
      },
    );
    const ids = multi.split(".").filter(Boolean);
    expect(ids).toHaveLength(2);
    expect(ids).toContain(last); // newest retained
  });

  it.effect("reads at most maximumSessions ids from a forged device list", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 2 } });
      const sidA = requireSetCookie(
        yield* Effect.promise(() =>
          handler(authRequest("sign-up", { email: "a@example.com", password: PW })),
        ),
        "conduit_session",
      );
      const sidB = requireSetCookie(
        yield* Effect.promise(() =>
          handler(authRequest("sign-up", { email: "b@example.com", password: PW })),
        ),
        "conduit_session",
      );
      // A's id first, then a thousand junk ids, then B's: only the newest two
      // (a junk id and B's) are read, so A is never validated.
      const forged = [sidA, ...Array.makeBy(1000, (index) => `junk${index}`), sidB].join(".");
      const list = yield* Effect.promise(() =>
        handler(
          getRequest("/device-sessions", {
            cookie: `conduit_session=${sidB}; conduit_session_multi=${forged}`,
          }),
        ),
      );
      expect(list.status).toBe(200);
      const listed = yield* Effect.promise(() =>
        jsonBody(list, Schema.Struct({ data: Schema.Array(Schema.Struct({ id: Schema.String })) })),
      );
      expect(listed.data.map((datum) => datum.id)).toEqual([sha256Hex(sidB)]);
    }),
  );

  it.effect("returns 404 for multi-session endpoints when not enabled", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture());
      const res = yield* Effect.promise(() => handler(getRequest("/device-sessions")));
      expect(res.status).toBe(404);
    }),
  );
});
