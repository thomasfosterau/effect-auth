import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { sha256Hex } from "../../testing/Sha256.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { expectSpecJson } from "../../testing/WireFormat.ts";
import {
  type Handler,
  jsonBody,
  type Fixture,
  writeRequest,
  handlerFor,
  makeFixture,
  signUp,
  deviceDecisionRequest,
  asCookie,
  getRequest,
  CURRENT_SESSION,
  jsonRequest,
  signIn,
  deleteRequest,
  PW,
  authRequest,
  ErrorDocumentBody,
  deviceLookupRequest,
} from "../../testing/HttpFixture.ts";

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

/** RFC 8628 §3.1 / §3.4 requests are form-encoded. */
const formRequest = (path: string, params: Record<string, string>) =>
  new Request(`http://test${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });

const OAuthErrorBody = Schema.Struct({ error: Schema.String });

const CodeBody = Schema.Struct({ device_code: Schema.String, user_code: Schema.String });

const TokenBody = Schema.Struct({
  access_token: Schema.String,
  token_type: Schema.String,
  expires_in: Schema.Finite,
  scope: Schema.String,
});

const begin = async (handler: Handler, params: Record<string, string> = { client_id: "cli" }) =>
  jsonBody(await handler(formRequest("/device/code", params)), CodeBody);

const poll = (handler: Handler, deviceCode: string, clientId = "cli") =>
  handler(
    formRequest("/device/token", {
      grant_type: DEVICE_GRANT,
      device_code: deviceCode,
      client_id: clientId,
    }),
  );

const oauthError = async (res: Response) => {
  expect(res.status).toBe(400);
  return (await jsonBody(res, OAuthErrorBody)).error;
};

/** Push every stored session's sign-in past the five-minute window. */
const ageSessions = (fixture: Fixture) =>
  fixture.editSessions((session) => ({
    ...session,
    createdAt: DateTime.subtract(session.createdAt, { minutes: 10 }),
  }));

const reauthenticate = (proof: Schema.Json, headers: Record<string, string>) =>
  writeRequest(
    "POST",
    "/reauthentications",
    { data: { type: "reauthentications", attributes: { proof } } },
    headers,
  );

describe("HTTP device authorization (RFC 8628)", () => {
  it("runs the full device flow: code -> approve -> token", async () => {
    const handler = handlerFor(makeFixture(), { features: true });

    const codeRes = await handler(formRequest("/device/code", { client_id: "cli" }));
    expect(codeRes.status).toBe(200);
    const code = await jsonBody(codeRes, CodeBody);

    // Polling before approval yields authorization_pending (400).
    expect(await oauthError(await poll(handler, code.device_code))).toBe("authorization_pending");

    // Approve from an authenticated verification page.
    const sid = await signUp(handler, "device-user@example.com");
    const approve = await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)));
    expect(approve.status).toBe(200);

    // Now the device gets a token response, and no cookie.
    const token = await poll(handler, code.device_code);
    expect(token.status).toBe(200);
    expect(token.headers.get("set-cookie")).toBeNull();
    const body = await jsonBody(token, TokenBody);
    expect(body.token_type).toBe("Bearer");
    expect(body.expires_in).toBeGreaterThan(0);
    // The access token is a session token, presented as a bearer.
    const current = await handler(
      getRequest(CURRENT_SESSION, { authorization: `Bearer ${body.access_token}` }),
    );
    expect(current.status).toBe(200);
  });

  it.effect("accepts JSON requests too", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const codeRes = yield* Effect.promise(() =>
        handler(jsonRequest("/device/code", { client_id: "cli" })),
      );
      expect(codeRes.status).toBe(200);
      const code = yield* Effect.promise(() => jsonBody(codeRes, CodeBody));
      const pending = yield* Effect.promise(() =>
        handler(
          jsonRequest("/device/token", {
            grant_type: DEVICE_GRANT,
            device_code: code.device_code,
            client_id: "cli",
          }),
        ),
      );
      expect(yield* Effect.promise(() => oauthError(pending))).toBe("authorization_pending");
    }),
  );

  it.effect("speaks RFC 8628's wire format, never a JSON:API document", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });

      const codeRes = yield* Effect.promise(() =>
        handler(formRequest("/device/code", { client_id: "cli" })),
      );
      const code = yield* Effect.promise(() =>
        expectSpecJson(codeRes, "application/json", [
          "device_code",
          "user_code",
          "verification_uri",
          "verification_uri_complete",
          "expires_in",
          "interval",
        ]),
      );
      const deviceCode = yield* Schema.decodeUnknownEffect(Schema.String)(code["device_code"]);
      const userCode = yield* Schema.decodeUnknownEffect(Schema.String)(code["user_code"]);
      const verificationUri = yield* Schema.decodeUnknownEffect(Schema.String)(
        code["verification_uri"],
      );
      expect(code["verification_uri_complete"]).toBe(
        `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
      );

      // The poll's refusal is an RFC 6749 §5.2 error object.
      const pending = yield* Effect.promise(() => poll(handler, deviceCode));
      expect(pending.status).toBe(400);
      const refusal = yield* Effect.promise(() =>
        expectSpecJson(pending, "application/json", ["error"]),
      );
      expect(refusal["error"]).toBe("authorization_pending");

      const sid = yield* Effect.promise(() => signUp(handler, "device-wire@example.com"));
      expect(
        (yield* Effect.promise(() =>
          handler(deviceDecisionRequest(userCode, "approved", asCookie(sid))),
        )).status,
      ).toBe(200);
      const token = yield* Effect.promise(() => poll(handler, deviceCode));
      expect(token.status).toBe(200);
      yield* Effect.promise(() =>
        expectSpecJson(token, "application/json", [
          "access_token",
          "token_type",
          "expires_in",
          "scope",
        ]),
      );
    }),
  );

  it("refuses a malformed poll with the RFC's error codes", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const code = await begin(handler);
    const token = (params: Record<string, string>) =>
      handler(formRequest("/device/token", params)).then(oauthError);

    expect(await token({ device_code: code.device_code, client_id: "cli" })).toBe(
      "invalid_request",
    );
    expect(
      await token({
        grant_type: "authorization_code",
        device_code: code.device_code,
        client_id: "cli",
      }),
    ).toBe("unsupported_grant_type");
    expect(await token({ grant_type: DEVICE_GRANT, client_id: "cli" })).toBe("invalid_request");
    expect(await token({ grant_type: DEVICE_GRANT, device_code: code.device_code })).toBe(
      "invalid_request",
    );
    // A code issued to another client is not this client's grant.
    expect(await oauthError(await poll(handler, code.device_code, "other"))).toBe("invalid_grant");
    // A body that does not decode is invalid_request too, not a schema error.
    const nonString = await handler(
      jsonRequest("/device/token", { grant_type: DEVICE_GRANT, device_code: 1, client_id: "cli" }),
    );
    expect(await oauthError(nonString)).toBe("invalid_request");
    // An unknown code has expired, as far as the device can tell.
    expect(await oauthError(await poll(handler, "not-a-code"))).toBe("expired_token");
  });

  describe("step-up: re-authentication before signing out other sessions", () => {
    it.effect("refuses a stale session until it proves the password again", () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
        ageSessions(fixture);

        const stale = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
        );
        expect(stale.status).toBe(403);
        expect(yield* Effect.promise(() => stale.text())).toContain("REAUTHENTICATION_REQUIRED");
        const others = yield* Effect.promise(() =>
          handler(deleteRequest("/sessions?filter[current]=false", asCookie(sid1))),
        );
        expect(others.status).toBe(403);
        // Nothing was revoked.
        expect(
          (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2)))))
            .status,
        ).toBe(200);

        const wrong = yield* Effect.promise(() =>
          handler(
            reauthenticate({ method: "password", password: "not-the-password" }, asCookie(sid1)),
          ),
        );
        expect(wrong.status).toBe(400);
        expect(
          (yield* Effect.promise(() =>
            handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
          )).status,
        ).toBe(403);

        const proved = yield* Effect.promise(() =>
          handler(reauthenticate({ method: "password", password: PW }, asCookie(sid1))),
        );
        expect(proved.status).toBe(204);
        const revoked = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
        );
        expect(revoked.status).toBe(204);
        expect(
          (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2)))))
            .status,
        ).toBe(401);
      }),
    );

    it.effect("proves only the session that re-authenticated", () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
        ageSessions(fixture);
        expect(
          (yield* Effect.promise(() =>
            handler(reauthenticate({ method: "password", password: PW }, asCookie(sid1))),
          )).status,
        ).toBe(204);
        // The other session is still stale.
        expect(
          (yield* Effect.promise(() =>
            handler(deleteRequest("/sessions?filter[current]=false", asCookie(sid2))),
          )).status,
        ).toBe(403);
      }),
    );

    it.effect("needs a session, and answers 404 when the service is not configured", () =>
      Effect.gen(function* () {
        const featured = handlerFor(makeFixture(), { features: true });
        expect(
          (yield* Effect.promise(() =>
            featured(reauthenticate({ method: "password", password: PW }, {})),
          )).status,
        ).toBe(401);

        const plain = handlerFor();
        const sid = yield* Effect.promise(() => signUp(plain, "a@b.com"));
        expect(
          (yield* Effect.promise(() =>
            plain(reauthenticate({ method: "password", password: PW }, asCookie(sid))),
          )).status,
        ).toBe(404);
      }),
    );

    it.effect("refuses an impersonation, which never proves the account holder", () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        fixture.editSessions((session) => ({
          ...session,
          attributes: { ...session.attributes, impersonatedBy: "admin-1" },
        }));
        const res = yield* Effect.promise(() =>
          handler(reauthenticate({ method: "password", password: PW }, asCookie(sid))),
        );
        expect(res.status).toBe(403);
      }),
    );
  });

  it("a device session is no fresh sign-in: a stale passwordless account stays locked", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "stale-device@example.com");
    fixture.clearPasswords();
    // Past the default `reauthenticationMaxAge` (5 minutes).
    fixture.editSessions((session) => ({
      ...session,
      createdAt: DateTime.subtract(session.createdAt, { minutes: 10 }),
    }));
    const setPassword = (headers: Record<string, string>) =>
      handler(authRequest("change-password", { newPassword: "brand-new-password-1" }, headers));
    expect((await setPassword(asCookie(sid))).status).toBe(403);

    const code = await begin(handler);
    expect(
      (await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)))).status,
    ).toBe(200);
    const token = (await jsonBody(await poll(handler, code.device_code), TokenBody)).access_token;
    const bearer = { authorization: `Bearer ${token}` };

    // The minted session reads itself, and nothing that changes the account.
    expect((await handler(getRequest(CURRENT_SESSION, bearer))).status).toBe(200);
    const refused = await setPassword(bearer);
    expect(refused.status).toBe(403);
    expect((await jsonBody(refused, ErrorDocumentBody)).errors[0]?.detail).toBe(
      "This operation requires an interactive session",
    );
    const changeEmail = await handler(
      authRequest("change-email", { newEmail: "attacker@example.com" }, bearer),
    );
    expect(changeEmail.status).toBe(403);
    expect(fixture.sentChangeEmail).toEqual([]);
  });

  it("refuses an approval from a device's own session, so a grant cannot widen itself", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const sid = await signUp(handler, "self-approve@example.com");
    const first = await begin(handler, { client_id: "cli", scope: "read" });
    await handler(deviceDecisionRequest(first.user_code, "approved", asCookie(sid)));
    const token = (await jsonBody(await poll(handler, first.device_code), TokenBody)).access_token;
    const bearer = { authorization: `Bearer ${token}` };

    const second = await begin(handler, { client_id: "cli", scope: "read" });
    expect((await handler(deviceLookupRequest(second.user_code, bearer))).status).toBe(403);
    expect(
      (await handler(deviceDecisionRequest(second.user_code, "approved", bearer))).status,
    ).toBe(403);
    expect(await oauthError(await poll(handler, second.device_code))).toBe("authorization_pending");
  });

  it("refuses an approval from an impersonation session", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "impersonated-device@example.com");
    fixture.editSessions((session) => ({
      ...session,
      attributes: {
        ...session.attributes,
        impersonatedBy: "admin-1",
        impersonationExpiresAt: DateTime.toEpochMillis(
          DateTime.add(DateTime.nowUnsafe(), { minutes: 1 }),
        ),
      },
    }));
    const code = await begin(handler);
    const refused = await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)));
    expect(refused.status).toBe(403);
    expect(await oauthError(await poll(handler, code.device_code))).toBe("authorization_pending");
  });

  it.effect("requires authentication to approve a code", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const code = yield* Effect.promise(() => begin(handler));
      const res = yield* Effect.promise(() =>
        handler(deviceDecisionRequest(code.user_code, "approved")),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("requires a session to deny or look up a code", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const code = yield* Effect.promise(() => begin(handler));
      expect(
        (yield* Effect.promise(() => handler(deviceDecisionRequest(code.user_code, "denied"))))
          .status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(deviceLookupRequest(code.user_code)))).status,
      ).toBe(401);
    }),
  );

  it("denies a code as the signed-in user, and the device's poll learns it", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const code = await begin(handler);
    const sid = await signUp(handler, "device-deny@example.com");
    const denied = await handler(deviceDecisionRequest(code.user_code, "denied", asCookie(sid)));
    expect(denied.status).toBe(200);
    // A decided code cannot be decided again, nor turned into an approval.
    expect(
      (await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)))).status,
    ).toBe(400);
    // An unknown code is refused.
    expect(
      (await handler(deviceDecisionRequest("ZZZZ-ZZZZ", "denied", asCookie(sid)))).status,
    ).toBe(400);
    expect(await oauthError(await poll(handler, code.device_code))).toBe("access_denied");
    // The code travels in the body: the old command routes are gone.
    expect((await handler(jsonRequest("/device/deny", { userCode: code.user_code }))).status).toBe(
      404,
    );
  });

  it.effect("refuses an unregistered client or scope, and a request without a client", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const code = (params: Record<string, string>) =>
        handler(formRequest("/device/code", params)).then(oauthError);
      expect(yield* Effect.promise(() => code({ client_id: "intruder" }))).toBe("invalid_client");
      expect(yield* Effect.promise(() => code({ client_id: "cli", scope: "read admin" }))).toBe(
        "invalid_scope",
      );
      expect(yield* Effect.promise(() => code({}))).toBe("invalid_request");
    }),
  );

  it("shows the client and scopes before approval, and records them on the session", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const code = await begin(handler, { client_id: "cli", scope: "read" });
    const sid = await signUp(handler, "device-consent@example.com");
    const Shown = Schema.Struct({
      data: Schema.Struct({
        type: Schema.Literal("device-authorizations"),
        id: Schema.String,
        attributes: Schema.Struct({
          clientId: Schema.String,
          clientName: Schema.String,
          scopes: Schema.Array(Schema.String),
          status: Schema.String,
        }),
      }),
    });
    const lookup = await handler(deviceLookupRequest(code.user_code, asCookie(sid)));
    expect(lookup.status).toBe(200);
    const shown = await jsonBody(lookup, Shown);
    expect(shown.data.attributes).toEqual({
      clientId: "cli",
      clientName: "Example CLI",
      scopes: ["read"],
      status: "pending",
    });
    // The resource is named by the device code's digest, never the code.
    expect(shown.data.id).not.toBe(code.device_code);

    const approve = await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)));
    expect((await jsonBody(approve, Shown)).data.attributes.status).toBe("approved");

    const token = await jsonBody(await poll(handler, code.device_code), TokenBody);
    expect(token.scope).toBe("read");
    const current = await handler(
      getRequest("/sessions/current", { authorization: `Bearer ${token.access_token}` }),
    );
    const session = await jsonBody(
      current,
      Schema.Struct({
        data: Schema.Struct({
          attributes: Schema.Struct({ attributes: Schema.Record(Schema.String, Schema.Json) }),
        }),
      }),
    );
    expect(session.data.attributes.attributes["deviceGrant"]).toEqual({
      clientId: "cli",
      scopes: ["read"],
    });
  });

  it.effect("returns 404 when device authorization is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(formRequest("/device/code", { client_id: "cli" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});
