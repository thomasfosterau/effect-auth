/**
 * What an authorization request asks of the user's sign-in (OIDC Core
 * §3.1.2.1), and how the ID token reports it, through `OidcProviderService`.
 */
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { TestClock } from "effect/testing";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import type { OidcAuthorizeRequest, OidcAuthorizeResult } from "./OidcProvider.ts";
import * as Fixture from "./testing/OidcProviderFixture.ts";
import { user } from "./testing/OidcProviderFixture.ts";

const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const NOW = 1_000_000_000;
const PASSWORD = { authentication: { at: NOW, methods: ["password"] } };

const setup = (options: Parameters<typeof Fixture.oidcProvider>[0] = {}) =>
  Effect.gen(function* () {
    yield* TestClock.setTime(NOW);
    const service = Fixture.oidcProvider(options);
    const { client } = yield* Effect.promise(() => Fixture.registerClient(service));

    const { clientId } = client;
    const request = (extra: Partial<OidcAuthorizeRequest>): OidcAuthorizeRequest => ({
      responseType: "code",
      clientId,
      redirectUri: Fixture.REDIRECT_URI,
      scope: "openid offline_access",
      codeChallenge: CHALLENGE,
      codeChallengeMethod: "S256",
      ...PASSWORD,
      ...extra,
    });
    const authorize = (extra: Partial<OidcAuthorizeRequest>, as = user) =>
      service.authorize(as, request(extra));
    /** The ID token of a fresh grant, raw and decoded, and its refresh token. */
    const signIn = (extra: Partial<OidcAuthorizeRequest>) =>
      Effect.map(Fixture.exchange(service, clientId, {}, { ...PASSWORD, ...extra }), (tokens) => ({
        idToken: tokens.idToken ?? "",
        claims: claimsOf(tokens.idToken),
        refreshToken: tokens.refreshToken ?? "",
      }));
    return { service, clientId, request, authorize, signIn };
  });

const claimsOf = (idToken = "") =>
  Schema.decodeSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
    Buffer.from(idToken.split(".")[1] ?? "", "base64url").toString("utf8"),
  );

const interactionOf = (result: OidcAuthorizeResult): string => {
  const resume = new URL(result.redirectTo).searchParams.get("redirect_to") ?? "";
  return new URL(resume).searchParams.get("interaction") ?? "";
};

const errorOf = (result: OidcAuthorizeResult) =>
  new URL(result.redirectTo).searchParams.get("error");

describe("max_age", () => {
  it.effect("asks for a new sign-in once the last proof is older, and accepts it", () =>
    Effect.gen(function* () {
      const { authorize } = yield* setup();
      yield* TestClock.adjust("61 seconds");
      const proof = { at: NOW, methods: ["password"] };
      expect((yield* authorize({ maxAge: 61, authentication: proof })).type).toBe("code");
      const aged = yield* authorize({ maxAge: 60, authentication: proof });
      expect(aged).toMatchObject({ type: "sign_in", prompt: "login" });

      // Coming back on the old session proves nothing.
      const unproved = yield* authorize({
        maxAge: 60,
        authentication: proof,
        interaction: interactionOf(aged),
      });
      expect(unproved.type).toBe("sign_in");

      // `max_age=0` is satisfied by the sign-in it asked for, however long ago.
      const zero = yield* authorize({ maxAge: 0 });
      expect(zero.type).toBe("sign_in");
      const signedInAt = NOW + 62_000;
      yield* TestClock.setTime(signedInAt + 5_000);
      const resumed = yield* authorize({
        maxAge: 0,
        authentication: { at: signedInAt, methods: ["password"] },
        interaction: interactionOf(zero),
      });
      expect(resumed.type).toBe("code");
    }),
  );

  it.effect("is login_required under prompt=none, and unknown proof times always ask", () =>
    Effect.gen(function* () {
      const { authorize, request, service } = yield* setup();
      yield* TestClock.adjust("2 minutes");
      expect(errorOf(yield* authorize({ maxAge: 60, prompt: "none" }))).toBe("login_required");
      const { authentication: _, ...unknown } = request({ maxAge: 3600 });
      expect((yield* service.authorize(user, unknown)).type).toBe("sign_in");
    }),
  );
});

describe("prompt", () => {
  it.effect("sends select_account and create to the login page once", () =>
    Effect.gen(function* () {
      const { authorize } = yield* setup();
      yield* Effect.forEach(
        ["select_account", "create"],
        (prompt) =>
          Effect.gen(function* () {
            const asked = yield* authorize({ prompt });
            expect(asked).toMatchObject({ type: "sign_in", prompt });
            yield* TestClock.adjust("1 minute");
            const resumed = yield* authorize({ prompt, interaction: interactionOf(asked) });
            expect(resumed.type).toBe("code");
          }),
        { concurrency: 1, discard: true },
      );
    }),
  );

  it.effect("refuses none beside another value", () =>
    Effect.gen(function* () {
      const { authorize } = yield* setup();
      expect(errorOf(yield* authorize({ prompt: "none login" }))).toBe("invalid_request");
    }),
  );

  it.effect("accepts an interaction only from the client it was issued to, and in time", () =>
    Effect.gen(function* () {
      const { authorize, service } = yield* setup();
      const other = yield* Effect.promise(() => Fixture.registerClient(service));
      const fresh = { at: NOW + 1000, methods: ["password"] };
      const theirs = yield* authorize({ prompt: "login", clientId: other.client.clientId });
      const late = yield* authorize({ prompt: "login" });
      yield* TestClock.adjust("1 minute");
      const crossed = yield* authorize({
        prompt: "login",
        authentication: fresh,
        interaction: interactionOf(theirs),
      });
      expect(crossed.type).toBe("sign_in");
      yield* TestClock.adjust("1 hour");
      const expired = yield* authorize({
        prompt: "login",
        authentication: fresh,
        interaction: interactionOf(late),
      });
      expect(expired.type).toBe("sign_in");
    }),
  );

  it.effect("recognises an anonymous visitor's return after prompt=login", () =>
    Effect.gen(function* () {
      const { authorize, request, service } = yield* setup();
      const asked = yield* service.authorizeAnonymous(request({ prompt: "login" }));
      yield* TestClock.adjust("1 minute");
      const resumed = yield* authorize({
        prompt: "login",
        authentication: { at: NOW + 1000, methods: ["passkey"] },
        interaction: interactionOf(asked),
      });
      expect(resumed.type).toBe("code");
    }),
  );
});

describe("id_token_hint", () => {
  it.effect("refuses another user silently and asks for a sign-in otherwise", () =>
    Effect.gen(function* () {
      const { authorize, signIn } = yield* setup();
      const { idToken } = yield* signIn({});
      // An expired hint still names its user.
      yield* TestClock.adjust("2 days");
      const other = { ...user, id: "u2" };
      const hinted = { idTokenHint: idToken };
      expect((yield* authorize({ ...hinted, prompt: "none" })).type).toBe("code");
      expect(errorOf(yield* authorize({ ...hinted, prompt: "none" }, other))).toBe(
        "login_required",
      );
      const asked = yield* authorize(hinted, other);
      expect(asked.type).toBe("sign_in");
      // Signed in as someone else again: the client is told, not looped.
      const again = yield* authorize({ ...hinted, interaction: interactionOf(asked) }, other);
      expect(errorOf(again)).toBe("login_required");
    }),
  );

  it.effect("trusts no hint it did not issue to this client", () =>
    Effect.gen(function* () {
      const { authorize, service, signIn } = yield* setup();
      const { idToken } = yield* signIn({});
      const other = yield* Effect.promise(() => Fixture.registerClient(service));
      const foreign = { idTokenHint: idToken, clientId: other.client.clientId };
      expect(errorOf(yield* authorize({ ...foreign, prompt: "none" }))).toBe("login_required");
      expect((yield* authorize(foreign)).type).toBe("code");
      const tampered = `${idToken.slice(0, -8)}AAAAAAAA`;
      expect(errorOf(yield* authorize({ idTokenHint: tampered, prompt: "none" }))).toBe(
        "login_required",
      );
    }),
  );
});

describe("the ID token", () => {
  it.effect("reports auth_time and amr, and keeps them through a refresh", () =>
    Effect.gen(function* () {
      const { clientId, service, signIn } = yield* setup();
      const password = yield* signIn({});
      expect(password.claims).toMatchObject({ auth_time: NOW / 1000, amr: ["pwd"] });
      expect(password.claims).not.toHaveProperty("acr");
      const passkey = yield* signIn({ authentication: { at: NOW, methods: ["passkey"] } });
      expect(passkey.claims).toMatchObject({ amr: ["pop"] });

      yield* TestClock.adjust("1 hour");
      const refresh = (refreshToken = "") =>
        service.token({ grantType: "refresh_token", clientId, refreshToken });
      const once = yield* refresh(password.refreshToken);
      const twice = yield* refresh(once.refreshToken);
      expect(claimsOf(twice.idToken)).toMatchObject({ auth_time: NOW / 1000, amr: ["pwd"] });
    }),
  );

  it.effect("takes amr and acr from the configured assurance", () =>
    Effect.gen(function* () {
      const { signIn } = yield* setup({
        config: {
          assurance: (methods) => ({
            amr: ["custom"],
            acr: methods.includes("passkey") ? "phr" : "0",
          }),
        },
      });
      const { claims } = yield* signIn({ authentication: { at: NOW, methods: ["passkey"] } });
      expect(claims).toMatchObject({ amr: ["custom"], acr: "phr" });
    }),
  );
});
