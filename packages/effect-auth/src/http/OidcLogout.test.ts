/**
 * Logout end to end over the HTTP handler: the end-session endpoint, and the
 * Logout Token each client receives, checked as a client would.
 */
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import { Jwk, Jwt as JoseJwt } from "effect/jose";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import { makeCookieJarFetch, makeServerFixture } from "../client/testing/fixture.ts";
import { DeliveryScheduler } from "../DeliveryScheduler.ts";
import type { OidcLogoutConfig, OidcLogoutNotice, OidcLogoutSender } from "../OidcLogout.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";

const ISSUER = "https://op.test";
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const LOGGED_OUT = "https://rp.test/logged-out?from=op";
const EVENT = "http://schemas.openid.net/event/backchannel-logout";

const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const Claims = Schema.Record(Schema.String, Schema.Json);
const Tokens = Schema.Struct({ id_token: Schema.String, refresh_token: Schema.String });
const KeySet = Schema.Struct({ keys: Schema.Tuple([Jwk.PublicJwk]) });

const client = (clientId: string, logoutHost?: string) => ({
  clientId,
  clientSecret: Redacted.make(`${clientId}-secret`),
  name: clientId,
  redirectUris: [`https://${clientId}.test/cb`],
  postLogoutRedirectUris: [LOGGED_OUT],
  skipConsent: true,
  ...(logoutHost !== undefined && { backchannelLogoutUri: `https://${logoutHost}/logout` }),
});

/** A provider with two clients to tell and one that is not told. */
const setup = (
  options: {
    readonly logout?: Partial<OidcLogoutConfig> | false;
    readonly send?: (typeof OidcLogoutSender.Service)["send"];
    /** Deliver off the response path, as a deployment does. */
    readonly detached?: boolean;
  } = {},
) =>
  Effect.sync(() => {
    const notices: Array<OidcLogoutNotice> = [];
    const server = makeServerFixture({
      ...(options.detached !== true && {
        layer: Layer.succeed(DeliveryScheduler, { schedule: (task) => task }),
      }),
      oidcProvider: {
        issuer: ISSUER,
        loginPage: `${ISSUER}/login`,
        trustedClients: [client("rp", "rp.test"), client("second", "second.test"), client("deaf")],
        ...(options.logout !== false && {
          logout: { page: `${ISSUER}/logout`, ...options.logout },
        }),
        logoutSender: {
          send: options.send ?? ((notice) => Effect.sync(() => void notices.push(notice))),
        },
      },
    });

    /** A browser signed in as the one user, who signs up the first time. */
    const signIn = (path: "/users" | "/sessions") =>
      Effect.promise(async () => {
        const browser = makeCookieJarFetch(server.handler);
        const credential = { email: "ada@example.com", password: "password-123-strong" };
        const attributes =
          path === "/users" ? credential : { credential: { method: "password", ...credential } };
        const answer = await browser(`${ISSUER}${path}`, {
          method: "POST",
          headers: { "content-type": "application/vnd.api+json" },
          body: toJson({ data: { type: path.slice(1), attributes } }),
        });
        expect(answer.status).toBe(201);
        return browser;
      });
    type Browser = Effect.Success<ReturnType<typeof signIn>>;

    const token = (browser: Browser, clientId: string, body: Record<string, string>) =>
      Effect.promise(async () => {
        const answer = await browser(`${ISSUER}/oauth2/token`, {
          method: "POST",
          body: new URLSearchParams({
            client_id: clientId,
            client_secret: `${clientId}-secret`,
            ...body,
          }),
        });
        expect(answer.status).toBe(200);
        return answer.json();
      }).pipe(Effect.flatMap(Schema.decodeUnknownEffect(Tokens)));

    /** The tokens `clientId` gets for the browser's session. */
    const grant = (browser: Browser, clientId = "rp") =>
      Effect.gen(function* () {
        const query = new URLSearchParams({
          response_type: "code",
          client_id: clientId,
          redirect_uri: `https://${clientId}.test/cb`,
          scope: "openid offline_access",
          code_challenge: CHALLENGE,
          code_challenge_method: "S256",
        });
        const authorized = yield* Effect.promise(() =>
          browser(`${ISSUER}/oauth2/authorize?${query}`),
        );
        const code = new URL(authorized.headers.get("location") ?? "").searchParams.get("code");
        return yield* token(browser, clientId, {
          grant_type: "authorization_code",
          code: code ?? "",
          redirect_uri: `https://${clientId}.test/cb`,
          code_verifier: VERIFIER,
        });
      });

    const endSession = (browser: Browser, query: Record<string, string>) =>
      Effect.promise(() =>
        browser(`${ISSUER}/oauth2/end-session?${new URLSearchParams(query)}`, {
          headers: { "sec-fetch-site": "cross-site" },
        }),
      );

    const remove = (browser: Browser, path: string) =>
      Effect.promise(() => browser(`${ISSUER}${path}`, { method: "DELETE" }));

    const signedIn = (browser: Browser) =>
      Effect.promise(async () => (await browser(`${ISSUER}/sessions/current`)).status === 200);

    /** The claims of a token, once its signature, type, issuer and audience check out. */
    const verified = (jwt: string, typ: string, audience: string) =>
      Effect.gen(function* () {
        const keys = yield* Effect.promise(async () =>
          (await server.handler(new Request(`${ISSUER}/.well-known/jwks.json`))).json(),
        );
        const [jwk] = (yield* Schema.decodeUnknownEffect(KeySet)(keys)).keys;
        const key = yield* Jwk.importPublic(jwk, "ES256");
        const { claims } = yield* JoseJwt.verify(Claims, jwt, key, {
          typ,
          issuer: ISSUER,
          audience,
        });

        return claims;
      }).pipe(Effect.provide(testCryptoLayer));

    return { server, notices, signIn, token, grant, endSession, remove, signedIn, verified };
  });

/** A cross-site form post to the end-session endpoint. */
const post = (handler: (request: Request) => Promise<Response>) =>
  Effect.promise(() =>
    handler(
      new Request(`${ISSUER}/oauth2/end-session`, {
        method: "POST",
        headers: { origin: "https://rp.test", "sec-fetch-site": "cross-site" },
        body: new URLSearchParams({ client_id: "rp", state: "a b" }),
      }),
    ),
  );

const locationOf = (response: Response) => response.headers.get("location");
const clientsOf = (notices: ReadonlyArray<OidcLogoutNotice>) =>
  notices.map(({ clientId }) => clientId).toSorted();

describe("the end-session endpoint", () => {
  it.live("ends the session a client's ID token names and returns with state", () =>
    Effect.gen(function* () {
      const { endSession, grant, server, signIn, signedIn } = yield* setup();
      const browser = yield* signIn("/users");
      const { id_token } = yield* grant(browser);

      const answer = yield* endSession(browser, {
        id_token_hint: id_token,
        post_logout_redirect_uri: LOGGED_OUT,
        state: "s&1",
      });

      expect(answer.status).toBe(302);
      expect(locationOf(answer)).toBe(`${LOGGED_OUT}&state=s%261`);
      expect(answer.headers.get("cache-control")).toContain("no-store");
      expect(MutableHashMap.size(server.sessions)).toBe(0);
      expect(yield* signedIn(browser)).toBe(false);

      // The hint outlives the session: a second visit only goes back.
      const again = yield* endSession(browser, {
        id_token_hint: id_token,
        post_logout_redirect_uri: LOGGED_OUT,
      });
      expect(locationOf(again)).toBe(LOGGED_OUT);
    }),
  );

  it.live("shows the app's page when the client asked for no redirect", () =>
    Effect.gen(function* () {
      const { endSession, grant, signIn, signedIn } = yield* setup();
      const browser = yield* signIn("/users");
      const { id_token } = yield* grant(browser);
      const answer = yield* endSession(browser, { id_token_hint: id_token, ui_locales: "fr" });
      expect(locationOf(answer)).toBe(`${ISSUER}/logout?status=signed_out&ui_locales=fr`);
      expect(yield* signedIn(browser)).toBe(false);
    }),
  );

  it.live("asks the user, and never redirects to the client, for a request it cannot prove", () =>
    Effect.gen(function* () {
      const { endSession, grant, signIn, signedIn } = yield* setup();
      const browser = yield* signIn("/users");
      const { id_token: hint } = yield* grant(browser);
      const other = yield* grant(yield* signIn("/sessions"));
      const [header, payload, signature = ""] = hint.split(".");
      const forged = [header, payload, signature.split("").toReversed().join("")].join(".");
      const back = { post_logout_redirect_uri: LOGGED_OUT };

      yield* Effect.forEach(
        [
          {},
          back,
          { ...back, client_id: "rp" },
          { ...back, id_token_hint: forged },
          // A session of the same user, but not this one.
          { ...back, id_token_hint: other.id_token },
          { ...back, id_token_hint: hint, client_id: "second" },
          { id_token_hint: hint, post_logout_redirect_uri: `${LOGGED_OUT}&x=1` },
          { id_token_hint: hint, post_logout_redirect_uri: "https://evil.test/" },
        ],
        (query) =>
          Effect.gen(function* () {
            const answer = yield* endSession(browser, query);
            expect(answer.status).toBe(302);
            expect(locationOf(answer)).toBe(`${ISSUER}/logout?status=confirm`);
            expect(yield* signedIn(browser)).toBe(true);
          }),
        { concurrency: 1 },
      );
    }),
  );

  it.live("sends a form post to the same request as a GET, and is 404 when off", () =>
    Effect.gen(function* () {
      const on = yield* post((yield* setup()).server.handler);
      expect(on.status).toBe(303);
      expect(locationOf(on)).toBe("/oauth2/end-session?client_id=rp&state=a+b");

      const { endSession, server, signIn } = yield* setup({ logout: false });
      expect((yield* post(server.handler)).status).toBe(404);
      expect((yield* endSession(yield* signIn("/users"), {})).status).toBe(404);
    }),
  );
});

describe("Back-Channel Logout", () => {
  it.live("posts one valid Logout Token to each client of the session that ended", () =>
    Effect.gen(function* () {
      const { grant, notices, remove, signIn, token, verified } = yield* setup();
      const browser = yield* signIn("/users");
      const first = yield* grant(browser);
      yield* grant(browser);
      yield* grant(browser, "second");
      yield* grant(browser, "deaf");
      yield* grant(yield* signIn("/sessions"));
      const refreshed = yield* token(browser, "rp", {
        grant_type: "refresh_token",
        refresh_token: first.refresh_token,
      });

      expect((yield* remove(browser, "/sessions/current")).ok).toBe(true);

      expect(clientsOf(notices)).toEqual(["rp", "second"]);
      const notice = notices.find(({ clientId }) => clientId === "rp");
      expect(notice?.uri).toBe("https://rp.test/logout");
      const logout = yield* verified(notice?.logoutToken ?? "", "logout+jwt", "rp");
      const idToken = yield* verified(first.id_token, "JWT", "rp");
      expect(logout).toEqual({
        iss: ISSUER,
        aud: "rp",
        sub: idToken["sub"],
        sid: idToken["sid"],
        jti: expect.any(String),
        iat: expect.any(Number),
        exp: Number(logout["iat"]) + 120,
        events: { [EVENT]: {} },
      });
      expect((yield* verified(refreshed.id_token, "JWT", "rp"))["sid"]).toBe(idToken["sid"]);

      // Another client can't tell that its session is the same one.
      const second = notices.find(({ clientId }) => clientId === "second");
      const theirs = yield* verified(second?.logoutToken ?? "", "logout+jwt", "second");
      expect(theirs["sid"]).not.toBe(logout["sid"]);
    }),
  );

  it.live("tells the clients of sessions revoked together", () =>
    Effect.gen(function* () {
      const { grant, notices, remove, signIn, signedIn } = yield* setup();
      const browser = yield* signIn("/users");
      const elsewhere = yield* signIn("/sessions");
      yield* grant(browser);
      yield* grant(elsewhere, "second");

      expect((yield* remove(browser, "/sessions?filter[current]=false")).ok).toBe(true);
      expect(clientsOf(notices)).toEqual(["second"]);
      expect(yield* signedIn(browser)).toBe(true);
    }),
  );

  it.live("neither waits for a client nor fails the sign-out with it", () =>
    Effect.gen(function* () {
      const failed = yield* Deferred.make<string>();
      const { grant, remove, signIn, signedIn } = yield* setup({
        detached: true,
        send: ({ clientId }) => (clientId === "rp" ? Effect.never : Effect.die("unreachable")),
        logout: {
          onDeliveryFailure: ({ clientId }) => Effect.asVoid(Deferred.succeed(failed, clientId)),
        },
      });
      const browser = yield* signIn("/users");
      yield* grant(browser);
      yield* grant(browser, "second");

      const answer = yield* remove(browser, "/sessions/current").pipe(
        Effect.timeout(Duration.seconds(5)),
      );
      expect(answer.ok).toBe(true);
      expect(yield* signedIn(browser)).toBe(false);
      expect(yield* Deferred.await(failed)).toBe("second");
    }),
  );
});
