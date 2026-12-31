/** The identity provider's FedCM endpoints and login status, over the HTTP handler. */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Schema from "effect/Schema";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import {
  makeCookieJarFetch,
  makeServerFixture,
  type ServerFixtureOptions,
} from "../client/testing/fixture.ts";
import type { OidcProviderConfig, TrustedOidcClient } from "../OidcProvider.ts";

const ISSUER = "https://op.test";
const RP = "https://rp.test";
const FEDCM_COOKIE = /_fedcm=([^;]*)(.*)/;

type FedCmInit = Omit<RequestInit, "headers"> & { readonly headers?: Record<string, string> };
const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const client = (clientId: string, more: Partial<TrustedOidcClient> = {}): TrustedOidcClient => ({
  clientId,
  name: clientId,
  redirectUris: [`https://${clientId}.test/cb`],
  skipConsent: false,
  ...more,
});

const setup = (
  config: Partial<OidcProviderConfig> = {},
  options: Pick<ServerFixtureOptions, "multiSession"> = {},
) => {
  const server = makeServerFixture({
    ...options,
    oidcProvider: {
      issuer: ISSUER,
      loginPage: "https://op.test/login",
      trustedClients: [
        client("rp"),
        client("other"),
        client("own", { skipConsent: true }),
        client("mail", { scope: "openid email" }),
        client("machine", { scope: "profile" }),
      ],
      fedCm: {
        branding: { backgroundColor: "#123", icons: [{ url: "https://op.test/i.png", size: 40 }] },
        supportsUseOtherAccount: true,
        clientMetadata: ({ clientId }) => ({
          privacyPolicyUrl: `https://${clientId}.test/privacy`,
        }),
      },
      ...config,
    },
  });
  const browser = makeCookieJarFetch(server.handler);
  const send = (path: string, init: RequestInit = {}) =>
    Effect.promise(() => browser(`${ISSUER}${path}`, init));
  /** A request the browser itself makes. */
  const fedcm = (path: string, init: FedCmInit = {}) =>
    send(path, {
      ...init,
      headers: { "sec-fetch-dest": "webidentity", "sec-fetch-site": "cross-site", ...init.headers },
    });
  const post = (path: string, form: Record<string, string>, origin = RP) =>
    fedcm(path, { method: "POST", headers: { origin }, body: new URLSearchParams(form) });
  const resource = (method: string, path: string, body: Schema.Json) =>
    send(path, {
      method,
      headers: { "content-type": "application/vnd.api+json" },
      body: toJson(body),
    });
  const credentials = { email: "ada@example.com", password: "password-123-strong" };
  const signUpAs = (email: string, name: string) =>
    resource("POST", "/users", {
      data: { type: "users", attributes: { ...credentials, email, name } },
    });
  const signUp = signUpAs(credentials.email, "Ada");
  const signIn = (more: Record<string, Schema.Json> = {}) =>
    resource("POST", "/sessions", {
      data: {
        type: "sessions",
        attributes: { credential: { method: "password", ...credentials }, ...more },
      },
    });
  const signOut = send("/sessions/current", { method: "DELETE" });
  const accountId = Effect.map(
    Effect.flatMap(fedcm("/fedcm/accounts"), accountsOf),
    ([account]) => account?.id ?? "",
  );
  /** The browser's request for an ID token, as Chrome sends it. */
  const assert = (more: Record<string, string> = {}, origin = RP) =>
    Effect.flatMap(accountId, (id) =>
      post(
        "/fedcm/assertion",
        {
          client_id: "rp",
          account_id: id,
          disclosure_text_shown: "false",
          is_auto_selected: "false",
          params: toJson({ nonce: "n-1" }),
          ...more,
        },
        origin,
      ),
    );
  return {
    accountId,
    assert,
    fedcm,
    post,
    resource,
    send,
    server,
    signIn,
    signOut,
    signUp,
    signUpAs,
  };
};

const Accounts = Schema.Struct({
  accounts: Schema.Array(
    Schema.Struct({
      id: Schema.String,
      name: Schema.String,
      email: Schema.optionalKey(Schema.String),
      login_hints: Schema.Array(Schema.String),
      approved_clients: Schema.Array(Schema.String),
    }),
  ),
});
const jsonOf = (answer: Response) =>
  Effect.flatMap(
    Effect.promise(() => answer.text()),
    Schema.decodeEffect(Schema.fromJsonString(Schema.Json)),
  );
const accountsOf = (answer: Response) =>
  Effect.map(
    Effect.flatMap(jsonOf(answer), Schema.decodeUnknownEffect(Accounts)),
    ({ accounts }) => accounts,
  );
const claimsOf = (answer: Response) =>
  Effect.flatMap(
    jsonOf(answer),
    Schema.decodeUnknownEffect(Schema.Struct({ token: Schema.String })),
  ).pipe(
    Effect.flatMap(({ token }) =>
      Schema.decodeEffect(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
        Buffer.from(token.split(".")[1] ?? "", "base64url").toString(),
      ),
    ),
  );
const errorOf = (answer: Response) =>
  Effect.map(
    Effect.flatMap(
      jsonOf(answer),
      Schema.decodeUnknownEffect(
        Schema.Struct({ error: Schema.Struct({ code: Schema.String, error: Schema.String }) }),
      ),
    ),
    ({ error }) => error.error,
  );
const fedCmCookie = (answer: Response) => {
  const cookie = answer.headers.getSetCookie().find((value) => FEDCM_COOKIE.test(value)) ?? "";
  const [, value = "", attributes = ""] = FEDCM_COOKIE.exec(cookie) ?? [];
  return { value, attributes };
};
const ALL_FIELDS = "name,email,picture";
const DISCLOSED = { fields: ALL_FIELDS, disclosure_text_shown: "true" };

describe("FedCM documents", () => {
  it.live("point the browser at the provider's endpoints", () =>
    Effect.gen(function* () {
      const { fedcm } = setup();
      const wellKnown = yield* fedcm("/.well-known/web-identity");
      expect(yield* jsonOf(wellKnown)).toEqual({
        provider_urls: [`${ISSUER}/fedcm/config.json`],
        accounts_endpoint: `${ISSUER}/fedcm/accounts`,
        login_url: "https://op.test/login",
      });
      const config = yield* fedcm("/fedcm/config.json");
      expect(config.headers.get("content-type")).toContain("application/json");
      expect(yield* jsonOf(config)).toEqual({
        accounts_endpoint: `${ISSUER}/fedcm/accounts`,
        client_metadata_endpoint: `${ISSUER}/fedcm/client-metadata`,
        id_assertion_endpoint: `${ISSUER}/fedcm/assertion`,
        disconnect_endpoint: `${ISSUER}/fedcm/disconnect`,
        login_url: "https://op.test/login",
        supports_use_other_account: true,
        branding: {
          background_color: "#123",
          icons: [{ url: "https://op.test/i.png", size: 40 }],
        },
      });
    }),
  );

  it.live("describe a client, to its own pages only", () =>
    Effect.gen(function* () {
      const { fedcm } = setup();
      const own = yield* fedcm("/fedcm/client-metadata?client_id=rp", { headers: { origin: RP } });
      expect(yield* jsonOf(own)).toEqual({ privacy_policy_url: "https://rp.test/privacy" });
      expect(own.headers.get("access-control-allow-origin")).toBe(RP);
      const foreign = yield* fedcm("/fedcm/client-metadata?client_id=other", {
        headers: { origin: RP },
      });
      expect(foreign.headers.get("access-control-allow-origin")).toBe(null);
      const unknown = yield* fedcm("/fedcm/client-metadata?client_id=nobody");
      expect(unknown.status).toBe(404);
    }),
  );
});

describe("FedCM requests", () => {
  it.live("are answered only when the browser itself sends them", () =>
    Effect.gen(function* () {
      const { post, send, signUp } = setup();
      yield* signUp;
      const gets = [
        "/.well-known/web-identity",
        "/fedcm/config.json",
        "/fedcm/accounts",
        "/fedcm/client-metadata?client_id=rp",
      ];
      const answers = yield* Effect.forEach(
        gets,
        (path) => send(path, { headers: { "sec-fetch-dest": "empty" } }),
        { concurrency: 1 },
      );
      expect(answers.map(({ status }) => status)).toEqual([400, 400, 400, 400]);
      const form = { client_id: "rp", account_id: "u", account_hint: "u" };
      const posts = yield* Effect.forEach(
        ["/fedcm/assertion", "/fedcm/disconnect"],
        (path) =>
          send(path, {
            method: "POST",
            headers: { origin: RP, "sec-fetch-dest": "empty" },
            body: new URLSearchParams(form),
          }),
        { concurrency: 1 },
      );
      expect(posts.map(({ status }) => status)).toEqual([400, 400]);
      // The same request from the browser gets past the check.
      expect(yield* errorOf(yield* post("/fedcm/assertion", form))).toBe("access_denied");
    }),
  );

  it.live("answer 404 until the provider turns FedCM on", () =>
    Effect.gen(function* () {
      const server = makeServerFixture({
        oidcProvider: { issuer: ISSUER, loginPage: "https://op.test/login" },
      });
      const answer = yield* Effect.promise(() =>
        server.handler(
          new Request(`${ISSUER}/fedcm/config.json`, {
            headers: { "sec-fetch-dest": "webidentity" },
          }),
        ),
      );
      expect(answer.status).toBe(404);
    }),
  );
});

describe("FedCM login status", () => {
  it.live("follows the session, with a cookie of its own", () =>
    Effect.gen(function* () {
      const { fedcm, signIn, signOut, signUp } = setup();
      const signedUp = yield* signUp;
      expect(signedUp.headers.get("set-login")).toBe("logged-in");
      const { attributes, value } = fedCmCookie(signedUp);
      expect(value).not.toBe("");
      expect(attributes).toMatch(/HttpOnly/i);
      expect(attributes).toMatch(/Secure/i);
      expect(attributes).toMatch(/SameSite=None/i);
      expect(attributes).toMatch(/Expires/i);

      const signedOut = yield* signOut;
      expect(signedOut.headers.get("set-login")).toBe("logged-out");
      expect(fedCmCookie(signedOut).value).toBe("");
      expect((yield* fedcm("/fedcm/accounts")).status).toBe(401);

      const forgotten = yield* signIn({ rememberMe: false });
      expect(forgotten.headers.get("set-login")).toBe("logged-in");
      expect(fedCmCookie(forgotten).attributes).not.toMatch(/Expires|Max-Age/i);
      expect((yield* fedcm("/fedcm/accounts")).status).toBe(200);
    }),
  );

  it.live("gives a session from before FedCM its cookie when it is next read", () =>
    Effect.gen(function* () {
      const server = setup();
      const signedUp = yield* server.signUp;
      const session = signedUp.headers.getSetCookie()[0]?.split(";")[0] ?? "";
      const fresh = yield* server.send("/sessions/current", { headers: { cookie: session } });
      expect(fresh.headers.get("set-login")).toBe("logged-in");
      // The jar's own request carries the cookie already, so it is left alone.
      const again = yield* server.send("/sessions/current");
      expect(again.headers.get("set-login")).toBe("logged-in");
      expect(fedCmCookie(again).value).toBe("");
    }),
  );

  it.live("follows the account a multi-session browser switches to", () =>
    Effect.gen(function* () {
      const { fedcm, resource, server, signUp, signUpAs } = setup({}, { multiSession: {} });
      yield* signUp;
      const [ada = ""] = Array.fromIterable(MutableHashMap.keys(server.sessions));
      yield* signUpAs("bob@example.com", "Bob");
      const offered = Effect.map(
        Effect.flatMap(fedcm("/fedcm/accounts"), accountsOf),
        ([account]) => account?.name,
      );
      expect(yield* offered).toBe("Bob");
      const switched = yield* resource("PATCH", "/device-sessions/active", {
        data: { type: "device-sessions", id: ada },
      });
      expect(switched.headers.get("set-login")).toBe("logged-in");
      expect(yield* offered).toBe("Ada");
    }),
  );

  it.live("offers no account to a session the user did not sign in to themselves", () =>
    Effect.forEach(
      [{ impersonatedBy: "admin" }, { credentialClass: "machine" }],
      (attributes) =>
        Effect.gen(function* () {
          const { fedcm, server, signUp } = setup();
          yield* signUp;
          expect((yield* fedcm("/fedcm/accounts")).status).toBe(200);
          MutableHashMap.forEach(server.sessions, (session, id) => {
            MutableHashMap.set(server.sessions, id, { ...session, attributes });
          });
          expect((yield* fedcm("/fedcm/accounts")).status).toBe(401);
        }),
      { concurrency: 1 },
    ),
  );

  it.live("is silent when FedCM is off", () =>
    Effect.gen(function* () {
      const server = makeServerFixture({});
      const answer = yield* Effect.promise(() =>
        server.handler(
          new Request("https://app.test/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json", origin: "https://app.test" },
            body: toJson({
              data: {
                type: "users",
                attributes: { email: "b@example.com", password: "password-123-strong" },
              },
            }),
          }),
        ),
      );
      expect(answer.headers.get("set-login")).toBe(null);
      expect(fedCmCookie(answer).value).toBe("");
    }),
  );
});

describe("FedCM ID assertion", () => {
  it.live("is an ID token for the client, with what the prompt disclosed", () =>
    Effect.gen(function* () {
      const { accountId, assert, signUp } = setup();
      yield* signUp;
      const answer = yield* assert(DISCLOSED);
      expect(answer.status).toBe(200);
      expect(answer.headers.get("access-control-allow-origin")).toBe(RP);
      expect(answer.headers.get("access-control-allow-credentials")).toBe("true");
      expect(answer.headers.get("cache-control")).toContain("no-store");
      const claims = yield* claimsOf(answer);
      expect(claims).toMatchObject({
        iss: ISSUER,
        aud: "rp",
        sub: yield* accountId,
        nonce: "n-1",
        name: "Ada",
        email: "ada@example.com",
        email_verified: false,
      });
      expect(claims).toHaveProperty("auth_time");
      expect(claims).not.toHaveProperty("updated_at");
    }),
  );

  it.live("records the consent, so the browser may sign the user in again unprompted", () =>
    Effect.gen(function* () {
      const { assert, fedcm, signUp } = setup();
      yield* signUp;
      expect((yield* assert({ is_auto_selected: "true" })).status).toBe(400);
      yield* assert(DISCLOSED);
      const [account] = yield* accountsOf(yield* fedcm("/fedcm/accounts"));
      expect(account).toMatchObject({
        name: "Ada",
        email: "ada@example.com",
        approved_clients: ["rp"],
      });
      const again = yield* assert({ fields: ALL_FIELDS, is_auto_selected: "true" });
      expect(again.status).toBe(200);
    }),
  );

  it.live("refuses a field the user was not told of, and keeps asking for it", () =>
    Effect.gen(function* () {
      const { assert, fedcm, signUp } = setup();
      yield* signUp;
      const bare = yield* claimsOf(yield* assert());
      expect(bare).not.toHaveProperty("email");
      const undisclosed = yield* assert({ fields: "email" });
      expect(yield* errorOf(undisclosed)).toBe("access_denied");
      // Not approved: the browser would stop disclosing what is still to be asked.
      const [account] = yield* accountsOf(yield* fedcm("/fedcm/accounts"));
      expect(account?.approved_clients).toEqual([]);
      const disclosed = yield* assert({ fields: "email", disclosure_shown_for: "email" });
      expect(yield* claimsOf(disclosed)).toMatchObject({ email: "ada@example.com" });
    }),
  );

  it.live(
    "leaves out what the client may not ask for, and skips consent where the client does",
    () =>
      Effect.gen(function* () {
        const { assert, fedcm, signUp } = setup();
        yield* signUp;
        const mail = yield* assert({ ...DISCLOSED, client_id: "mail" }, "https://mail.test");
        const claims = yield* claimsOf(mail);
        expect(claims).toMatchObject({ aud: "mail", email: "ada@example.com" });
        expect(claims).not.toHaveProperty("name");
        const [account] = yield* accountsOf(yield* fedcm("/fedcm/accounts"));
        expect(account?.approved_clients).toEqual(["mail"]);
        const own = yield* assert({ client_id: "own", fields: "name" }, "https://own.test");
        expect(yield* claimsOf(own)).toMatchObject({ aud: "own", name: "Ada" });
        const machine = yield* assert({ client_id: "machine" }, "https://machine.test");
        expect(yield* errorOf(machine)).toBe("unauthorized_client");
      }),
  );

  it.live("goes only to an origin the client registered", () =>
    Effect.gen(function* () {
      const { assert, signUp } = setup();
      yield* signUp;
      const answers = yield* Effect.all(
        [
          assert({ ...DISCLOSED, client_id: "rp" }, "https://evil.test"),
          assert({ ...DISCLOSED, client_id: "nobody" }),
          assert(DISCLOSED, "null"),
        ],
        { concurrency: 1 },
      );
      expect(answers.map(({ status }) => status)).toEqual([400, 400, 400]);
      expect(answers.map(({ headers }) => headers.get("access-control-allow-origin"))).toEqual([
        null,
        null,
        null,
      ]);
      expect(yield* errorOf(answers[0])).toBe("unauthorized_client");
    }),
  );

  it.live("needs a nonce, wherever the browser puts it, and the signed-in account", () =>
    Effect.gen(function* () {
      const { assert, signOut, signUp } = setup();
      yield* signUp;
      expect(yield* errorOf(yield* assert({ params: "{}" }))).toBe("invalid_request");
      expect(yield* errorOf(yield* assert({ params: "nonsense" }))).toBe("invalid_request");
      const older = yield* assert({ params: "", nonce: "n-2" });
      expect(yield* claimsOf(older)).toMatchObject({ nonce: "n-2" });
      expect(yield* errorOf(yield* assert({ account_id: "someone-else" }))).toBe("access_denied");
      yield* signOut;
    }),
  );

  it.live("answers 401 once the user signed out", () =>
    Effect.gen(function* () {
      const { post, signOut, signUp } = setup();
      yield* signUp;
      yield* signOut;
      const answer = yield* post("/fedcm/assertion", { client_id: "rp", account_id: "u" });
      expect(answer.status).toBe(401);
      expect(yield* errorOf(answer)).toBe("access_denied");
    }),
  );
});

describe("FedCM disconnect", () => {
  it.live("withdraws the consent for the account the client names", () =>
    Effect.gen(function* () {
      const { accountId, assert, fedcm, post, signUp } = setup();
      yield* signUp;
      yield* assert(DISCLOSED);
      const wrong = yield* post("/fedcm/disconnect", { client_id: "rp", account_hint: "nobody" });
      expect(yield* errorOf(wrong)).toBe("access_denied");
      const id = yield* accountId;
      const answer = yield* post("/fedcm/disconnect", { client_id: "rp", account_hint: id });
      expect(yield* jsonOf(answer)).toEqual({ account_id: id });
      expect(answer.headers.get("access-control-allow-origin")).toBe(RP);
      const [account] = yield* accountsOf(yield* fedcm("/fedcm/accounts"));
      expect(account?.approved_clients).toEqual([]);
    }),
  );
});
