import { describe, expect, it } from "vite-plus/test";
import * as Schema from "effect/Schema";
import { FIXTURE_DEVICE_CLIENT, makeServerFixture } from "../client/testing/fixture.ts";
import { dpopKey, dpopProof, type DpopKey } from "../testing/TestDpop.ts";
import { DPOP_JKT_ATTRIBUTE } from "../Types.ts";
import { BEARER_TOKEN_HEADER } from "./HttpServer.ts";

type Handler = (request: Request) => Promise<Response>;

const PASSWORD = "correct horse battery staple";
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const TokenBody = Schema.Struct({ access_token: Schema.String, token_type: Schema.String });
const CodeBody = Schema.Struct({ device_code: Schema.String, user_code: Schema.String });
const decode = async <S extends Schema.ConstraintDecoder<unknown>>(res: Response, schema: S) =>
  Schema.decodeUnknownSync(Schema.fromJsonString(schema))(await res.text());

const fixture = (sessionDpop?: boolean | { readonly origin?: string }) =>
  makeServerFixture({
    features: true,
    cookie: { bearerMode: true },
    ...(sessionDpop !== undefined && { sessionDpop }),
  });

let accounts = 0;
/** Sign up a fresh account, with a DPoP proof by `key` when given; answers the session token. */
const signUp = async (handler: Handler, key?: DpopKey, origin = "http://test") => {
  accounts += 1;
  const res = await handler(
    new Request("http://test/users", {
      method: "POST",
      headers: {
        "content-type": "application/vnd.api+json",
        ...(key !== undefined && { dpop: dpopProof(key, { htm: "POST", htu: `${origin}/users` }) }),
      },
      body: encodeJson({
        data: {
          type: "users",
          attributes: { email: `dpop-${accounts}@example.com`, password: PASSWORD },
        },
      }),
    }),
  );
  expect(res.status).toBe(201);
  const token = res.headers.get(BEARER_TOKEN_HEADER);
  expect(token).not.toBeNull();
  return { token: token ?? "", cookie: res.headers.get("set-cookie") ?? "" };
};

const current = (handler: Handler, headers: Record<string, string>) =>
  handler(new Request("http://test/sessions/current", { headers }));

/** `GET /sessions/current` presenting `token` under the DPoP scheme with a proof by `key`. */
const presentBound = (handler: Handler, token: string, key: DpopKey, origin = "http://test") =>
  current(handler, {
    authorization: `DPoP ${token}`,
    dpop: dpopProof(key, { htm: "GET", htu: `${origin}/sessions/current`, accessToken: token }),
  });

const expectDpopRefusal = (res: Response) => {
  expect(res.status).toBe(401);
};

describe("HTTP session DPoP binding (RFC 9449)", () => {
  it("is off by default: a proof on sign-up is ignored and the token stays a bearer", async () => {
    const server = fixture();
    const { token } = await signUp(server.handler, dpopKey());
    const [session] = [...server.sessions].map(([, value]) => value);
    expect(session?.attributes[DPOP_JKT_ATTRIBUTE]).toBeUndefined();
    expect((await current(server.handler, { authorization: `Bearer ${token}` })).status).toBe(200);
  });

  it("binds a session issued with a proof, which then needs a fresh proof by that key", async () => {
    const server = fixture(true);
    const key = dpopKey();
    const { token } = await signUp(server.handler, key);
    expect((await presentBound(server.handler, token, key)).status).toBe(200);
    // A second request needs its own proof: each jti is spent once.
    expect((await presentBound(server.handler, token, key)).status).toBe(200);
  });

  it("refuses a bound token as a bearer, from the cookie, without a proof or with another key", async () => {
    const server = fixture(true);
    const key = dpopKey();
    const { token, cookie } = await signUp(server.handler, key);
    expectDpopRefusal(await current(server.handler, { authorization: `Bearer ${token}` }));
    expectDpopRefusal(await current(server.handler, { cookie: cookie.split(";")[0] ?? "" }));
    const missing = await current(server.handler, { authorization: `DPoP ${token}` });
    expectDpopRefusal(missing);
    expect(missing.headers.get("www-authenticate")).toContain("invalid_dpop_proof");
    expectDpopRefusal(await presentBound(server.handler, token, dpopKey()));
    // A proof by the right key sent beside a bearer presentation does not count.
    expectDpopRefusal(
      await current(server.handler, {
        authorization: `Bearer ${token}`,
        dpop: dpopProof(key, { htm: "GET", htu: "http://test/sessions/current" }),
      }),
    );
  });

  it("refuses a replayed proof, one for another URL and one over another token", async () => {
    const server = fixture(true);
    const key = dpopKey();
    const { token } = await signUp(server.handler, key);
    const proof = dpopProof(key, {
      htm: "GET",
      htu: "http://test/sessions/current",
      accessToken: token,
    });
    const headers = { authorization: `DPoP ${token}`, dpop: proof };
    expect((await current(server.handler, headers)).status).toBe(200);
    expectDpopRefusal(await current(server.handler, headers));
    expectDpopRefusal(
      await current(server.handler, {
        authorization: `DPoP ${token}`,
        dpop: dpopProof(key, { htm: "GET", htu: "http://test/users", accessToken: token }),
      }),
    );
    expectDpopRefusal(
      await current(server.handler, {
        authorization: `DPoP ${token}`,
        dpop: dpopProof(key, {
          htm: "GET",
          htu: "http://test/sessions/current",
          accessToken: "another-token",
        }),
      }),
    );
  });

  it("answers a malformed proof on sign-up with 400 and issues nothing", async () => {
    const server = fixture(true);
    const res = await server.handler(
      new Request("http://test/users", {
        method: "POST",
        headers: { "content-type": "application/vnd.api+json", dpop: "not-a-proof" },
        body: encodeJson({
          data: {
            type: "users",
            attributes: { email: "bad-proof@example.com", password: PASSWORD },
          },
        }),
      }),
    );
    expect(res.status).toBe(400);
    expect(res.headers.get("www-authenticate")).toContain("invalid_dpop_proof");
    expect([...server.sessions]).toHaveLength(0);
  });

  it("leaves a session issued without a proof a bearer", async () => {
    const server = fixture(true);
    const { token } = await signUp(server.handler);
    expect((await current(server.handler, { authorization: `Bearer ${token}` })).status).toBe(200);
  });

  it("checks htu against the configured public origin", async () => {
    const server = fixture({ origin: "https://auth.example.com" });
    const key = dpopKey();
    const { token } = await signUp(server.handler, key, "https://auth.example.com");
    expect(
      (await presentBound(server.handler, token, key, "https://auth.example.com")).status,
    ).toBe(200);
    expectDpopRefusal(await presentBound(server.handler, token, key));
  });

  it("answers the device grant's token response as token_type DPoP when bound", async () => {
    const server = fixture(true);
    const form = (path: string, params: Record<string, string>, headers = {}) =>
      server.handler(
        new Request(`http://test${path}`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
          body: new URLSearchParams(params).toString(),
        }),
      );
    const code = await decode(
      await form("/device/code", { client_id: FIXTURE_DEVICE_CLIENT.id }),
      CodeBody,
    );
    const approver = await signUp(server.handler);
    const approve = await server.handler(
      new Request("http://test/device-authorizations/decisions", {
        method: "POST",
        headers: {
          "content-type": "application/vnd.api+json",
          authorization: `Bearer ${approver.token}`,
        },
        body: encodeJson({
          data: {
            type: "device-authorization-decisions",
            attributes: { userCode: code.user_code, decision: "approved" },
          },
        }),
      }),
    );
    expect(approve.status).toBe(200);
    const key = dpopKey();
    const token = await decode(
      await form(
        "/device/token",
        {
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: code.device_code,
          client_id: FIXTURE_DEVICE_CLIENT.id,
        },
        { dpop: dpopProof(key, { htm: "POST", htu: "http://test/device/token" }) },
      ),
      TokenBody,
    );
    expect(token.token_type).toBe("DPoP");
    expect((await presentBound(server.handler, token.access_token, key)).status).toBe(200);
    expectDpopRefusal(
      await current(server.handler, { authorization: `Bearer ${token.access_token}` }),
    );
  });
});
