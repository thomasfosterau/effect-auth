import { describe, expect, it } from "vite-plus/test";
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { makeServerFixture } from "../client/testing/fixture.ts";
import * as DeviceBoundSession from "../DeviceBoundSession.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { testRootSecretLayer } from "../testing/RootSecret.ts";
import { dbscKey, dbscProof, type DbscKey } from "../testing/TestDbsc.ts";
import { DEVICE_BOUND_KEY_ATTRIBUTE } from "../Types.ts";
import { BEARER_TOKEN_HEADER, type AuthWebHandlerOptions } from "./HttpServer.ts";
import { asSameOriginBrowser } from "../testing/SameOriginBrowser.ts";

type Handler = (request: Request) => Promise<Response>;

const PASSWORD = "correct horse battery staple";
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const Instructions = Schema.Struct({
  session_identifier: Schema.String,
  refresh_url: Schema.String,
  credentials: Schema.Array(
    Schema.Struct({ type: Schema.String, name: Schema.String, attributes: Schema.String }),
  ),
});

const CACHE = { enabled: true, secret: Redacted.make("a-session-cache-secret-of-32-bytes!") };

const fixture = (
  deviceBoundSessions?: AuthWebHandlerOptions["deviceBoundSessions"],
  sessionCache?: typeof CACHE,
) => {
  const server = makeServerFixture({
    features: true,
    cookie: { bearerMode: true, ...(sessionCache !== undefined && { cache: sessionCache }) },
    ...(deviceBoundSessions !== undefined && { deviceBoundSessions }),
  });
  return { ...server, handler: asSameOriginBrowser(server.handler) };
};

/** `name=value` of each cookie a response sets. */
const setCookies = (res: Response): ReadonlyArray<string> =>
  res.headers.getSetCookie().map((cookie) => cookie.split(";")[0] ?? "");

const cookieNamed = (res: Response, suffix: string) =>
  setCookies(res).find((cookie) => cookie.split("=")[0]?.endsWith(suffix));

/** A `"<value>"` structured-field string's parameter `name`. */
const parameter = (header: string, name: string) =>
  new RegExp(`${name}="([^"]*)"`).exec(header)?.[1];

let accounts = 0;
/** Sign up a fresh account; answers its session cookie and the registration header. */
const signUp = async (handler: Handler) => {
  accounts += 1;
  const res = await handler(
    new Request("http://test/users", {
      method: "POST",
      headers: { "content-type": "application/vnd.api+json" },
      body: encodeJson({
        data: {
          type: "users",
          attributes: { email: `dbsc-${accounts}@example.com`, password: PASSWORD },
        },
      }),
    }),
  );
  expect(res.status).toBe(201);
  const session = setCookies(res)[0] ?? "";
  return {
    session,
    token: res.headers.get(BEARER_TOKEN_HEADER) ?? "",
    registration: res.headers.get("secure-session-registration"),
  };
};

const register = (handler: Handler, cookie: string, proof?: string) =>
  handler(
    new Request("http://test/device-bound-sessions", {
      method: "POST",
      headers: { cookie, ...(proof !== undefined && { "secure-session-response": proof }) },
    }),
  );

const refresh = (handler: Handler, cookie: string, sessionId: string, proof?: string) =>
  handler(
    new Request("http://test/device-bound-sessions/refresh", {
      method: "POST",
      headers: {
        cookie,
        "sec-secure-session-id": `"${sessionId}"`,
        ...(proof !== undefined && { "secure-session-response": `"${proof}"` }),
      },
    }),
  );

const current = (handler: Handler, cookie: string) =>
  handler(new Request("http://test/sessions/current", { headers: { cookie } }));

/** Sign up and bind the session to `key`; answers the cookies and the instructions. */
const bound = async (handler: Handler, key: DbscKey) => {
  const { session, registration } = await signUp(handler);
  const challenge = parameter(registration ?? "", "challenge") ?? "";
  const res = await register(handler, session, dbscProof(key, challenge, "header"));
  expect(res.status).toBe(200);
  const instructions = Schema.decodeSync(Schema.fromJsonString(Instructions))(await res.text());
  return { session, boundCookie: cookieNamed(res, "_dbsc") ?? "", instructions };
};

/** Answer a refresh's `403` challenge with a proof by `key`. */
const refreshWith = async (handler: Handler, session: string, sessionId: string, key: DbscKey) => {
  const challenged = await refresh(handler, session, sessionId);
  expect(challenged.status).toBe(403);
  const header = challenged.headers.get("secure-session-challenge") ?? "";
  expect(parameter(header, "id")).toBe(sessionId);
  const challenge = /^"([^"]*)"/.exec(header)?.[1] ?? "";
  return refresh(handler, session, sessionId, dbscProof(key, challenge, "none"));
};

/** Make every stored session `seconds` older. */
const age = (server: ReturnType<typeof fixture>, seconds: number) =>
  Array.forEach(Array.fromIterable(server.sessions), ([id, session]) =>
    MutableHashMap.set(server.sessions, id, {
      ...session,
      createdAt: DateTime.subtract(DateTime.makeUnsafe(session.createdAt), { seconds }),
    }),
  );

describe("HTTP device-bound sessions (W3C DBSC)", () => {
  it("is off by default: no registration header, and the endpoints answer 404", async () => {
    const server = fixture();
    const { session, registration } = await signUp(server.handler);
    expect(registration).toBeNull();
    expect((await register(server.handler, session)).status).toBe(404);
  });

  it("offers registration on sign-in and binds the session to the proved key", async () => {
    const server = fixture(true);
    const key = dbscKey();
    const { session, registration } = await signUp(server.handler);
    expect(registration).toMatch(/^\(ES256 RS256\);path="\/device-bound-sessions";challenge="/);
    const challenge = parameter(registration ?? "", "challenge") ?? "";
    const res = await register(server.handler, session, dbscProof(key, challenge, "header"));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toContain("no-store");
    const instructions = Schema.decodeSync(Schema.fromJsonString(Instructions))(await res.text());
    const [stored] = [...server.sessions].map(([, value]) => value);
    expect(instructions.session_identifier).toBe(stored?.id);
    expect(instructions.refresh_url).toBe("/device-bound-sessions/refresh");
    expect(instructions.credentials[0]?.name.endsWith("_dbsc")).toBe(true);
    expect(stored?.attributes[DEVICE_BOUND_KEY_ATTRIBUTE]).toEqual(key.jwk);
  });

  it("accepts the public key in the proof's claims", async () => {
    const server = fixture(true);
    const key = dbscKey();
    const { session, registration } = await signUp(server.handler);
    const challenge = parameter(registration ?? "", "challenge") ?? "";
    expect(
      (await register(server.handler, session, dbscProof(key, challenge, "claims"))).status,
    ).toBe(200);
  });

  it("then accepts the session cookie only beside a current bound cookie", async () => {
    const server = fixture(true);
    const { session, boundCookie } = await bound(server.handler, dbscKey());
    expect((await current(server.handler, session)).status).toBe(401);
    expect((await current(server.handler, `${session}; ${boundCookie}`)).status).toBe(200);
  });

  it("clears the cached snapshot of the unbound session when it is bound", async () => {
    const server = fixture(true, CACHE);
    const { session, registration } = await signUp(server.handler);
    const snapshot = cookieNamed(await current(server.handler, session), "_data") ?? "";
    expect(snapshot).not.toBe("");
    const challenge = parameter(registration ?? "", "challenge") ?? "";
    const res = await register(server.handler, session, dbscProof(dbscKey(), challenge, "header"));
    expect(cookieNamed(res, "_data")).toBe(`${snapshot.split("=")[0]}=`);
  });

  it("refuses a bound cookie issued for another session", async () => {
    const server = fixture(true);
    const first = await bound(server.handler, dbscKey());
    const second = await bound(server.handler, dbscKey());
    expect((await current(server.handler, `${second.session}; ${first.boundCookie}`)).status).toBe(
      401,
    );
  });

  it("refuses a registration proved over another session's challenge", async () => {
    const server = fixture(true);
    const other = await signUp(server.handler);
    const { session } = await signUp(server.handler);
    const challenge = parameter(other.registration ?? "", "challenge") ?? "";
    expect(
      (await register(server.handler, session, dbscProof(dbscKey(), challenge, "header"))).status,
    ).toBe(400);
  });

  it("refuses a second registration of a bound session", async () => {
    const server = fixture(true);
    const { session, boundCookie } = await bound(server.handler, dbscKey());
    const { registration } = await signUp(server.handler);
    const proof = dbscProof(dbscKey(), parameter(registration ?? "", "challenge") ?? "", "header");
    expect((await register(server.handler, `${session}; ${boundCookie}`, proof)).status).toBe(400);
    expect((await register(server.handler, session, proof)).status).toBe(401);
  });

  it("binds one key when two registrations of a session race", async () => {
    const server = fixture(true);
    const { session, registration } = await signUp(server.handler);
    const [id = ""] = [...server.sessions].map(([key]) => key);
    const offered = parameter(registration ?? "", "challenge") ?? "";
    const another = await Effect.runPromise(
      Clock.currentTimeMillis.pipe(
        Effect.flatMap((now) => DeviceBoundSession.challenge(id, now - 1000)),
        Effect.provide(Layer.merge(testRootSecretLayer, PlatformCrypto.layer)),
      ),
    );
    const keys = [dbscKey(), dbscKey()] as const;
    const answers = await Promise.all([
      register(server.handler, session, dbscProof(keys[0], offered, "header")),
      register(server.handler, session, dbscProof(keys[1], another, "header")),
    ]);
    const winners = keys.filter((_, index) => answers[index]?.status === 200);
    expect(winners).toHaveLength(1);
    expect(
      Option.getOrUndefined(MutableHashMap.get(server.sessions, id))?.attributes[
        DEVICE_BOUND_KEY_ATTRIBUTE
      ],
    ).toEqual(winners[0]?.jwk);
  });

  it("refreshes the bound cookie through a challenge answered by the bound key", async () => {
    const server = fixture(true);
    const key = dbscKey();
    const { session, instructions } = await bound(server.handler, key);
    const res = await refreshWith(server.handler, session, instructions.session_identifier, key);
    expect(res.status).toBe(200);
    const fresh = cookieNamed(res, "_dbsc") ?? "";
    expect((await current(server.handler, `${session}; ${fresh}`)).status).toBe(200);
  });

  it("refuses a refresh proved by another key, which ends the binding", async () => {
    const server = fixture(true);
    const { session, instructions } = await bound(server.handler, dbscKey());
    const res = await refreshWith(
      server.handler,
      session,
      instructions.session_identifier,
      dbscKey(),
    );
    expect(res.status).toBe(401);
  });

  it("spends each refresh proof once", async () => {
    const server = fixture(true);
    const key = dbscKey();
    const { session, instructions } = await bound(server.handler, key);
    const id = instructions.session_identifier;
    const challenged = await refresh(server.handler, session, id);
    const challenge =
      /^"([^"]*)"/.exec(challenged.headers.get("secure-session-challenge") ?? "")?.[1] ?? "";
    const proof = dbscProof(key, challenge, "none");
    expect((await refresh(server.handler, session, id, proof)).status).toBe(200);
    expect((await refresh(server.handler, session, id, proof)).status).toBe(401);
  });

  it("refuses a refresh naming a session the session cookie does not", async () => {
    const server = fixture(true);
    const key = dbscKey();
    const first = await bound(server.handler, key);
    const second = await bound(server.handler, dbscKey());
    expect(
      (await refresh(server.handler, second.session, first.instructions.session_identifier)).status,
    ).toBe(401);
  });

  it("refuses to refresh a session that was never bound", async () => {
    const server = fixture(true);
    const { session } = await signUp(server.handler);
    const [stored] = [...server.sessions].map(([, value]) => value);
    expect((await refresh(server.handler, session, stored?.id ?? "")).status).toBe(401);
  });

  describe("required", () => {
    it("accepts an unbound session only while the browser has time to register", async () => {
      const server = fixture({ required: true, registrationWindow: "60 seconds" });
      const { session } = await signUp(server.handler);
      expect((await current(server.handler, session)).status).toBe(200);
      age(server, 61);
      expect((await current(server.handler, session)).status).toBe(401);
    });

    it("holds a cached snapshot to the window too", async () => {
      const server = fixture({ required: true, registrationWindow: "1 second" }, CACHE);
      const { session } = await signUp(server.handler);
      const snapshot = cookieNamed(await current(server.handler, session), "_data") ?? "";
      expect((await current(server.handler, `${session}; ${snapshot}`)).status).toBe(200);
      await Effect.runPromise(Effect.sleep("1100 millis"));
      expect((await current(server.handler, `${session}; ${snapshot}`)).status).toBe(401);
    });

    it("keeps a bound session working past the window", async () => {
      const server = fixture({ required: true, registrationWindow: "60 seconds" });
      const { session, boundCookie } = await bound(server.handler, dbscKey());
      age(server, 61);
      expect((await current(server.handler, `${session}; ${boundCookie}`)).status).toBe(200);
    });

    it("never holds a bearer presentation to it", async () => {
      const server = fixture({ required: true, registrationWindow: "60 seconds" });
      const { token } = await signUp(server.handler);
      age(server, 61);
      const res = await server.handler(
        new Request("http://test/sessions/current", {
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(res.status).toBe(200);
    });
  });
});
