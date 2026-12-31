import * as crypto from "node:crypto";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { afterEach, assert, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { CurrentCredential, CurrentPrincipal } from "./Authorizer.ts";
import * as CloudflareAccess from "./CloudflareAccess.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import { CurrentUser } from "./SessionContext.ts";
import * as SessionResolution from "./SessionResolution.ts";
import { memoryUserStore, memoryUserTable } from "./testing/MemoryStores.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import { runPromiseHttp } from "./testing/HttpClient.ts";

const TEAM = "example-team.cloudflareaccess.com";
const ISSUER = `https://${TEAM}`;
const AUD = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2";
const CERTS_URL = `${ISSUER}/cdn-cgi/access/certs`;

// --- A fake Access team: RSA keys, a signer and the published key set --------

const rsaKey = (kid: string) => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  return { kid, privateKey, jwk: { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256" } };
};

const KEY_A = rsaKey("key-a");
const KEY_B = rsaKey("key-b");

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const b64 = (value: Schema.Json): string =>
  Buffer.from(encodeJson(value), "utf8").toString("base64url");

const sign = (
  payload: Types.JsonObject,
  options: { readonly key?: typeof KEY_A; readonly header?: Types.JsonObject } = {},
): string => {
  const key = options.key ?? KEY_A;
  const header = options.header ?? { alg: "RS256", kid: key.kid, typ: "JWT" };
  const input = `${b64(header)}.${b64(payload)}`;
  const signature = crypto.sign("sha256", Buffer.from(input), key.privateKey);
  return `${input}.${signature.toString("base64url")}`;
};

const nowMs = () => DateTime.toEpochMillis(DateTime.nowUnsafe());
const nowSec = () => Math.floor(nowMs() / 1000);
const nowDate = () => DateTime.nowUnsafe();

const userClaims = (overrides: Types.JsonObject = {}): Types.JsonObject => ({
  aud: [AUD],
  email: "Ada@Example.com",
  exp: nowSec() + 300,
  iat: nowSec(),
  nbf: nowSec(),
  iss: ISSUER,
  type: "app",
  identity_nonce: "nonce-1",
  sub: "7335d417-61da-459d-899c-0a01c76a2f94",
  country: "AU",
  ...overrides,
});

const serviceTokenClaims = (overrides: Types.JsonObject = {}): Types.JsonObject => ({
  aud: [AUD],
  common_name: "client-id.access",
  exp: nowSec() + 300,
  iat: nowSec(),
  iss: ISSUER,
  type: "app",
  sub: "",
  ...overrides,
});

// --- A swappable fetch that serves the key set and counts requests ----------

let publishedKeys: ReadonlyArray<object> = [KEY_A.jwk];
let fetches: Array<string> = [];
let fetchFails = false;
const originalFetch = globalThis.fetch;

beforeEach(() => {
  publishedKeys = [KEY_A.jwk];
  fetches = [];
  fetchFails = false;
  globalThis.fetch = (input) => {
    fetches.push(Predicate.isString(input) ? input : input instanceof URL ? input.href : input.url);
    if (fetchFails) return Promise.reject(new TypeError("network down"));
    return Promise.resolve(Response.json({ keys: publishedKeys }));
  };
});

afterEach(() => {
  globalThis.fetch = originalFetch;
});

const config: CloudflareAccess.CloudflareAccessConfig = { teamDomain: TEAM, audience: AUD };

const run = <A, E>(
  effect: Effect.Effect<A, E, CloudflareAccess.CloudflareAccessVerifier>,
  overrides: Partial<CloudflareAccess.CloudflareAccessConfig> = {},
) =>
  runPromiseHttp(
    effect.pipe(
      Effect.provide(CloudflareAccess.CloudflareAccessVerifier.layer({ ...config, ...overrides })),
    ),
  );

const verify = (token: string) =>
  Effect.gen(function* () {
    const access = yield* CloudflareAccess.CloudflareAccessVerifier;
    return yield* access.verify(token);
  });

const refusal = (token: string, overrides: Partial<CloudflareAccess.CloudflareAccessConfig> = {}) =>
  run(Effect.flip(verify(token)).pipe(Effect.map((error) => error.reason)), overrides);

describe("CloudflareAccessVerifier.verify", () => {
  it.effect("accepts a user token and returns its identity", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => run(verify(sign(userClaims()))));
      expect(identity.kind).toBe("user");
      expect(identity.email).toBe("Ada@Example.com");
      expect(identity.subject).toBe("7335d417-61da-459d-899c-0a01c76a2f94");
      expect(identity.country).toBe("AU");
      expect(identity.identityNonce).toBe("nonce-1");
      expect(DateTime.toEpochMillis(identity.expiresAt)).toBeGreaterThan(nowMs());
      expect(fetches).toEqual([CERTS_URL]);
    }),
  );

  it.effect("accepts a service token as a service-token identity", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => run(verify(sign(serviceTokenClaims()))));
      expect(identity.kind).toBe("service-token");
      expect(identity.subject).toBe("client-id.access");
      expect(identity.commonName).toBe("client-id.access");
      expect(identity.email).toBeUndefined();
    }),
  );

  it.effect("accepts the team domain with a scheme and trailing slash, and several audiences", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() =>
        run(verify(sign(userClaims({ aud: AUD }))), {
          teamDomain: `https://${TEAM}/`,
          audience: ["another-app", AUD],
        }),
      );
      expect(identity.kind).toBe("user");
    }),
  );

  it.effect("refuses a token signed by a key the team did not publish", () =>
    Effect.gen(function* () {
      const forged = sign(userClaims(), { key: { ...KEY_B, kid: KEY_A.kid } });
      expect(yield* Effect.promise(() => refusal(forged))).toBe("signature");
    }),
  );

  it.effect("refuses a payload changed after signing", () =>
    Effect.gen(function* () {
      const [header, , signature] = sign(userClaims()).split(".");
      const tampered = `${header}.${b64(userClaims({ email: "eve@example.com" }))}.${signature}`;
      expect(yield* Effect.promise(() => refusal(tampered))).toBe("signature");
    }),
  );

  it.each([
    ["none", { alg: "none", kid: KEY_A.kid }],
    ["HS256", { alg: "HS256", kid: KEY_A.kid }],
    ["ES256", { alg: "ES256", kid: KEY_A.kid }],
  ])("refuses the %s algorithm without fetching keys", async (_name, header) => {
    expect(await refusal(sign(userClaims(), { header }))).toBe("algorithm");
    expect(fetches).toEqual([]);
  });

  it.effect("refuses a token with no kid", () =>
    Effect.gen(function* () {
      expect(
        yield* Effect.promise(() => refusal(sign(userClaims(), { header: { alg: "RS256" } }))),
      ).toBe("key");
    }),
  );

  it.effect("refuses another team's issuer", () =>
    Effect.gen(function* () {
      expect(
        yield* Effect.promise(() =>
          refusal(sign(userClaims({ iss: "https://evil.cloudflareaccess.com" }))),
        ),
      ).toBe("issuer");
    }),
  );

  it.effect("refuses another application's audience", () =>
    Effect.gen(function* () {
      expect(yield* Effect.promise(() => refusal(sign(userClaims({ aud: ["other-app"] }))))).toBe(
        "audience",
      );
    }),
  );

  it.effect("refuses an expired token, past the clock tolerance", () =>
    Effect.gen(function* () {
      expect(yield* Effect.promise(() => refusal(sign(userClaims({ exp: nowSec() - 120 }))))).toBe(
        "expired",
      );
    }),
  );

  it.effect("accepts a token expired within the clock tolerance", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() =>
        run(verify(sign(userClaims({ exp: nowSec() - 10 })))),
      );
      expect(identity.kind).toBe("user");
    }),
  );

  it.effect("refuses a token without exp", () =>
    Effect.gen(function* () {
      const { exp: _exp, ...claims } = userClaims();
      expect(yield* Effect.promise(() => refusal(sign(claims)))).toBe("claims");
    }),
  );

  it.effect("refuses a token that is not valid yet", () =>
    Effect.gen(function* () {
      expect(yield* Effect.promise(() => refusal(sign(userClaims({ nbf: nowSec() + 600 }))))).toBe(
        "not-yet-valid",
      );
    }),
  );

  it.effect("refuses a token that names neither a user nor a service token", () =>
    Effect.gen(function* () {
      expect(yield* Effect.promise(() => refusal(sign(userClaims({ email: "" }))))).toBe("claims");
    }),
  );

  it.each(["", "abc", "a.b", "a.b.c.d", "!!!.###.$$$"])(
    "refuses the malformed token %j",
    async (token) => {
      expect(await refusal(token)).toBe("malformed");
    },
  );
});

describe("CloudflareAccessVerifier key cache", () => {
  it.effect("fetches the key set once for many tokens", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run(
          Effect.forEach(Array.range(1, 5), () => verify(sign(userClaims())), {
            concurrency: 1,
            discard: true,
          }),
        ),
      );
      expect(fetches).toHaveLength(1);
    }),
  );

  it.effect("shares one fetch between concurrent first requests", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run(
          Effect.all(
            globalThis.Array.from({ length: 10 }, () => verify(sign(userClaims()))),
            { concurrency: "unbounded" },
          ),
        ),
      );
      expect(fetches).toHaveLength(1);
    }),
  );

  it.effect("refetches when a token names a rotated-in key", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            yield* TestClock.setTime(nowMs());
            yield* verify(sign(userClaims()));
            publishedKeys = [KEY_A.jwk, KEY_B.jwk];
            yield* TestClock.adjust("31 seconds");
            const identity = yield* verify(sign(userClaims(), { key: KEY_B }));
            expect(identity.kind).toBe("user");
          }).pipe(Effect.provide(TestClock.layer())),
        ),
      );
      expect(fetches).toHaveLength(2);
    }),
  );

  it.effect("does not refetch for unknown kids more than once per interval", () =>
    Effect.gen(function* () {
      const reasons = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            yield* TestClock.setTime(nowMs());
            yield* verify(sign(userClaims()));
            const forged = globalThis.Array.from({ length: 20 }, (_, index) =>
              sign(userClaims(), { header: { alg: "RS256", kid: `forged-${index}` } }),
            );
            return yield* Effect.forEach(
              forged,
              (token) => Effect.flip(verify(token)).pipe(Effect.map((error) => error.reason)),
              { concurrency: 1 },
            );
          }).pipe(Effect.provide(TestClock.layer())),
        ),
      );
      expect(reasons).toEqual(Array.replicate("key", 20));
      // The first token's fetch; the forged kids arrive inside the interval.
      expect(fetches).toHaveLength(1);
    }),
  );

  it.effect("refetches once the key set's TTL has passed", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            yield* TestClock.setTime(nowMs());
            yield* verify(sign(userClaims({ exp: nowSec() + 7200 })));
            yield* TestClock.adjust("61 minutes");
            yield* verify(sign(userClaims({ exp: nowSec() + 7200 })));
          }).pipe(Effect.provide(TestClock.layer())),
        ),
      );
      expect(fetches).toHaveLength(2);
    }),
  );

  it.effect("keeps serving a cached key when a refresh fails", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            yield* TestClock.setTime(nowMs());
            yield* verify(sign(userClaims({ exp: nowSec() + 7200 })));
            yield* TestClock.adjust("61 minutes");
            fetchFails = true;
            const identity = yield* verify(sign(userClaims({ exp: nowSec() + 7200 })));
            expect(identity.kind).toBe("user");
          }).pipe(Effect.provide(TestClock.layer())),
        ),
      );
      expect(fetches).toHaveLength(2);
    }),
  );

  it.effect("fails with jwks when the first fetch fails", () =>
    Effect.gen(function* () {
      fetchFails = true;
      expect(yield* Effect.promise(() => refusal(sign(userClaims())))).toBe("jwks");
    }),
  );

  it.effect("fails with jwks on a key set that is not a JWKS", () =>
    Effect.gen(function* () {
      globalThis.fetch = () => Promise.resolve(Response.json({ keys: "nope" }));
      expect(yield* Effect.promise(() => refusal(sign(userClaims())))).toBe("jwks");
    }),
  );

  it.effect("fails with jwks on a non-2xx key set response", () =>
    Effect.gen(function* () {
      globalThis.fetch = () => Promise.resolve(new Response("down", { status: 503 }));
      expect(yield* Effect.promise(() => refusal(sign(userClaims())))).toBe("jwks");
    }),
  );
});

const verifyRequest = (headers: Record<string, string>) =>
  Effect.gen(function* () {
    const access = yield* CloudflareAccess.CloudflareAccessVerifier;
    return yield* access.verifyRequest(SessionResolution.fromHeaders(new Headers(headers)));
  });

describe("CloudflareAccessVerifier.verifyRequest", () => {
  it.effect("is none, without a fetch, when the request carries no token", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => run(verifyRequest({})));
      expect(Option.isNone(identity)).toBe(true);
      expect(fetches).toEqual([]);
    }),
  );

  it.effect("reads the Cf-Access-Jwt-Assertion header", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() =>
        run(verifyRequest({ "Cf-Access-Jwt-Assertion": sign(userClaims()) })),
      );
      assert(Option.isSome(identity));
      expect(identity.value.email).toBe("Ada@Example.com");
    }),
  );

  it.effect("ignores the cookie unless the cookie source is enabled", () =>
    Effect.gen(function* () {
      const cookie = `CF_Authorization=${sign(userClaims())}`;
      expect(Option.isNone(yield* Effect.promise(() => run(verifyRequest({ cookie }))))).toBe(true);
      const identity = yield* Effect.promise(() =>
        run(verifyRequest({ cookie }), { sources: ["header", "cookie"] }),
      );
      expect(Option.isSome(identity)).toBe(true);
    }),
  );

  it.effect("prefers the header and refuses an invalid one rather than fall back", () =>
    Effect.gen(function* () {
      const reason = yield* Effect.promise(() =>
        run(
          Effect.flip(
            verifyRequest({
              "Cf-Access-Jwt-Assertion": "garbage",
              cookie: `CF_Authorization=${sign(userClaims())}`,
            }),
          ).pipe(Effect.map((error) => error.reason)),
          { sources: ["header", "cookie"] },
        ),
      );
      expect(reason).toBe("malformed");
    }),
  );
});

describe("CloudflareAccessVerifier.layer config", () => {
  it.each([
    [{ teamDomain: "", audience: AUD }],
    [{ teamDomain: "https://team.cloudflareaccess.com/path", audience: AUD }],
    [{ teamDomain: "not a domain", audience: AUD }],
    [{ teamDomain: TEAM, audience: [] }],
    [{ teamDomain: TEAM, audience: " " }],
    [{ teamDomain: TEAM, audience: AUD, sources: [] }],
  ])("fails to build with %j", async (bad) => {
    const exit = await runPromiseHttp(
      Effect.flip(CloudflareAccess.make(bad)).pipe(Effect.map((error) => error.reason)),
    );
    expect(exit).toBe("config");
  });
});

// --- Mapping an identity to a user ------------------------------------------

const setup = (identifier: { readonly verified: boolean }, attributes: Types.JsonObject = {}) => {
  const table = memoryUserTable();
  const now = nowDate();
  const user: Types.User = { id: "u-1", createdAt: now, updatedAt: now, attributes };
  MutableHashMap.set(table.users, user.id, user);
  const records = MutableHashMap.empty<string, Identifier>();
  const record = makeIdentifier({
    userId: user.id,
    type: "email",
    value: "ada@example.com",
    verified: identifier.verified,
    now,
  });
  MutableHashMap.set(records, record.id, record);
  return Layer.mergeAll(
    Layer.succeed(UserStore)(memoryUserStore(table)),
    Layer.succeed(IdentifierStore)(memoryIdentifierStore(records)),
  );
};

const identityFor = (claims: Types.JsonObject) => run(verify(sign(claims)));

describe("findUser and userContextLayer", () => {
  it.effect("finds the owner of a verified email, case-insensitively", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => identityFor(userClaims()));
      const user = yield* CloudflareAccess.findUser(identity).pipe(
        Effect.provide(setup({ verified: true })),
      );
      assert(Option.isSome(user));
      expect(user.value.id).toBe("u-1");
    }),
  );

  it.effect("finds nobody for an address held unverified", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => identityFor(userClaims()));
      const user = yield* CloudflareAccess.findUser(identity).pipe(
        Effect.provide(setup({ verified: false })),
      );
      expect(Option.isNone(user)).toBe(true);
    }),
  );

  it.effect("finds nobody for a banned user", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => identityFor(userClaims()));
      const user = yield* CloudflareAccess.findUser(identity).pipe(
        Effect.provide(setup({ verified: true }, { banned: true })),
      );
      expect(Option.isNone(user)).toBe(true);
    }),
  );

  it.effect("finds nobody for a service token", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => identityFor(serviceTokenClaims()));
      const user = yield* CloudflareAccess.findUser(identity).pipe(
        Effect.provide(setup({ verified: true })),
      );
      expect(Option.isNone(user)).toBe(true);
    }),
  );

  it.effect("provides the user as an interactive principal", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => identityFor(userClaims()));
      const now = nowDate();
      const user: Types.User = { id: "u-1", createdAt: now, updatedAt: now, attributes: {} };
      const context = yield* Effect.gen(function* () {
        return {
          user: yield* CurrentUser,
          principal: yield* CurrentPrincipal,
          credential: yield* CurrentCredential,
        };
      }).pipe(Effect.provide(CloudflareAccess.userContextLayer(identity, user)));
      expect(context.user.id).toBe("u-1");
      expect(context.principal).toEqual({ type: "User", id: "u-1" });
      expect(context.credential).toBe("interactive");
    }),
  );

  it.effect("classes a service token as a machine credential", () =>
    Effect.gen(function* () {
      const identity = yield* Effect.promise(() => identityFor(serviceTokenClaims()));
      expect(CloudflareAccess.credentialClassOf(identity)).toBe("machine");
    }),
  );
});
