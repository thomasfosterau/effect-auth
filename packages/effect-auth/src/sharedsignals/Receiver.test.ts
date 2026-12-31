/**
 * The receiver against an identity provider played by `node:crypto`: each
 * refusal with its RFC 8935 code, what each event does to its subject, and
 * which subjects name a user at all.
 */
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { HttpClient, HttpClientResponse } from "effect/http";
import { describe, expect } from "vite-plus/test";
import { ApiKeyStore } from "../ApiKey.ts";
import * as Errors from "../Errors.ts";
import { Hooks, makePlugin } from "../Hooks.ts";
import { IdentifierStore, makeIdentifier } from "../Identifier.ts";
import { OAuthAccountStore } from "../oauth/OAuthAccount.ts";
import { SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { type OidcSsoProvider, SsoProviderStore } from "../SsoProviderStore.ts";
import { FUZZ_TIMEOUT_MS, failingJsonSeeds, failingSeeds, jsonMembers } from "../testing/Fuzz.ts";
import { atTestEpoch, TEST_EPOCH } from "../testing/TestEpoch.ts";
import * as Testing from "../testing/index.ts";
import { testJwsKeyPair, testSignJws } from "../testing/TestJws.ts";
import type * as Types from "../Types.ts";
import { UserServiceStore } from "../User.ts";
import {
  EventType,
  SsfReceiver,
  type SsfReceiverConfig,
  SsfReplayStore,
  type SsfTransmitterTrust,
} from "./index.ts";
import { ApplyingReceivedEvent } from "./ReceivedEvent.ts";

const ISSUER = "https://idp.example";
const JWKS_URI = `${ISSUER}/jwks`;
const AUDIENCE = "https://app.example";
const NOW_S = TEST_EPOCH / 1000;

const KEY = testJwsKeyPair("ES256");
const OTHER_KEY = testJwsKeyPair("ES256");

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const decodeJson = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.JsonObject));
const segment = (value: Schema.Json) => Buffer.from(encodeJson(value)).toString("base64url");

const sign = (
  claims: Types.JsonObject,
  options: { readonly key?: typeof KEY; readonly header?: Types.JsonObject } = {},
): string => {
  const header = { alg: "ES256", kid: "k1", typ: "secevent+jwt", ...options.header };
  const input = `${segment(header)}.${segment(claims)}`;
  const signature = testSignJws("ES256", Buffer.from(input), (options.key ?? KEY).privateKeyPem);
  return `${input}.${Buffer.from(signature).toString("base64url")}`;
};

const ada = { format: "email", email: "ada@example.com" };

const claimsOf = (overrides: Types.JsonObject = {}): Types.JsonObject => ({
  iss: ISSUER,
  aud: AUDIENCE,
  iat: NOW_S,
  jti: "set-1",
  sub_id: ada,
  events: { [EventType.CaepSessionRevoked]: { event_timestamp: NOW_S } },
  ...overrides,
});

const event = (type: string, payload: Types.JsonObject = {}) => ({ events: { [type]: payload } });

const trust: SsfTransmitterTrust = { issuer: ISSUER, jwksUri: JWKS_URI, audience: AUDIENCE };

/** Serves the transmitter's key set, and `respond` for anything else. */
const network = (respond: (body: string) => Schema.Json = () => ({})) =>
  Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make((request) =>
      Effect.sync(() => {
        const body =
          request.body._tag === "Uint8Array" ? new TextDecoder().decode(request.body.body) : "";
        return HttpClientResponse.fromWeb(
          request,
          Response.json(
            request.url === JWKS_URI
              ? { keys: [{ ...KEY.publicKeyJwk, kid: "k1", alg: "ES256" }] }
              : respond(body),
          ),
        );
      }),
    ),
  );

const connection = (id: string, issuer: string): OidcSsoProvider => ({
  id,
  protocol: "oidc",
  issuer,
  domain: "example.com",
  clientId: "client",
  clientSecret: "sealed",
  redirectUri: `${AUDIENCE}/sso/callback`,
  authorizationEndpoint: `${issuer}/authorize`,
  tokenEndpoint: `${issuer}/token`,
  scopes: ["openid"],
  usePKCE: true,
  userId: "admin",
  createdAt: DateTime.makeUnsafe(0),
});

const unused = () => Effect.die("unused");

/** The application's SSO connections: one to the transmitter's IdP, one to another. */
const ssoConnections = Layer.succeed(SsoProviderStore, {
  create: unused,
  getById: unused,
  getByDomain: unused,
  list: Effect.succeed([
    connection("other", "https://another-idp.example"),
    connection("conn-1", ISSUER),
  ]),
  update: unused,
  delete: unused,
});

const world = (
  config: Partial<SsfReceiverConfig> = {},
  http: Layer.Layer<HttpClient.HttpClient> = network(),
  hooks: Layer.Layer<Hooks> = Hooks.Default,
) =>
  SsfReceiver.layer({ transmitters: [trust], ...config }).pipe(
    Layer.provideMerge(SessionService.layer(Testing.defaultSessionConfig)),
    Layer.provideMerge(
      Layer.mergeAll(Testing.memoryStores, hooks, SsfReplayStore.layerMemory, ssoConnections, http),
    ),
  );

/** A user with an email identifier and one session. */
const seedUser = Effect.fn("seedUser")(function* (
  id: string,
  options: { readonly email?: string; readonly verified?: boolean } = {},
) {
  const now = yield* DateTime.now;
  yield* (yield* UserServiceStore).update({ id, createdAt: now, updatedAt: now, attributes: {} });
  yield* (yield* IdentifierStore).create(
    makeIdentifier({
      userId: id,
      type: "email",
      value: options.email ?? `${id}@example.com`,
      verified: options.verified ?? true,
      now,
    }),
  );
  return yield* (yield* SessionService).createSession(id);
});

const receive = (set: string, authorization?: string) =>
  Effect.flatMap(SsfReceiver, (receiver) => receiver.receive(set, authorization));

const refusal = (set: string, authorization?: string) =>
  Effect.map(Effect.flip(receive(set, authorization)), (error) => error.code);

const sessionsOf = (userId: string) =>
  Effect.flatMap(SessionStore, (store) =>
    Effect.map(store.listByUserId(userId), (sessions) => sessions.map(({ id }) => id)),
  );

const attributesOf = (userId: string) =>
  Effect.flatMap(UserServiceStore, (store) =>
    Effect.map(store.get(userId), (user) => Option.map(user, ({ attributes }) => attributes)),
  );

describe("SsfReceiver.receive", () => {
  it.effect("revokes the sessions of the user a signed session-revoked names, and no others", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* (yield* SessionService).createSession("ada");
      const bystander = yield* seedUser("grace");
      yield* receive(sign(claimsOf()));
      expect(yield* sessionsOf("ada")).toEqual([]);
      expect(yield* sessionsOf("grace")).toEqual([bystander.session.id]);
    }).pipe(Effect.provide(world())),
  );

  it.effect("marks the sessions it ends, for the transmitter's plugin not to send them on", () => {
    const marked: Array<boolean> = [];
    const hooks = makePlugin({
      afterSessionsEnded: Hooks.tap(() =>
        Effect.map(ApplyingReceivedEvent, (applying) => void marked.push(applying)),
      ),
    }).pipe(Layer.provide(Hooks.Default));
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* receive(sign(claimsOf()));
      yield* (yield* SessionService).invalidateUserSessions("ada");
      expect(marked).toEqual([true, false]);
    }).pipe(Effect.provide(world({}, network(), hooks)));
  });

  const refusals: ReadonlyArray<readonly [string, string, string]> = [
    ["a signature by another key", sign(claimsOf(), { key: OTHER_KEY }), "invalid_key"],
    ["a kid the key set lacks", sign(claimsOf(), { header: { kid: "k2" } }), "invalid_key"],
    ["alg none", sign(claimsOf(), { header: { alg: "none" } }), "invalid_key"],
    ["alg HS256", sign(claimsOf(), { header: { alg: "HS256" } }), "invalid_key"],
    ["another audience", sign(claimsOf({ aud: "https://other.example" })), "invalid_audience"],
    ["an unknown issuer", sign(claimsOf({ iss: "https://evil.example" })), "invalid_issuer"],
    ["a sub claim", sign(claimsOf({ sub: "ada" })), "invalid_request"],
    ["an access token's typ", sign(claimsOf(), { header: { typ: "at+jwt" } }), "invalid_request"],
    ["no jti", sign({ ...claimsOf(), jti: "" }), "invalid_request"],
    ["an iat in the future", sign(claimsOf({ iat: NOW_S + 61 })), "invalid_request"],
    ["an iat past maxAge", sign(claimsOf({ iat: NOW_S - 7 * 86_400 - 1 })), "invalid_request"],
    [
      "two events",
      sign(
        claimsOf({
          events: { [EventType.CaepSessionRevoked]: {}, [EventType.RiscAccountDisabled]: {} },
        }),
      ),
      "invalid_request",
    ],
    [
      "a malformed event",
      sign(claimsOf(event(EventType.CaepCredentialChange, { credential_type: 1 }))),
      "invalid_request",
    ],
    ["a body that is no JWS", "nonsense", "invalid_request"],
    ["segments that are no JSON", "a.b.c", "invalid_request"],
  ];
  it.effect.each(refusals)("refuses %s and changes nothing", ([, set, code]) =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      expect(yield* refusal(set)).toBe(code);
      expect(yield* sessionsOf("ada")).toHaveLength(1);
    }).pipe(Effect.provide(world())),
  );

  it.effect("answers a redelivery as the first time without applying it again", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* receive(sign(claimsOf()));
      const { session } = yield* (yield* SessionService).createSession("ada");
      yield* receive(sign(claimsOf()));
      // The same claims in another key order, as a database may return them.
      yield* receive(sign(Record.fromEntries(Array.reverse(Record.toEntries(claimsOf())))));
      expect(yield* sessionsOf("ada")).toEqual([session.id]);
    }).pipe(Effect.provide(world())),
  );

  it.effect("refuses a jti reused for another event", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* seedUser("grace");
      yield* receive(sign(claimsOf()));
      const reused = sign(claimsOf({ sub_id: { format: "email", email: "grace@example.com" } }));
      expect(yield* refusal(reused)).toBe("invalid_request");
      expect(yield* sessionsOf("grace")).toHaveLength(1);
    }).pipe(Effect.provide(world())),
  );

  it.effect("checks the Authorization header of a transmitter configured with one", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      expect(yield* refusal(sign(claimsOf()))).toBe("authentication_failed");
      expect(yield* refusal(sign(claimsOf()), "Bearer wrong")).toBe("authentication_failed");
      yield* receive(sign(claimsOf()), "Bearer push-secret");
      expect(yield* sessionsOf("ada")).toEqual([]);
    }).pipe(
      Effect.provide(
        world({
          transmitters: [{ ...trust, authorizationHeader: Redacted.make("Bearer push-secret") }],
        }),
      ),
    ),
  );

  it.effect("a failing handler leaves the SET unrecorded, so the retry applies it", () => {
    let failures = 1;
    const applied: Array<string> = [];
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      expect(yield* refusal(sign(claimsOf()))).toBe("AUTH_ERROR");
      yield* receive(sign(claimsOf()));
      yield* receive(sign(claimsOf()));
      expect(applied).toEqual(["ada"]);
    }).pipe(
      Effect.provide(
        world({
          onSessionRevoked: (_event, user) =>
            Effect.suspend(() => {
              if (failures > 0) {
                failures -= 1;
                return Effect.fail(new Errors.AuthError({ message: "database down" }));
              }
              applied.push(user.id);
              return Effect.void;
            }),
        }),
      ),
    );
  });
});

const link = (userId: string, provider: string, providerId: string) =>
  Effect.flatMap(OAuthAccountStore, (store) =>
    Effect.flatMap(DateTime.now, (now) =>
      store.create({
        id: `${provider}-${providerId}`,
        userId,
        provider,
        providerId,
        accessToken: "provider-token",
        createdAt: now,
        updatedAt: now,
      }),
    ),
  );

const aliases = (jti: string, emails: ReadonlyArray<string>) =>
  sign(
    claimsOf({
      jti,
      sub_id: {
        format: "aliases",
        identifiers: emails.map((email) => ({ format: "email", email })),
      },
    }),
  );

/** An event about the account a transmitter knows as `00u1` at `iss`. */
const linkedSubject = (jti: string, iss: string) =>
  sign(claimsOf({ jti, sub_id: { format: "iss_sub", iss, sub: "00u1" } }));

describe("whom a subject names", () => {
  it.effect("never a user who holds the address unverified", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const squatter = yield* seedUser("squatter", { email: "ada@example.com", verified: false });
      // Accepted, so the transmitter learns nothing about the account.
      yield* receive(sign(claimsOf()));
      expect(yield* sessionsOf("squatter")).toEqual([squatter.session.id]);
    }).pipe(Effect.provide(world())),
  );

  it.effect("only addresses in emailDomains", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* seedUser("eve", { email: "eve@corp.example" });
      yield* receive(sign(claimsOf()));
      yield* receive(
        sign(claimsOf({ jti: "2", sub_id: { format: "email", email: "eve@corp.example" } })),
      );
      expect(yield* sessionsOf("ada")).toHaveLength(1);
      expect(yield* sessionsOf("eve")).toEqual([]);
    }).pipe(
      Effect.provide(world({ transmitters: [{ ...trust, emailDomains: ["corp.example"] }] })),
    ),
  );

  it.effect("the account linked to an iss_sub, for the issuers the transmitter speaks for", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* link("ada", "corp", "00u1");
      yield* receive(linkedSubject("1", "https://another-idp.example"));
      expect(yield* sessionsOf("ada")).toHaveLength(1);
      yield* receive(linkedSubject("2", ISSUER));
      expect(yield* sessionsOf("ada")).toEqual([]);
    }).pipe(Effect.provide(world({ transmitters: [{ ...trust, provider: "corp" }] }))),
  );

  it.effect("without `provider`, the account linked through the issuer's SSO connection", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* seedUser("grace");
      yield* link("grace", "sso:other", "00u1");
      yield* link("ada", "sso:conn-1", "00u1");
      yield* receive(sign(claimsOf({ sub_id: { format: "opaque", id: "00u1" } })));
      expect(yield* sessionsOf("ada")).toEqual([]);
      expect(yield* sessionsOf("grace")).toHaveLength(1);
    }).pipe(Effect.provide(world())),
  );

  it.effect("nobody, when the aliases of one subject name two users", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* seedUser("grace");
      yield* receive(aliases("1", ["ada@example.com", "grace@example.com"]));
      expect(yield* sessionsOf("ada")).toHaveLength(1);
      expect(yield* sessionsOf("grace")).toHaveLength(1);
      yield* receive(aliases("2", ["ada@example.com", "unknown@example.com"]));
      expect(yield* sessionsOf("ada")).toEqual([]);
    }).pipe(Effect.provide(world())),
  );
});

const naming = (jti: string, id: string) =>
  sign(
    claimsOf({
      jti,
      sub_id: { format: "complex", user: ada, session: { format: "opaque", id } },
    }),
  );

const verification = (jti: string, state: string) =>
  sign(
    claimsOf({
      jti,
      sub_id: { format: "opaque", id: "stream-1" },
      ...event(EventType.SsfVerification, { state }),
    }),
  );

describe("what an event does", () => {
  it.effect("session-revoked ends the one session it names, when the user holds it", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const first = yield* seedUser("ada");
      const second = yield* (yield* SessionService).createSession("ada");
      const bystander = yield* seedUser("grace");
      yield* receive(naming("1", first.session.id));
      expect(yield* sessionsOf("ada")).toEqual([second.session.id]);
      // Another user's session is not Ada's: hers end, and only hers.
      yield* receive(naming("2", bystander.session.id));
      expect(yield* sessionsOf("ada")).toEqual([]);
      expect(yield* sessionsOf("grace")).toHaveLength(1);
    }).pipe(Effect.provide(world())),
  );

  it.effect("account-disabled ends the sessions and bans nobody by default", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* receive(sign(claimsOf(event(EventType.RiscAccountDisabled))));
      expect(yield* sessionsOf("ada")).toEqual([]);
      expect(yield* attributesOf("ada")).toEqual(Option.some({}));
    }).pipe(Effect.provide(world())),
  );

  it.effect('under "ban", account-disabled bans and revokes keys until account-enabled', () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const now = yield* DateTime.now;
      const keys = yield* ApiKeyStore;
      yield* keys.create({
        id: "key-1",
        userId: "ada",
        start: "ak_1",
        keyHash: "hash",
        enabled: true,
        metadata: {},
        createdAt: now,
        updatedAt: now,
      });
      yield* receive(sign(claimsOf(event(EventType.RiscAccountDisabled))));
      const sessions = yield* SessionService;
      expect(yield* sessionsOf("ada")).toEqual([]);
      expect(yield* keys.listByUserId("ada")).toEqual([]);
      expect(yield* Effect.flip(sessions.createSession("ada"))).toMatchObject({
        _tag: "UserBannedError",
      });
      yield* receive(sign(claimsOf({ jti: "2", ...event(EventType.RiscAccountEnabled) })));
      expect(yield* attributesOf("ada")).toEqual(Option.some({}));
      yield* sessions.createSession("ada");
    }).pipe(Effect.provide(world({ onAccountDisabled: "ban" }))),
  );

  it.effect("an account-enabled older than the ban it would lift is ignored", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const banned = Effect.map(
        attributesOf("ada"),
        Option.map((held) => held["banned"] === true),
      );
      const send = (jti: string, type: string, overrides: Types.JsonObject) =>
        receive(sign(claimsOf({ jti, ...event(type), ...overrides })));
      const { RiscAccountDisabled: disabled, RiscAccountEnabled: enabled } = EventType;

      yield* send("1", disabled, { iat: NOW_S - 60 });
      yield* send("2", enabled, { iat: NOW_S - 61 });
      expect(yield* banned).toEqual(Option.some(true));
      // The event's own time counts, not when its SET was issued.
      yield* send("3", enabled, event(enabled, { event_timestamp: NOW_S - 90 }));
      expect(yield* banned).toEqual(Option.some(true));
      // Disabled once more: an `account-enabled` from between the two is late.
      yield* send("4", disabled, { iat: NOW_S - 30 });
      yield* send("5", enabled, { iat: NOW_S - 45 });
      expect(yield* banned).toEqual(Option.some(true));
      // An older `account-disabled` does not move the ban back in time.
      yield* send("6", disabled, { iat: NOW_S - 50 });
      yield* send("7", enabled, { iat: NOW_S - 45 });
      expect(yield* banned).toEqual(Option.some(true));
      yield* send("8", enabled, { iat: NOW_S - 10 });
      expect(yield* attributesOf("ada")).toEqual(Option.some({}));
    }).pipe(Effect.provide(world({ onAccountDisabled: "ban" }))),
  );

  it.effect("an event claimed to happen after its SET was issued counts from the issue", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const later = event(EventType.RiscAccountDisabled, { event_timestamp: NOW_S + 9_000_000 });
      yield* receive(sign(claimsOf({ iat: NOW_S - 60, ...later })));
      yield* receive(sign(claimsOf({ jti: "2", ...event(EventType.RiscAccountEnabled) })));
      expect(yield* attributesOf("ada")).toEqual(Option.some({}));
    }).pipe(Effect.provide(world({ onAccountDisabled: "ban" }))),
  );

  it.effect("a ban recorded without its event's time is lifted as before", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* (yield* UserServiceStore).updateAttributes("ada", {
        set: { banned: true, banReason: `shared-signals:${ISSUER}` },
        updatedAt: yield* DateTime.now,
      });
      yield* receive(sign(claimsOf(event(EventType.RiscAccountEnabled))));
      expect(yield* attributesOf("ada")).toEqual(Option.some({}));
    }).pipe(Effect.provide(world({ onAccountDisabled: "ban" }))),
  );

  it.effect("an administrator's ban survives account-disabled and account-enabled", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const ban = { banned: true, banReason: "fraud" };
      yield* (yield* UserServiceStore).updateAttributes("ada", {
        set: ban,
        updatedAt: yield* DateTime.now,
      });
      yield* receive(sign(claimsOf(event(EventType.RiscAccountDisabled))));
      yield* receive(sign(claimsOf({ jti: "2", ...event(EventType.RiscAccountEnabled) })));
      expect(yield* attributesOf("ada")).toEqual(Option.some(ban));
    }).pipe(Effect.provide(world({ onAccountDisabled: "ban" }))),
  );

  it.effect("a compromised credential ends the sessions; a changed one does not", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const change = { credential_type: "password", change_type: "update" };
      yield* receive(sign(claimsOf(event(EventType.CaepCredentialChange, change))));
      const level = { namespace: "NIST-AAL", current_level: "nist-aal1" };
      yield* receive(
        sign(claimsOf({ jti: "2", ...event(EventType.CaepAssuranceLevelChange, level) })),
      );
      yield* receive(sign(claimsOf({ jti: "3", ...event("https://example.com/unknown") })));
      expect(yield* sessionsOf("ada")).toHaveLength(1);
      yield* receive(
        sign(claimsOf({ jti: "4", ...event(EventType.RiscCredentialChangeRequired) })),
      );
      expect(yield* sessionsOf("ada")).toEqual([]);
    }).pipe(Effect.provide(world())),
  );

  it.effect("a verification event with a state that is not ours is invalid_state", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* receive(verification("1", "ours"));
      expect(yield* refusal(verification("2", "theirs"))).toBe("invalid_state");
    }).pipe(
      Effect.provide(world({ onVerification: ({ state }) => Effect.succeed(state === "ours") })),
    ),
  );
});

describe("SsfReceiver.poll", () => {
  const polled = { ...trust, poll: { endpointUrl: `${ISSUER}/poll` } };

  it.effect("applies each SET, then acknowledges it or reports its error", () => {
    const requests: Array<Types.JsonObject> = [];
    const http = network((body) => {
      const request = decodeJson(body);
      requests.push(request);
      return request["maxEvents"] === 0
        ? { sets: {} }
        : {
            sets: {
              "set-1": sign(claimsOf()),
              "set-2": sign(claimsOf({ jti: "set-2", aud: "https://other.example" })),
            },
            moreAvailable: true,
          };
    });
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const receiver = yield* SsfReceiver;
      expect(yield* receiver.poll(ISSUER)).toEqual({
        accepted: 1,
        refused: 1,
        failed: 0,
        moreAvailable: true,
      });
      expect(yield* sessionsOf("ada")).toEqual([]);
      expect(requests[1]).toMatchObject({
        ack: ["set-1"],
        setErrs: { "set-2": { err: "invalid_audience" } },
      });
    }).pipe(Effect.provide(world({ transmitters: [polled] }, http)));
  });

  it.effect("leaves a SET this side failed on unacknowledged", () => {
    const requests: Array<string> = [];
    const http = network((body) => {
      requests.push(body);
      return { sets: { "set-1": sign(claimsOf()) } };
    });
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      const receiver = yield* SsfReceiver;
      expect(yield* receiver.poll(ISSUER)).toMatchObject({ accepted: 0, refused: 0, failed: 1 });
      expect(requests).toHaveLength(1);
    }).pipe(
      Effect.provide(
        world(
          {
            transmitters: [polled],
            onSessionRevoked: () => Effect.fail(new Errors.AuthError({ message: "down" })),
          },
          http,
        ),
      ),
    );
  });

  it.effect("refuses an issuer that is not polled", () =>
    Effect.gen(function* () {
      const receiver = yield* SsfReceiver;
      const error = yield* Effect.flip(receiver.poll(ISSUER));
      expect(error).toMatchObject({ _tag: "SsfError", code: "invalid_issuer" });
    }).pipe(Effect.provide(world())),
  );
});

describe("SsfReceiver.layer", () => {
  it.effect("dies on no transmitter, or one issuer named twice", () =>
    Effect.gen(function* () {
      const builds = yield* Effect.forEach(
        [[], [trust, trust]],
        (transmitters) => Effect.exit(Effect.scoped(Layer.build(world({ transmitters })))),
        { concurrency: 1 },
      );
      expect(builds.map((exit) => Exit.hasDies(exit))).toEqual([true, true]);
    }),
  );

  it.effect("refuses claims nested too deeply to compare with a redelivery", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const { session } = yield* seedUser("ada");
      const deep = Array.reduce<number, Schema.Json>(Array.range(1, 2000), 0, (nested) => [nested]);
      expect(yield* refusal(sign(claimsOf({ extra: deep })))).toBe("invalid_request");
      expect(yield* sessionsOf("ada")).toEqual([session.id]);
    }).pipe(Effect.provide(world())),
  );

  it.effect(
    "a mutated SET never touches a user it does not name",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        yield* seedUser("ada");
        const bystander = yield* seedUser("grace");
        const details = {
          event_timestamp: NOW_S,
          change_type: "revoke",
          "new-value": "ada@new.example",
          credential_type: "password",
          current_status: "not-compliant",
          previous_status: "compliant",
          current_level: "nist-aal1",
          state: "s",
        };
        const sets = [
          claimsOf(),
          ...Record.values(EventType).map((type) => claimsOf(event(type, details))),
          claimsOf({ sub_id: { format: "iss_sub", iss: ISSUER, sub: "ada" } }),
          claimsOf({ sub_id: { format: "complex", user: ada } }),
          claimsOf({ sub_id: { format: "aliases", identifiers: [ada] } }),
        ] as const;
        let count = 0;
        const deliver = (mutant: Schema.Json) => {
          count += 1;
          const claims = jsonMembers(mutant);
          // A `jti` seen before would end the check early.
          return receive(
            sign(claims["jti"] === "set-1" ? { ...claims, jti: `set-${count}` } : claims),
          );
        };
        const spared = Effect.map(sessionsOf("grace"), Array.contains(bystander.session.id));
        expect(
          yield* failingJsonSeeds(sets, (mutant) =>
            Effect.andThen(
              Effect.exit(Effect.catchTag(deliver(mutant), "SsfError", () => Effect.void)),
              (exit) => (Exit.hasDies(exit) ? Effect.succeed(false) : spared),
            ),
          ),
        ).toEqual([]);
        expect(
          yield* failingSeeds([sign(claimsOf())], (set) => Effect.as(receive(set), true)),
        ).toEqual([]);
      }).pipe(Effect.provide(world())),
    FUZZ_TIMEOUT_MS,
  );

  it.effect("forgets a jti only once its SET would be too old anyway", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      yield* seedUser("ada");
      yield* receive(sign(claimsOf()));
      yield* TestClock.setTime(TEST_EPOCH + 7 * 86_400_000 + 60_001);
      yield* (yield* SsfReplayStore).purgeExpired(yield* DateTime.now);
      expect(yield* refusal(sign(claimsOf()))).toBe("invalid_request");
    }).pipe(Effect.provide(world())),
  );
});
