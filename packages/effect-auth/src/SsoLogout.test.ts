/**
 * Single logout end to end: the HTTP endpoints over the real SAML verifier,
 * session service and in-memory stores, with a test identity provider.
 */
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { HttpClient, HttpClientResponse } from "effect/http";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import { SecondFactorGate, EmailPasswordService } from "./email/EmailPassword.ts";
import { EmailVerificationService } from "./email/EmailVerification.ts";
import { Hooks, type SsoLogoutEvent } from "./Hooks.ts";
import * as HttpServer from "./http/HttpServer.ts";
import { memoryOidcJwtReplayStore, OidcJwtReplayStore } from "./OidcProvider.ts";
import { PasswordHasher } from "./password/Password.ts";
import { PasswordResetService } from "./password/PasswordReset.ts";
import { memorySamlReplayStore, SamlReplayStore, type SamlSpSigning } from "./Saml.ts";
import { layer as samlLayer } from "./saml/index.ts";
import { SessionService } from "./SessionService.ts";
import { SsoService, type SsoConfig } from "./Sso.ts";
import { type SsoProvider, SsoProviderStore } from "./SsoProviderStore.ts";
import { memorySsoSessionStore, type SsoSession, SsoSessionStore } from "./SsoSession.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import * as Testing from "./testing/index.ts";
import {
  encodeSamlPost,
  logoutRequestXml,
  type LogoutRequestOptions,
  readRedirect,
  samlInstant,
  samlKeyPair,
  signedRedirectQuery,
  signXml,
} from "./testing/SamlMessages.ts";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { testJwsKeyPair, testSignJws } from "./testing/TestJws.ts";
import type { Session } from "./Types.ts";
import { UserService } from "./User.ts";

const IDP = "https://idp.acme.test/metadata";
const SP = "https://app.test/saml/metadata";
const ACS = "https://app.test/sso/saml/acs";
const SLO = "https://app.test/sso/saml/slo";
const IDP_SLO = "https://idp.acme.test/slo";
const ISSUER = "https://idp.acme.test";
const LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
const PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

const idp = samlKeyPair();
const sp = samlKeyPair();
const samlSigning: SamlSpSigning = {
  privateKey: Redacted.make(sp.privatePem),
  certificate: sp.publicPem,
};
const oidcKey = testJwsKeyPair("ES256");

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) => Buffer.from(encodeJson(value)).toString("base64url");
type Claims = Readonly<Record<string, Schema.Json>>;

/** A JWT the OIDC identity provider signs. */
const idpJwt = (claims: Claims, header: Claims = {}): string => {
  const input = `${segment({ alg: "ES256", kid: "k1", ...header })}.${segment(claims)}`;
  const signature = testSignJws("ES256", Buffer.from(input), oidcKey.privateKeyPem);
  return `${input}.${Buffer.from(signature).toString("base64url")}`;
};
const seconds = () => Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000);

/** A Logout Token's claims for the fixture's client. */
const logoutClaims = (overrides: Claims = {}) => ({
  iss: ISSUER,
  aud: "client-1",
  iat: seconds(),
  exp: seconds() + 120,
  jti: globalThis.crypto.randomUUID(),
  events: { [LOGOUT_EVENT]: {} },
  ...overrides,
});

const assertionResponse = (options: {
  readonly nameId: string;
  readonly sessionIndex: string;
  readonly requestId: string;
}): string =>
  encodeSamlPost(
    signXml(
      `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r${options.sessionIndex}" Version="2.0" IssueInstant="${samlInstant()}" Destination="${ACS}" InResponseTo="${options.requestId}"><saml:Issuer>${IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a${options.sessionIndex}" Version="2.0" IssueInstant="${samlInstant()}"><saml:Issuer>${IDP}</saml:Issuer><saml:Subject><saml:NameID Format="${PERSISTENT}" NameQualifier="idp-q" SPNameQualifier="sp-q">${options.nameId}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${samlInstant(300_000)}" Recipient="${ACS}" InResponseTo="${options.requestId}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${samlInstant(-60_000)}" NotOnOrAfter="${samlInstant(300_000)}"><saml:AudienceRestriction><saml:Audience>${SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${samlInstant()}" SessionIndex="${options.sessionIndex}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${options.nameId}@acme.test</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
      "Assertion",
      idp.privatePem,
    ),
  );

const connectionStore = (): typeof SsoProviderStore.Service => {
  const rows = MutableHashMap.empty<string, SsoProvider>();
  const write = (provider: SsoProvider) =>
    Effect.sync(() => {
      MutableHashMap.set(rows, provider.id, provider);
      return provider;
    });
  return {
    create: write,
    getById: (id) => Effect.sync(() => MutableHashMap.get(rows, id)),
    getByDomain: (domain) =>
      Effect.sync(() =>
        Array.findFirst(MutableHashMap.values(rows), (value) => value.domain === domain),
      ),
    list: Effect.sync(() => Array.fromIterable(MutableHashMap.values(rows))),
    update: (provider) => Effect.asSome(write(provider)),
    delete: (id) => Effect.sync(() => void MutableHashMap.remove(rows, id)),
  };
};

interface FixtureOptions {
  readonly config?: SsoConfig;
  readonly gate?: Layer.Layer<SecondFactorGate>;
  /** `false` leaves the `SsoSessionStore` out. */
  readonly ssoSessions?: false;
  /** `false` leaves the `OidcJwtReplayStore` out. */
  readonly jwtReplay?: false;
}

/** The app: its handler, its services and what its hooks saw. */
const makeFixture = Effect.fn(function* (options: FixtureOptions = {}) {
  const events: Array<SsoLogoutEvent> = [];
  const links = MutableHashMap.empty<string, SsoSession>();
  // What the identity provider's token endpoint answers next.
  const next = { idToken: "" };
  const client = HttpClient.make((request) =>
    Effect.succeed(
      HttpClientResponse.fromWeb(
        request,
        Response.json(
          request.url.endsWith("/jwks")
            ? { keys: [{ ...oidcKey.publicKeyJwk, kid: "k1", alg: "ES256" }] }
            : { access_token: "at", token_type: "bearer", id_token: next.idToken },
        ),
      ),
    ),
  );
  const observed = Layer.effect(
    Hooks,
    Effect.map(Hooks, (hooks) => ({
      ...hooks,
      afterSsoLogout: (event: SsoLogoutEvent) =>
        Effect.sync(() => {
          events.push(event);
          return event;
        }),
    })),
  ).pipe(Layer.provide(Hooks.Default));

  const deps = Layer.mergeAll(
    Testing.memoryStores,
    testCryptoLayer,
    observed,
    samlLayer,
    Layer.succeed(HttpClient.HttpClient, client),
    Layer.succeed(SsoProviderStore, connectionStore()),
    Layer.succeed(SamlReplayStore, memorySamlReplayStore()),
    options.ssoSessions === false
      ? Layer.empty
      : Layer.succeed(SsoSessionStore, memorySsoSessionStore(links)),
    options.jwtReplay === false
      ? Layer.empty
      : Layer.succeed(OidcJwtReplayStore, memoryOidcJwtReplayStore()),
    options.gate ?? Layer.empty,
  );
  const services = Layer.mergeAll(
    SsoService.layer({ samlSigning, ...options.config }),
    UserService.layer(),
    Layer.mock(AuthLifecycleService, {}),
    Layer.mock(EmailPasswordService, {}),
    Layer.mock(PasswordHasher, { algorithm: "unused" }),
    Layer.mock(EmailVerificationService, {}),
    Layer.mock(PasswordResetService, {}),
  ).pipe(
    Layer.provideMerge(SessionService.layer(Testing.defaultSessionConfig)),
    Layer.provideMerge(deps),
  );
  const context = yield* Layer.build(services);
  const { handler } = HttpServer.make({
    services: Layer.succeedContext(context),
    cookie: { secure: false },
    ipRateLimit: false,
    sso: { redirectTo: "/home", errorRedirectTo: "/error", logoutRedirectTo: "/bye" },
  });
  const sso = yield* Effect.provide(SsoService, context);
  const sessions = yield* Effect.provide(SessionService, context);
  const send = (request: Request) => Effect.promise(() => handler(request));

  const saml = yield* sso.registerSamlProvider("admin", {
    protocol: "saml",
    domain: "acme.test",
    entityId: IDP,
    ssoUrl: "https://idp.acme.test/sso",
    idpCertificates: [idp.publicPem],
    spEntityId: SP,
    acsUrl: ACS,
    sloUrl: IDP_SLO,
    spSloUrl: SLO,
  });
  const oidc = yield* sso.registerProvider("admin", {
    issuer: ISSUER,
    domain: "oidc.test",
    clientId: "client-1",
    clientSecret: "secret",
    redirectUri: "https://app.test/callback",
    authorizationEndpoint: `${ISSUER}/authorize`,
    tokenEndpoint: `${ISSUER}/token`,
    jwksEndpoint: `${ISSUER}/jwks`,
  });

  // The SAML pieces are read from the caller's context, as the HTTP tier provides it.
  const samlSignIn = (nameId: string, sessionIndex: string) =>
    Effect.gen(function* () {
      const start = yield* sso.signIn({ providerId: saml.id });
      const { relayState, xml } = readRedirect(start.url, sp.publicPem);
      const requestId = /\bID="([^"]+)"/u.exec(xml)?.[1] ?? "";
      return yield* sso.handleSamlCallback(
        saml.id,
        assertionResponse({ nameId, sessionIndex, requestId }),
        relayState ?? "",
      );
    }).pipe(Effect.provide(context));
  const oidcSignIn = (sub: string, sid?: string) =>
    Effect.gen(function* () {
      const start = yield* sso.signIn({ providerId: oidc.id });
      next.idToken = idpJwt({
        iss: ISSUER,
        aud: "client-1",
        sub,
        email: `${sub}@oidc.test`,
        email_verified: true,
        nonce: new URL(start.url).searchParams.get("nonce") ?? "",
        iat: seconds(),
        exp: seconds() + 600,
        ...(sid !== undefined && { sid }),
      });
      return yield* sso.handleCallback(start.state, "code");
    }).pipe(Effect.provide(context));

  return {
    events,
    links,
    sso,
    saml,
    oidc,
    samlSignIn,
    oidcSignIn,
    samlLogout: (session: Pick<Session, "id" | "userId">) =>
      sso.samlLogout(session).pipe(Effect.provide(context)),
    /** Whether the session behind `token` still answers. */
    alive: (token?: string) => Effect.isSuccess(sessions.validateSession(token ?? "")),
    sloPost: (samlRequest: string, headers: Record<string, string> = {}) =>
      send(
        new Request(`https://app.test/sso/saml/slo/${saml.id}`, {
          method: "POST",
          headers: { origin: ISSUER, "sec-fetch-site": "cross-site", ...headers },
          body: new URLSearchParams({ SAMLRequest: samlRequest, RelayState: "relay" }),
        }),
      ),
    sloGet: (query: string, headers: Record<string, string> = {}) =>
      send(new Request(`https://app.test/sso/saml/slo/${saml.id}?${query}`, { headers })),
    backchannel: (body: Record<string, string>, providerId = oidc.id) =>
      send(
        new Request(`https://app.test/sso/oidc/backchannel-logout/${providerId}`, {
          method: "POST",
          body: new URLSearchParams(body),
        }),
      ),
  };
});

const logoutXml = (overrides: Partial<LogoutRequestOptions> = {}): string =>
  logoutRequestXml({
    id: `_${globalThis.crypto.randomUUID()}`,
    issuer: IDP,
    destination: SLO,
    nameId: "ada",
    ...overrides,
  });
const signedPost = (overrides: Partial<LogoutRequestOptions> = {}): string =>
  encodeSamlPost(signXml(logoutXml(overrides), "LogoutRequest", idp.privatePem));

const location = (response: Response): string => response.headers.get("location") ?? "";

// Wall clock: node-saml and the handler's own runtime read it.
describe("SAML single logout", () => {
  it.live("ends exactly the named session and answers with a signed LogoutResponse", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const first = yield* fx.samlSignIn("ada", "_s1");
      const second = yield* fx.samlSignIn("ada", "_s2");

      const response = yield* fx.sloPost(signedPost({ id: "_out", sessionIndexes: ["_s1"] }));
      expect(response.status).toBe(303);
      expect(response.headers.get("cache-control")).toContain("no-store");
      expect(location(response)).toContain(IDP_SLO);
      const answer = readRedirect(location(response), sp.publicPem);
      expect(answer).toMatchObject({ signed: true, relayState: "relay" });
      expect(answer.xml).toContain('InResponseTo="_out"');

      expect(yield* fx.alive(first.token)).toBe(false);
      expect(yield* fx.alive(second.token)).toBe(true);
      expect(fx.events).toEqual([
        {
          providerId: fx.saml.id,
          protocol: "saml",
          userId: first.user.id,
          sessionIds: [sha256Hex(first.token ?? "")],
          initiator: "identity-provider",
        },
      ]);
    }),
  );

  it.live("ends every session of the user, and nobody else's, without a SessionIndex", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const first = yield* fx.samlSignIn("ada", "_s1");
      const second = yield* fx.samlSignIn("ada", "_s2");
      const other = yield* fx.samlSignIn("grace", "_s3");
      const query = signedRedirectQuery(logoutXml(), idp.privatePem);
      const response = yield* fx.sloGet(query, { cookie: `conduit_session=${second.token}` });

      expect(location(response)).toContain(IDP_SLO);
      // The browser's own session ended, so its cookie goes.
      expect(response.headers.getSetCookie().join()).toMatch(/conduit_session=;/);
      expect(yield* fx.alive(first.token)).toBe(false);
      expect(yield* fx.alive(second.token)).toBe(false);
      expect(yield* fx.alive(other.token)).toBe(true);
      expect(MutableHashMap.size(fx.links)).toBe(1);
    }),
  );

  it.live("keeps the cookie of a browser whose session another request ended", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      yield* fx.samlSignIn("ada", "_s1");
      const other = yield* fx.samlSignIn("grace", "_s3");
      const query = signedRedirectQuery(logoutXml(), idp.privatePem);
      const response = yield* fx.sloGet(query, { cookie: `conduit_session=${other.token}` });
      expect(response.headers.getSetCookie()).toEqual([]);
    }),
  );

  it.live("refuses an unsigned request and a replayed one, ending nothing", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const session = yield* fx.samlSignIn("ada", "_s1");
      const unsigned = yield* fx.sloPost(encodeSamlPost(logoutXml()));
      expect(location(unsigned)).toBe("/error?error=access_denied");
      expect(yield* fx.alive(session.token)).toBe(true);

      const replayed = signedPost();
      yield* fx.sloPost(replayed);
      const later = yield* fx.samlSignIn("ada", "_s2");
      expect(location(yield* fx.sloPost(replayed))).toBe("/error?error=access_denied");
      expect(yield* fx.alive(later.token)).toBe(true);
      expect(fx.events.length).toBe(1);
    }),
  );

  it.live("answers success for a user with no session left", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const response = yield* fx.sloPost(signedPost({ nameId: "nobody" }));
      expect(readRedirect(location(response), sp.publicPem).xml).toContain("status:Success");
      expect(fx.events).toEqual([]);
    }),
  );

  it.live("logs out from here: the session ends, and the IdP is asked to end its own", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const { session, token } = yield* fx.samlSignIn("ada", "_s1");
      assert(session !== undefined);
      const url = yield* fx.samlLogout(session);
      assert(Option.isSome(url));
      const asked = readRedirect(url.value, sp.publicPem);
      expect(asked.signed).toBe(true);
      expect(asked.xml).toMatch(/SessionIndex[^>]*>_s1</);
      expect(asked.xml).toContain('NameQualifier="idp-q"');
      expect(yield* fx.alive(token)).toBe(false);
      expect(fx.events.map(({ initiator }) => initiator)).toEqual(["application"]);
      expect(yield* fx.samlLogout(session)).toEqual(Option.none());

      // The IdP's answer only sends the browser on.
      expect(location(yield* fx.sloGet("SAMLResponse=anything"))).toBe("/bye");
      expect(location(yield* fx.sloGet("x=1"))).toBe("/error?error=access_denied");
    }),
  );

  it.live("answers no URL for a session of another kind of connection, but still ends it", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const { session, token } = yield* fx.oidcSignIn("bob", "sid-1");
      assert(session !== undefined);
      expect(yield* fx.samlLogout(session)).toEqual(Option.none());
      expect(yield* fx.alive(token)).toBe(false);
    }),
  );

  it.live("marks a sign-in awaiting its second factor as ended", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture({ gate: enrolledGate([]) });
      yield* fx.samlSignIn("ada", "_s1");
      const id = `challenge:${sha256Hex(testChallenge.token)}`;
      expect(MutableHashMap.has(fx.links, id)).toBe(true);
      yield* fx.sloPost(signedPost({ sessionIndexes: ["_s1"] }));
      expect(
        Option.map(MutableHashMap.get(fx.links, id), (link) => link.endedAt !== undefined),
      ).toEqual(Option.some(true));
      expect(fx.events.map(({ sessionIds }) => sessionIds)).toEqual([[]]);
    }),
  );

  it.live("is off without a store, and for a connection without endpoints", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture({ ssoSessions: false });
      const { session } = yield* fx.samlSignIn("ada", "_s1");
      assert(session !== undefined);
      expect(yield* fx.samlLogout(session)).toEqual(Option.none());
      const message = { binding: "post", samlRequest: signedPost() } as const;
      const refused = yield* Effect.flip(fx.sso.samlLogoutRequest(fx.saml.id, message));
      expect(refused).toMatchObject({ code: "SSO_NOT_SUPPORTED" });

      const other = yield* makeFixture();
      const plain = yield* other.sso.registerSamlProvider("admin", {
        protocol: "saml",
        domain: "plain.test",
        entityId: IDP,
        ssoUrl: "https://idp.acme.test/sso",
        idpCertificates: [idp.publicPem],
        spEntityId: SP,
        acsUrl: ACS,
      });
      const off = yield* Effect.flip(other.sso.samlLogoutRequest(plain.id, message));
      expect(off).toMatchObject({ code: "SSO_NOT_SUPPORTED" });
    }),
  );
});

describe("SSO logout configuration", () => {
  const registration = {
    protocol: "saml",
    domain: "more.test",
    entityId: IDP,
    ssoUrl: "https://idp.acme.test/sso",
    idpCertificates: [idp.publicPem],
    spEntityId: SP,
    acsUrl: ACS,
  } as const;

  it.live("refuses endpoints that could not work, at registration and update", () =>
    Effect.gen(function* () {
      const { oidc, saml, sso } = yield* makeFixture();
      const refusal = (endpoints: { readonly sloUrl?: string; readonly spSloUrl?: string }) =>
        Effect.flip(sso.registerSamlProvider("admin", { ...registration, ...endpoints }));
      expect((yield* refusal({ sloUrl: IDP_SLO })).message).toMatch(/together/);
      expect((yield* refusal({ sloUrl: "/slo", spSloUrl: SLO })).message).toMatch(/absolute/);
      expect((yield* refusal({ sloUrl: "http://10.0.0.1/slo", spSloUrl: SLO }))._tag).toBe(
        "SsoError",
      );
      expect(yield* Effect.flip(sso.updateProvider(saml.id, { sloUrl: "x" }))).toMatchObject({
        code: "SSO_CONFIGURATION_INVALID",
      });
      expect(
        yield* Effect.flip(sso.updateProvider(oidc.id, { sloUrl: IDP_SLO, spSloUrl: SLO })),
      ).toMatchObject({ code: "SSO_PROTOCOL_MISMATCH" });
    }),
  );

  it.live("sets the endpoints on an existing connection", () =>
    Effect.gen(function* () {
      const { sso } = yield* makeFixture();
      const plain = yield* sso.registerSamlProvider("admin", registration);
      const updated = yield* sso.updateProvider(plain.id, { sloUrl: IDP_SLO, spSloUrl: SLO });
      expect(updated).toMatchObject({ sloUrl: IDP_SLO, spSloUrl: SLO, acsUrl: ACS });
    }),
  );
});

describe("OIDC back-channel logout", () => {
  it.live("ends the session its sid names", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const first = yield* fx.oidcSignIn("bob", "sid-1");
      const second = yield* fx.oidcSignIn("bob", "sid-2");
      const token = idpJwt(logoutClaims({ sid: "sid-1" }), { typ: "logout+jwt" });
      const response = yield* fx.backchannel({ logout_token: token });
      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toContain("no-store");
      expect(yield* fx.alive(first.token)).toBe(false);
      expect(yield* fx.alive(second.token)).toBe(true);
      expect(fx.events).toMatchObject([
        { providerId: fx.oidc.id, protocol: "oidc", userId: first.user.id },
      ]);
    }),
  );

  it.live("ends every session of its sub from this connection", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const first = yield* fx.oidcSignIn("bob", "sid-1");
      const second = yield* fx.oidcSignIn("bob");
      const other = yield* fx.oidcSignIn("eve", "sid-3");
      const viaSaml = yield* fx.samlSignIn("bob", "_s1");
      const token = idpJwt(logoutClaims({ sub: "bob" }));
      expect((yield* fx.backchannel({ logout_token: token })).status).toBe(200);
      expect(yield* fx.alive(first.token)).toBe(false);
      expect(yield* fx.alive(second.token)).toBe(false);
      expect(yield* fx.alive(other.token)).toBe(true);
      expect(yield* fx.alive(viaSaml.token)).toBe(true);
    }),
  );

  it.live("refuses a replayed token, which would end a newer session", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      yield* fx.oidcSignIn("bob", "sid-1");
      const token = idpJwt(logoutClaims({ sub: "bob" }));
      yield* fx.backchannel({ logout_token: token });
      const later = yield* fx.oidcSignIn("bob", "sid-2");
      const replayed = yield* fx.backchannel({ logout_token: token });
      expect(replayed.status).toBe(400);
      expect(yield* Effect.promise(() => replayed.json())).toMatchObject({
        error: "invalid_request",
      });
      expect(yield* fx.alive(later.token)).toBe(true);
    }),
  );

  it.live("refuses each token section 2.6 rules out, ending nothing", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture();
      const session = yield* fx.oidcSignIn("bob", "sid-1");
      const named = (overrides: Claims) => idpJwt(logoutClaims({ sub: "bob", ...overrides }));
      const valid = named({});
      const refused = {
        nonce: named({ nonce: "n" }),
        "no subject": idpJwt(logoutClaims()),
        "no event": named({ events: {} }),
        "an event that is not an object": named({ events: { [LOGOUT_EVENT]: true } }),
        "an empty jti": named({ jti: "" }),
        "another audience": named({ aud: "client-2" }),
        "another issuer": named({ iss: "https://evil.test" }),
        expired: named({ exp: seconds() - 10 }),
        "an exp out of range": named({ exp: 1e300 }),
        "another type": idpJwt(logoutClaims({ sub: "bob" }), { typ: "at+jwt" }),
        "a changed signature": `${valid.slice(0, -8)}AAAAAAAA`,
        "not a JWT": "nonsense",
      };
      const answers = yield* Effect.forEach(
        Record.toEntries(refused),
        ([name, logout_token]) =>
          Effect.map(fx.backchannel({ logout_token }), (response) => `${name}: ${response.status}`),
        { concurrency: 1 },
      );
      expect(answers).toEqual(Record.keys(refused).map((name) => `${name}: 400`));
      expect((yield* fx.backchannel({})).status).toBe(400);
      expect((yield* fx.backchannel({ logout_token: valid }, fx.saml.id)).status).toBe(400);
      expect((yield* fx.backchannel({ logout_token: valid }, "unknown")).status).toBe(400);
      expect(yield* fx.alive(session.token)).toBe(true);
      expect(fx.events).toEqual([]);
    }),
  );

  it.live("is off without an OidcJwtReplayStore or a jwksEndpoint", () =>
    Effect.gen(function* () {
      const fx = yield* makeFixture({ jwtReplay: false });
      const token = idpJwt(logoutClaims({ sub: "bob" }));
      expect(yield* Effect.flip(fx.sso.oidcBackchannelLogout(fx.oidc.id, token))).toMatchObject({
        code: "SSO_NOT_SUPPORTED",
      });
      const other = yield* makeFixture();
      const keyless = yield* other.sso.registerProvider("admin", {
        issuer: ISSUER,
        domain: "keyless.test",
        clientId: "client-1",
        clientSecret: "secret",
        redirectUri: "https://app.test/callback",
        authorizationEndpoint: `${ISSUER}/authorize`,
        tokenEndpoint: `${ISSUER}/token`,
        userInfoEndpoint: `${ISSUER}/userinfo`,
      });
      expect(yield* Effect.flip(other.sso.oidcBackchannelLogout(keyless.id, token))).toMatchObject({
        code: "SSO_NOT_SUPPORTED",
      });
    }),
  );
});
