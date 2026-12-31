/**
 * Logout through `OidcProviderService`: what a client may register, and how
 * Logout Tokens leave through the default sender.
 */
import * as Array from "effect/Array";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { HttpClient, HttpClientResponse } from "effect/http";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import { AuthError } from "./Errors.ts";
import { DeliveryScheduler } from "./DeliveryScheduler.ts";
import { memoryOidcSessionClientStore, type OidcLogoutFailure } from "./OidcLogout.ts";
import type { OidcClientMetadata } from "./OidcProvider.ts";
import * as Fixture from "./testing/OidcProviderFixture.ts";
import { user } from "./testing/OidcProviderFixture.ts";

const LOGOUT = { page: "https://idp.test/logout" };
const LOGOUT_URI = "https://rp.test/backchannel";
const LOGGED_OUT = "https://rp.test/logged-out";
const METADATA_ID = "https://client.test/metadata.json";

const encode = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** A provider with logout on, recording what it posts and what fails. */
const setup = (status = 204, document: Schema.JsonObject = {}) => {
  const posted: Array<{ readonly url: string; readonly body: string }> = [];
  const failures: Array<OidcLogoutFailure> = [];
  const http = Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make((request) =>
      Effect.sync(() => {
        if (request.url === METADATA_ID) {
          const headers = { "content-type": "application/json" };
          return HttpClientResponse.fromWeb(request, new Response(encode(document), { headers }));
        }
        const body =
          request.body._tag === "Uint8Array" ? new TextDecoder().decode(request.body.body) : "";
        posted.push({ url: request.url, body });
        return HttpClientResponse.fromWeb(request, new Response(null, { status }));
      }),
    ),
  );
  const service = Fixture.oidcProvider({
    http,
    config: {
      consentPage: "https://idp.test/consent",
      clientIdMetadataDocuments: {},
      logout: {
        ...LOGOUT,
        onDeliveryFailure: (failure) => Effect.sync(() => void failures.push(failure)),
      },
    },
  });
  const register = (metadata: Partial<OidcClientMetadata>) =>
    Effect.promise(() => Fixture.registerClient(service, metadata));
  /** Give the client a grant in `sessionId`. */
  const grant = (clientId: string, sessionId: string) =>
    Fixture.exchange(service, clientId, {}, { sessionId });
  return { service, posted, failures, register, grant };
};

const ended = (...sessionIds: ReadonlyArray<string>) =>
  ({ scope: "sessions", sessionIds }) as const;

/** Runs a detached delivery where it is asked for, so it is over when the call answers. */
const inline = Effect.provideService(DeliveryScheduler, { schedule: (task) => task });

describe("registering logout URIs", () => {
  it.effect("refuses a logout URI that is not https, has a fragment or is not public", () =>
    Effect.gen(function* () {
      const { service } = setup();
      const outcomes = yield* Effect.forEach(
        [
          { backchannelLogoutUri: "http://rp.test/logout" },
          { backchannelLogoutUri: `${LOGOUT_URI}#x` },
          { backchannelLogoutUri: "https://127.0.0.1/logout" },
          { backchannelLogoutUri: "not a url" },
          { postLogoutRedirectUris: ["http://rp.test/logged-out"] },
          { backchannelLogoutUri: LOGOUT_URI, postLogoutRedirectUris: [LOGGED_OUT] },
        ],
        (metadata) =>
          Effect.promise(() =>
            Fixture.outcome(
              service.registerDynamicClient({
                redirectUris: [Fixture.REDIRECT_URI],
                tokenEndpointAuthMethod: "none",
                ...metadata,
              }),
            ),
          ),
        { concurrency: 1 },
      );
      expect(outcomes).toEqual([...Array.replicate("invalid_client_metadata", 5), "succeeded"]);

      const admin = { name: "App", redirectUris: [Fixture.REDIRECT_URI] };
      expect(
        yield* Effect.promise(() =>
          Fixture.outcome(
            service.registerClient({ ...admin, backchannelLogoutUri: "http://rp.test/logout" }),
          ),
        ),
      ).toContain("https");
    }),
  );

  it.effect("updates and removes a client's logout URIs, leaving out those not named", () =>
    Effect.gen(function* () {
      const { service } = setup();
      const { client } = yield* service.registerClient({
        name: "App",
        redirectUris: [Fixture.REDIRECT_URI],
        postLogoutRedirectUris: [LOGGED_OUT],
        backchannelLogoutUri: LOGOUT_URI,
      });
      const renamed = yield* service.updateClient(client.clientId, { name: "New" });
      expect(renamed).toMatchObject({
        postLogoutRedirectUris: [LOGGED_OUT],
        backchannelLogoutUri: LOGOUT_URI,
      });
      const cleared = yield* service.updateClient(client.clientId, {
        postLogoutRedirectUris: [],
        backchannelLogoutUri: Option.none(),
      });
      expect(cleared.postLogoutRedirectUris).toEqual([]);
      expect(cleared).not.toHaveProperty("backchannelLogoutUri");
    }),
  );

  it.effect("advertises and keeps only the logout the provider can do", () =>
    Effect.gen(function* () {
      const metadata = { backchannelLogoutUri: LOGOUT_URI, postLogoutRedirectUris: [LOGGED_OUT] };
      const register = (service: Fixture.Service) =>
        Effect.map(
          Effect.promise(() => Fixture.registerClient(service, metadata)),
          ({ client }) => client,
        );
      const off = Fixture.oidcProvider();
      expect(off.getMetadata()).not.toHaveProperty("end_session_endpoint");
      expect(yield* register(off)).not.toHaveProperty("postLogoutRedirectUris");
      const tokens = yield* Fixture.exchange(
        off,
        (yield* register(off)).clientId,
        {},
        { sessionId: "s1" },
      );
      expect(payloadOf(tokens.idToken)).not.toHaveProperty("sid");

      // No HttpClient and no sender: nothing could reach a client.
      const redirectsOnly = Fixture.oidcProvider({ config: { logout: LOGOUT } });
      expect(redirectsOnly.getMetadata()["end_session_endpoint"]).toBe(
        `${Fixture.ISSUER}/oauth2/end-session`,
      );
      expect(redirectsOnly.getMetadata()).not.toHaveProperty("backchannel_logout_supported");
      const client = yield* register(redirectsOnly);
      expect(client.postLogoutRedirectUris).toEqual([LOGGED_OUT]);
      expect(client).not.toHaveProperty("backchannelLogoutUri");

      expect(setup().service.getMetadata()).toMatchObject({
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
      });
    }),
  );
});

const outcome = <A, E>(effect: Effect.Effect<A, E>) =>
  Effect.promise(() => Fixture.outcome(effect));

describe("Front-Channel Logout", () => {
  const FRAME = "https://rp.test/frontchannel";
  const frontchannel = { ...LOGOUT, frontchannel: true };
  const provider = (options: Parameters<typeof Fixture.oidcProvider>[0] = {}) =>
    Fixture.oidcProvider({ config: { logout: frontchannel }, ...options });
  const admin = { name: "App", redirectUris: [Fixture.REDIRECT_URI] };

  it.effect("takes only a URI on the origin of a redirect URI, from anyone who registers", () =>
    Effect.gen(function* () {
      const service = provider();
      const refused = [
        "https://other.test/frontchannel",
        "https://rp.test:8443/frontchannel",
        "http://rp.test/frontchannel",
        `${FRAME}#x`,
        "javascript:alert(1)",
        "not a url",
      ];
      const dynamic = yield* Effect.forEach(
        [...refused, FRAME],
        (frontchannelLogoutUri) =>
          outcome(
            service.registerDynamicClient({
              redirectUris: [Fixture.REDIRECT_URI],
              tokenEndpointAuthMethod: "none",
              frontchannelLogoutUri,
            }),
          ),
        { concurrency: 1 },
      );
      expect(dynamic).toEqual([
        ...Array.replicate("invalid_client_metadata", refused.length),
        "succeeded",
      ]);
      const byAdmin = yield* Effect.forEach(
        refused,
        (frontchannelLogoutUri) =>
          outcome(service.registerClient({ ...admin, frontchannelLogoutUri })),
        { concurrency: 1 },
      );
      expect(byAdmin).toEqual(
        Array.replicate(expect.stringContaining("Unacceptable frontchannel logout URI"), 6),
      );
    }),
  );

  it.effect("judges an update by the redirect URIs it leaves, and removes the URI", () =>
    Effect.gen(function* () {
      const service = provider();
      const { client } = yield* service.registerClient({
        ...admin,
        frontchannelLogoutUri: FRAME,
        frontchannelLogoutSessionRequired: true,
      });
      const moved = { redirectUris: ["https://moved.test/cb"] };
      expect(yield* outcome(service.updateClient(client.clientId, moved))).toContain(
        "Unacceptable frontchannel logout URI",
      );
      expect(yield* service.updateClient(client.clientId, { name: "New" })).toMatchObject({
        frontchannelLogoutUri: FRAME,
        frontchannelLogoutSessionRequired: true,
      });
      const cleared = yield* service.updateClient(client.clientId, {
        ...moved,
        frontchannelLogoutUri: Option.none(),
      });
      expect(cleared).not.toHaveProperty("frontchannelLogoutUri");
    }),
  );

  it.effect("loads no disabled client, and a store that fails loads none", () =>
    Effect.gen(function* () {
      const service = provider();
      const { client } = yield* Effect.promise(() =>
        Fixture.registerClient(service, { frontchannelLogoutUri: FRAME }),
      );
      yield* Fixture.exchange(service, client.clientId, {}, { sessionId: "s1" });
      const session = { userId: user.id, sessionId: "s1" };
      expect(yield* service.frontchannelLogouts(session)).toEqual([FRAME]);
      yield* service.updateClient(client.clientId, { disabled: true });
      expect(yield* service.frontchannelLogouts(session)).toEqual([]);

      const failing = provider({
        sessionClients: {
          ...memoryOidcSessionClientStore(),
          listBySessionId: () => Effect.fail(new AuthError({ message: "down" })),
        },
      });
      expect(yield* failing.frontchannelLogouts(session)).toEqual([]);
    }),
  );

  it.effect("ignores the URI where it is off", () =>
    Effect.gen(function* () {
      const service = Fixture.oidcProvider({ config: { logout: LOGOUT } });
      const { client } = yield* Effect.promise(() =>
        Fixture.registerClient(service, { frontchannelLogoutUri: "https://other.test/x" }),
      );
      expect(client).not.toHaveProperty("frontchannelLogoutUri");
    }),
  );
});

it.effect("session management refuses to start on an issuer without TLS", () =>
  Effect.gen(function* () {
    const exit = yield* Effect.exit(
      Fixture.makeOidcProvider({
        config: { issuer: "http://idp.test", sessionManagement: true },
      }),
    );
    expect(Exit.isFailure(exit) && Cause.pretty(exit.cause)).toContain("needs an https issuer");
  }),
);

describe("delivering Logout Tokens", () => {
  it.effect("posts the token as a form, once per session, and to no disabled client", () =>
    Effect.gen(function* () {
      const { failures, grant, posted, register, service } = setup();
      const { client } = yield* register({ backchannelLogoutUri: LOGOUT_URI });
      const { client: disabled } = yield* register({ backchannelLogoutUri: LOGOUT_URI });
      yield* grant(client.clientId, "s1");
      yield* grant(client.clientId, "s2");
      yield* grant(disabled.clientId, "s1");
      yield* service.updateClient(disabled.clientId, { disabled: true });

      yield* inline(service.sessionsEnded(ended("s1", "unknown")));
      yield* inline(service.sessionsEnded(ended("s1")));
      expect(posted.map(({ url }) => url)).toEqual([LOGOUT_URI]);
      const token = new URLSearchParams(posted[0]?.body).get("logout_token") ?? "";
      expect(payloadOf(token)["aud"]).toBe(client.clientId);

      yield* inline(service.sessionsEnded({ scope: "user", userId: user.id }));
      expect(posted).toHaveLength(2);
      expect(failures).toEqual([]);
    }),
  );

  it.effect("reports a client that refuses its token", () =>
    Effect.gen(function* () {
      const { failures, grant, register, service } = setup(400);
      const { client } = yield* register({ backchannelLogoutUri: LOGOUT_URI });
      yield* grant(client.clientId, "s1");
      yield* inline(service.sessionsEnded(ended("s1")));
      expect(failures).toMatchObject([
        { clientId: client.clientId, userId: user.id, cause: { _tag: "OidcLogoutDeliveryError" } },
      ]);
    }),
  );

  it.effect("tells a client known by its metadata document of a grant the user consented to", () =>
    Effect.gen(function* () {
      const { posted, service } = setup(200, {
        client_id: METADATA_ID,
        client_name: "Example",
        redirect_uris: [Fixture.REDIRECT_URI],
        token_endpoint_auth_method: "none",
        backchannel_logout_uri: LOGOUT_URI,
      });
      const asked = yield* service.authorize(user, {
        responseType: "code",
        clientId: METADATA_ID,
        redirectUri: Fixture.REDIRECT_URI,
        scope: "openid",
        codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        codeChallengeMethod: "S256",
        sessionId: "s1",
      });
      const consentCode = new URL(asked.redirectTo).searchParams.get("consent_code") ?? "";
      yield* inline(service.sessionsEnded(ended("s1")));
      expect(posted).toEqual([]);

      yield* service.consent(user.id, consentCode, true);
      yield* inline(service.sessionsEnded(ended("s1")));
      expect(posted).toHaveLength(1);
    }),
  );
});

const payloadOf = (jwt = "") =>
  Schema.decodeSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
    Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8"),
  );
