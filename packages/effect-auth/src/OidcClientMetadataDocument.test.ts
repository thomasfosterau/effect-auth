import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { HttpClient, HttpClientResponse } from "effect/http";
import { generatePKCE } from "./oauth/OAuth.ts";
import { cacheLifetime } from "./OidcClientMetadataDocument.ts";
import { expectDieTag } from "./testing/ResultAssertions.ts";
import {
  oidcProvider,
  outcome,
  REDIRECT_URI,
  type Service,
  user,
} from "./testing/OidcProviderFixture.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import type { OidcClientIdMetadataDocumentConfig } from "./OidcProvider.ts";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const CLIENT_ID = "https://client.test/oauth/metadata.json";
const CONSENT_PAGE = "https://idp.test/consent";

const document = (overrides: Record<string, Schema.Json> = {}) => ({
  client_id: CLIENT_ID,
  client_name: "Example MCP client",
  redirect_uris: [REDIRECT_URI, "http://127.0.0.1:33418/callback"],
  token_endpoint_auth_method: "none",
  grant_types: ["authorization_code", "refresh_token"],
  logo_uri: "https://client.test/logo.png",
  ...overrides,
});

interface Served {
  readonly body?: string;
  readonly status?: number;
  readonly headers?: Record<string, string>;
}

/** An `HttpClient` serving `served` at {@link CLIENT_ID}, counting fetches. */
const documentServer = (served: Served = {}) => {
  const fetched: string[] = [];
  const client = HttpClient.make((request) =>
    Effect.sync(() => {
      fetched.push(request.url);
      return HttpClientResponse.fromWeb(
        request,
        new Response(served.body ?? encodeJson(document()), {
          status: request.url === CLIENT_ID ? (served.status ?? 200) : 404,
          headers: { "content-type": "application/json", ...served.headers },
        }),
      );
    }),
  );
  return { fetched, layer: Layer.succeed(HttpClient.HttpClient, client) };
};

const provider = (served: Served = {}, settings: OidcClientIdMetadataDocumentConfig = {}) => {
  const server = documentServer(served);
  const service = oidcProvider({
    http: server.layer,
    config: { consentPage: CONSENT_PAGE, clientIdMetadataDocuments: settings },
  });
  return { service, fetched: server.fetched };
};

const authorize = (service: Service, clientId = CLIENT_ID, redirectUri = REDIRECT_URI) =>
  Effect.gen(function* () {
    const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
    const result = yield* service.authorize(user, {
      responseType: "code",
      clientId,
      redirectUri,
      scope: "openid",
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: "S256",
    });

    return { result, pkce };
  });

describe("Client ID Metadata Documents", () => {
  it.live("a client known only by its metadata URL completes PKCE end to end", () =>
    Effect.gen(function* () {
      const { service } = provider();
      const { result, pkce } = yield* authorize(service);
      expect(result.type).toBe("consent");
      const consentPage = new URL(result.redirectTo);
      expect(consentPage.origin + consentPage.pathname).toBe(CONSENT_PAGE);
      expect(consentPage.searchParams.get("client_id")).toBe(CLIENT_ID);
      expect(consentPage.searchParams.get("client_name")).toBe("Example MCP client");
      expect(consentPage.searchParams.get("metadata_document")).toBe("true");
      expect(consentPage.searchParams.get("client_host")).toBe("client.test");
      expect(consentPage.searchParams.get("redirect_host")).toBe("rp.test");
      expect(consentPage.searchParams.get("localhost_redirect")).toBeNull();

      const consentCode = consentPage.searchParams.get("consent_code") ?? "";
      const approved = yield* service.consent(user.id, consentCode, true);
      const code = new URL(approved.redirectTo).searchParams.get("code") ?? "";
      const tokens = yield* service.token({
        grantType: "authorization_code",
        code,
        redirectUri: REDIRECT_URI,
        codeVerifier: pkce.codeVerifier,
        clientId: CLIENT_ID,
      });
      expect(tokens.accessToken).not.toBe("");
      expect(tokens.idToken).toBeDefined();
    }),
  );

  it.live("marks a loopback redirect for the consent page", () =>
    Effect.gen(function* () {
      const { service } = provider();
      const { result } = yield* authorize(service, CLIENT_ID, "http://127.0.0.1:33418/callback");
      const consentPage = new URL(result.redirectTo);
      expect(consentPage.searchParams.get("redirect_host")).toBe("127.0.0.1:33418");
      expect(consentPage.searchParams.get("localhost_redirect")).toBe("true");
    }),
  );

  it("holds a document to the redirect rules of its application_type", async () => {
    const web = provider({ body: encodeJson(document({ application_type: "web" })) });
    // The document lists a loopback redirect, which a web client may not use.
    expect(await outcome(authorize(web.service))).toBe("Unknown client");
    const native = provider({ body: encodeJson(document({ application_type: "native" })) });
    expect(await outcome(authorize(native.service))).toBe("succeeded");
  });

  it("refuses a redirect_uri the document does not list", async () => {
    const { service } = provider();
    expect(await outcome(authorize(service, CLIENT_ID, "https://evil.test/cb"))).not.toBe(
      "succeeded",
    );
  });

  it("refuses metadata on a private address without fetching it", async () => {
    const { service, fetched } = provider();
    const outcomes = await Promise.all(
      ["https://10.0.0.1/client.json", "https://localhost/client.json"].map((clientId) =>
        outcome(authorize(service, clientId)),
      ),
    );
    expect(outcomes).toEqual(outcomes.map(() => "Unknown client"));
    expect(fetched).toEqual([]);
  });

  it("does not fetch a client id that is not a canonical https URL with a path", async () => {
    const { service, fetched } = provider();
    const outcomes = await Promise.all(
      [
        "http://client.test/metadata.json",
        "https://client.test/",
        "https://client.test/a/../metadata.json",
        "https://user:pw@client.test/metadata.json",
        "https://client.test/metadata.json#x",
        "not-a-url",
      ].map((clientId) => outcome(authorize(service, clientId))),
    );
    expect(outcomes).toEqual(outcomes.map(() => "Unknown client"));
    expect(fetched).toEqual([]);
  });

  it.each([
    ["an oversize document", { body: encodeJson(document({ padding: "x".repeat(6000) })) }],
    [
      "a mismatched client_id",
      { body: encodeJson(document({ client_id: "https://other.test/x" })) },
    ],
    [
      "a shared-secret auth method",
      { body: encodeJson(document({ token_endpoint_auth_method: "client_secret_basic" })) },
    ],
    ["a client secret", { body: encodeJson(document({ client_secret: "s3cret" })) }],
    ["no redirect URIs", { body: encodeJson(document({ redirect_uris: [] })) }],
    ["a non-JSON content type", { headers: { "content-type": "text/plain" } }],
    ["an error status", { status: 404 }],
  ] satisfies ReadonlyArray<readonly [string, Served]>)("refuses %s", async (_, served) => {
    const { service, fetched } = provider(served);
    expect(await outcome(authorize(service))).toBe("Unknown client");
    expect(fetched).toEqual([CLIENT_ID]);
  });

  it("fetches only from allowedHosts when they are set", async () => {
    const refused = provider({}, { allowedHosts: ["trusted.test"] });
    expect(await outcome(authorize(refused.service))).toBe("Unknown client");
    expect(refused.fetched).toEqual([]);

    const allowed = provider({}, { allowedHosts: ["client.test"] });
    expect(await outcome(authorize(allowed.service))).toBe("succeeded");
  });

  it("caches a document by its Cache-Control, and not at all under no-store", async () => {
    const cached = provider({ headers: { "cache-control": "max-age=600" } });
    await outcome(authorize(cached.service));
    await outcome(authorize(cached.service));
    expect(cached.fetched).toEqual([CLIENT_ID]);

    const uncached = provider({ headers: { "cache-control": "no-store" } });
    await outcome(authorize(uncached.service));
    await outcome(authorize(uncached.service));
    expect(uncached.fetched).toEqual([CLIENT_ID, CLIENT_ID]);
  });

  it("advertises support only when enabled", () => {
    const enabled = provider().service.getMetadata();
    expect(enabled["client_id_metadata_document_supported"]).toBe(true);
    const disabled = oidcProvider().getMetadata();
    expect(disabled["client_id_metadata_document_supported"]).toBeUndefined();
  });

  it("needs an HttpClient", () => {
    const exit = Effect.runSyncExit(
      Effect.sync(() => oidcProvider({ config: { clientIdMetadataDocuments: {} } })),
    );
    expectDieTag(exit, "OidcProviderConfigError");
  });

  it("is off by default: a URL client id is just unknown", async () => {
    const server = documentServer();
    const service = oidcProvider({ http: server.layer });
    expect(await outcome(authorize(service))).toBe("Unknown client");
    expect(server.fetched).toEqual([]);
  });
});

describe("cacheLifetime", () => {
  const options = { defaultMaxAge: Duration.minutes(5), maxAge: Duration.days(1) };
  const seconds = (header: Option.Option<string>) =>
    Duration.toSeconds(cacheLifetime(header, options));

  it("reads max-age, caps it, and honours no-store and no-cache", () => {
    expect(seconds(Option.none())).toBe(300);
    expect(seconds(Option.some("public, max-age=60"))).toBe(60);
    expect(seconds(Option.some("max-age=999999999"))).toBe(86_400);
    expect(seconds(Option.some("max-age=60, no-store"))).toBe(0);
    expect(seconds(Option.some("No-Cache"))).toBe(0);
    expect(seconds(Option.some("max-age=abc"))).toBe(300);
  });
});
