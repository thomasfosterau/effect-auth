import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { createHash } from "node:crypto";
import { testCryptoLayer, type TestCryptoServices } from "../testing/TestCrypto.ts";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { KeyValueStore } from "effect/persistence";
import { oauthStateStoreKV } from "../KeyValueStores.ts";
import { ApiKeyStore } from "../ApiKey.ts";
import { MultiFactorStore } from "../multifactor/MultiFactor.ts";
import { TrustedDeviceStore } from "../TrustedDevice.ts";
import {
  AuthError,
  EmailInUseError,
  OAuthLastCredentialError,
  OAuthEmailMismatchError,
  OAuthMissingEmailError,
} from "../Errors.ts";
import * as Cipher from "../Cipher.ts";
import { testJwsKeyPair, testVerifyJws } from "../testing/TestJws.ts";
import {
  IdentifierStore,
  lookupIdentifier,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "../Identifier.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import {
  EmailPasswordService,
  EmailPasswordStore,
  exemptFromSecondFactor,
  type SecondFactorGate,
} from "../email/EmailPassword.ts";
import { enrolledGate, testChallenge } from "../testing/SecondFactor.ts";
import { Hooks } from "../Hooks.ts";
import { PasswordHasher } from "../password/Password.ts";
import {
  layer as memoryStores,
  memoryEmailPasswordStore,
  memoryOAuthAccountStore,
  memoryUserTable,
} from "../testing/MemoryStores.ts";
import { SessionService } from "../SessionService.ts";
import { UserStore } from "../UserStore.ts";
import type * as Types from "../Types.ts";
import {
  verifyIdToken,
  discoverOAuthEndpoints,
  OAuthStateStore,
  OAuthAccountStore,
  OAuthUserStore,
  type OAuthCreateUserInput,
  str,
  nested,
  profile,
  ProfileMap,
  type OAuthState,
  type OAuthAccount,
  type OAuthProvider,
  type OAuthTokenResponse,
  AppleProvider,
  FacebookProvider,
  TwitterProvider,
  LinkedInProvider,
  TwitchProvider,
  SpotifyProvider,
  GitLabProvider,
  RedditProvider,
  DropboxProvider,
  NotionProvider,
  SlackProvider,
  ZoomProvider,
  TikTokProvider,
  RobloxProvider,
  KickProvider,
  HuggingFaceProvider,
} from "./OAuth.ts";
import * as RootSecret from "../RootSecret.ts";
import * as OAuth from "./OAuth.ts";
import type { HttpClient } from "effect/http";
import {
  globalFetchHttpClient,
  runPromiseExitHttp,
  runPromiseHttp,
} from "../testing/HttpClient.ts";
import * as RemoteJwks from "../RemoteJwks.ts";
import { atTestEpoch } from "../testing/TestEpoch.ts";

/** The key the service stores a state under: its SHA-256 digest. */
const stateKey = (state: string): string => createHash("sha256").update(state).digest("hex");

/** In-memory OAuth state store for authorization-URL tests. */
const StateStoreLive = () => {
  const map = MutableHashMap.empty<string, OAuthState>();
  return Layer.succeed(OAuthStateStore, {
    create: (oAuthState: OAuthState) =>
      Effect.sync(() => {
        MutableHashMap.set(map, oAuthState.state, oAuthState);
        return oAuthState;
      }),
    consume: (state: string) =>
      Effect.sync(() => {
        const orNull = Option.getOrNull(MutableHashMap.get(map, state));
        MutableHashMap.remove(map, state);
        return Option.fromNullishOr(orNull);
      }),
  });
};

const runWithState = <A, E>(eff: Effect.Effect<A, E, OAuthStateStore | TestCryptoServices>) =>
  eff.pipe(Effect.provide(Layer.mergeAll(StateStoreLive(), testCryptoLayer)));

/** A single captured fetch call. */
/** A request body as `fetch` received it, as text (empty without one). */
const requestBodyText = (body: RequestInit["body"]): string =>
  Predicate.isString(body)
    ? body
    : body instanceof Uint8Array
      ? new TextDecoder().decode(body)
      : body instanceof URLSearchParams
        ? body.toString()
        : "";

interface Captured {
  url: string;
  method: string;
  headers: Headers;
  /** The body as text, empty without one. */
  body: string;
}

/**
 * Swap `globalThis.fetch` for `handler`, run `thunk`, and restore. Records
 * every request into the returned array.
 */
const withFetch = async <A>(
  handler: (url: string, init?: RequestInit) => Response,
  thunk: (calls: Captured[]) => Promise<A>,
): Promise<A> => {
  const calls: Captured[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const url = Predicate.isString(input) ? input : input instanceof URL ? input.href : input.url;
    const body = init?.body;
    calls.push({
      url,
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      body: requestBodyText(body),
    });
    return Promise.resolve(handler(url, init));
  };
  return thunk(calls).finally(() => {
    globalThis.fetch = original;
  });
};

/** Serializes any value as `JSON.stringify` does. */
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

/** Parses JSON text as `JSON.parse` does. */
const decodeJson = Schema.decodeSync(Schema.fromJsonString(Schema.Unknown));

/** Run `thunk` against a provider that answers every request with `400`. */
const failingIdp = <A>(thunk: () => Promise<A>): Promise<A> =>
  withFetch(() => new Response("bad code", { status: 400 }), thunk);

/** What a stub provider answers: a token response, a key set or any JSON. */
type ProviderBody = Schema.Json | OAuthTokenResponse | SigningKey["jwks"];

const json = (value: ProviderBody): Response =>
  new Response(encodeJson(value), { headers: { "content-type": "application/json" } });

const CLIENT = {
  clientId: "client-123",
  clientSecret: Redacted.make("secret-xyz"),
  redirectUri: "https://app/cb",
};

// --- Provider catalogue ------------------------------------------------------

const CATALOGUE: ReadonlyArray<{
  name: string;
  provider: OAuthProvider;
  authorizationHost: string;
  clientParam: string;
}> = [
  {
    name: "apple",
    provider: AppleProvider(CLIENT),
    authorizationHost: "appleid.apple.com",
    clientParam: "client_id",
  },
  {
    name: "facebook",
    provider: FacebookProvider(CLIENT),
    authorizationHost: "facebook.com",
    clientParam: "client_id",
  },
  {
    name: "twitter",
    provider: TwitterProvider(CLIENT),
    authorizationHost: "twitter.com",
    clientParam: "client_id",
  },
  {
    name: "linkedin",
    provider: LinkedInProvider(CLIENT),
    authorizationHost: "linkedin.com",
    clientParam: "client_id",
  },
  {
    name: "twitch",
    provider: TwitchProvider(CLIENT),
    authorizationHost: "id.twitch.tv",
    clientParam: "client_id",
  },
  {
    name: "spotify",
    provider: SpotifyProvider(CLIENT),
    authorizationHost: "accounts.spotify.com",
    clientParam: "client_id",
  },
  {
    name: "gitlab",
    provider: GitLabProvider(CLIENT),
    authorizationHost: "gitlab.com",
    clientParam: "client_id",
  },
  {
    name: "reddit",
    provider: RedditProvider(CLIENT),
    authorizationHost: "reddit.com",
    clientParam: "client_id",
  },
  {
    name: "dropbox",
    provider: DropboxProvider(CLIENT),
    authorizationHost: "dropbox.com",
    clientParam: "client_id",
  },
  {
    name: "notion",
    provider: NotionProvider(CLIENT),
    authorizationHost: "api.notion.com",
    clientParam: "client_id",
  },
  {
    name: "slack",
    provider: SlackProvider(CLIENT),
    authorizationHost: "slack.com",
    clientParam: "client_id",
  },
  {
    name: "zoom",
    provider: ZoomProvider(CLIENT),
    authorizationHost: "zoom.us",
    clientParam: "client_id",
  },
  {
    name: "tiktok",
    provider: TikTokProvider(CLIENT),
    authorizationHost: "tiktok.com",
    clientParam: "client_key",
  },
  {
    name: "roblox",
    provider: RobloxProvider(CLIENT),
    authorizationHost: "apis.roblox.com",
    clientParam: "client_id",
  },
  {
    name: "kick",
    provider: KickProvider(CLIENT),
    authorizationHost: "id.kick.com",
    clientParam: "client_id",
  },
  {
    name: "huggingface",
    provider: HuggingFaceProvider(CLIENT),
    authorizationHost: "huggingface.co",
    clientParam: "client_id",
  },
];

describe("OAuth provider catalogue", () => {
  Array.forEach(CATALOGUE, (entry) => {
    it.effect(`${entry.name}: builds an authorization URL with state and client id`, () =>
      Effect.gen(function* () {
        const result = yield* runWithState(entry.provider.generateAuthorizationUrl());
        const url = new URL(result.url);
        expect(url.host).toContain(entry.authorizationHost);
        expect(url.searchParams.get(entry.clientParam)).toBe(CLIENT.clientId);
        expect(url.searchParams.get("redirect_uri")).toBe(CLIENT.redirectUri);
        expect(url.searchParams.get("state")).toBe(result.state);
        expect(url.searchParams.get("response_type")).toBe("code");
      }),
    );
  });

  it.effect("apple: requests form_post response mode and carries an OIDC nonce", () =>
    Effect.gen(function* () {
      const result = yield* runWithState(AppleProvider(CLIENT).generateAuthorizationUrl());
      const url = new URL(result.url);
      expect(url.searchParams.get("response_mode")).toBe("form_post");
      expect(url.searchParams.get("nonce")).toBeTruthy();
    }),
  );

  it.effect("reddit: appends duration=permanent", () =>
    Effect.gen(function* () {
      const result = yield* runWithState(RedditProvider(CLIENT).generateAuthorizationUrl());
      expect(new URL(result.url).searchParams.get("duration")).toBe("permanent");
    }),
  );

  it.effect("twitter: emits a PKCE challenge", () =>
    Effect.gen(function* () {
      const result = yield* runWithState(TwitterProvider(CLIENT).generateAuthorizationUrl());
      expect(new URL(result.url).searchParams.get("code_challenge")).toBeTruthy();
      // The verifier is derived again at the callback; it never leaves the server.
      expect(result).not.toHaveProperty("codeVerifier");
    }),
  );
});

// --- Token exchange auth methods --------------------------------------------

describe("OAuth token exchange", () => {
  it("basic auth: sends HTTP Basic and omits client_secret from the body", async () => {
    const token: OAuthTokenResponse = { access_token: "at", token_type: "bearer" };
    await withFetch(
      () => json(token),
      async (calls) => {
        const result = await runPromiseHttp(SpotifyProvider(CLIENT).exchangeCode("the-code"));
        expect(result.access_token).toBe("at");
        const [call] = calls;
        assert(call !== undefined, "the provider called fetch");
        const expected = `Basic ${Buffer.from(`${CLIENT.clientId}:${Redacted.value(CLIENT.clientSecret)}`).toString("base64")}`;
        expect(call.headers.get("authorization")).toBe(expected);
        expect(call.body).not.toContain("client_secret");
        expect(call.body).toContain("client_id=client-123");
      },
    );
  });

  it("body auth (default): sends client_secret in the form body", async () => {
    const token: OAuthTokenResponse = { access_token: "at", token_type: "bearer" };
    await withFetch(
      () => json(token),
      async (calls) => {
        await runPromiseHttp(GitLabProvider(CLIENT).exchangeCode("the-code", "verifier"));
        const [call] = calls;
        assert(call !== undefined, "the provider called fetch");
        expect(call.headers.get("authorization")).toBeNull();
        expect(call.body).toContain("client_secret=secret-xyz");
        expect(call.body).toContain("code_verifier=verifier");
      },
    );
  });
});

const html = () =>
  new Response("<html>Service Unavailable</html>", {
    status: 200,
    headers: { "content-type": "text/html" },
  });

const expectProviderError = async <A, E>(run: Effect.Effect<A, E, HttpClient.HttpClient>) => {
  const exit = await runPromiseExitHttp(run);
  assert(Exit.isFailure(exit), "the call fails");
  // A typed failure, not a defect.
  const failure = Cause.findErrorOption(exit.cause);
  assert(Option.isSome(failure), "the failure is typed");
  expect(failure.value).toMatchObject({ _tag: "OAuthProviderError", provider: "gitlab" });
};

// --- Invalid provider bodies -------------------------------------------------

describe("OAuth provider bodies", () => {
  it("a 2xx token body that is not JSON is an OAuthProviderError", () =>
    withFetch(html, () => expectProviderError(GitLabProvider(CLIENT).exchangeCode("the-code"))));

  it("a 2xx token body without access_token is an OAuthProviderError", () =>
    withFetch(
      () => json({ token_type: "bearer" }),
      () => expectProviderError(GitLabProvider(CLIENT).exchangeCode("the-code")),
    ));

  it("a 2xx user info body that is not JSON is an OAuthProviderError", () =>
    withFetch(html, () => expectProviderError(GitLabProvider(CLIENT).getUserInfo("at"))));

  it.effect("a 2xx JWKS body that is not JSON is an OAuthProviderError", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, baseClaims(1_700_000_000_000)),
      );
      const error = yield* Effect.promise(() =>
        withFetch(html, () =>
          runPromiseHttp(
            Effect.flip(
              verifyIdToken(token, {
                provider: "gitlab",
                jwksEndpoint: JWKS_URL,
                issuer: "https://idp",
                audience: "client-123",
                now: 1_700_000_000_000,
              }),
            ),
          ),
        ),
      );
      expect(error).toMatchObject({ _tag: "OAuthProviderError", provider: "gitlab" });
    }),
  );

  it.effect("logs an upstream error body and keeps it out of the error", () =>
    Effect.gen(function* () {
      const lines: Array<string> = [];
      const collector = Logger.make((options) => void lines.push(Logger.formatJson.log(options)));
      const error = yield* Effect.promise(() =>
        withFetch(
          () =>
            new Response('{"error":"invalid_grant","internal":"db-7 stack trace"}', {
              status: 400,
            }),
          () =>
            runPromiseHttp(
              Effect.flip(GitLabProvider(CLIENT).exchangeCode("the-code")).pipe(
                Effect.provide(Logger.layer([collector])),
              ),
            ),
        ),
      );
      expect(error).toMatchObject({ _tag: "OAuthProviderError", provider: "gitlab" });
      expect(error.message).toContain("400");
      expect(error.message).not.toContain("db-7");
      expect(lines.some((line) => line.includes("db-7"))).toBe(true);
    }),
  );

  it("reads a token response as providers send it", () =>
    withFetch(
      () =>
        json({
          access_token: "at",
          expires_in: "3600",
          scope: ["user:read:email", "openid"],
          refresh_token: null,
        }),
      async () => {
        const tokens = await runPromiseHttp(GitLabProvider(CLIENT).exchangeCode("the-code"));
        expect(tokens).toEqual({
          access_token: "at",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "user:read:email openid",
        });
      },
    ));
});

const getProfile = (provider: OAuthProvider, body: Schema.Json, method = "GET") =>
  withFetch(
    () => json(body),
    async (calls) => {
      const info = await runPromiseHttp(
        provider.getProfile({ access_token: "at", token_type: "bearer" }),
      );
      expect(calls[0]?.method).toBe(method);
      return info;
    },
  );

// --- Provider-specific profile mapping --------------------------------------

describe("OAuth profile mapping", () => {
  it.effect("facebook: flattens picture.data.url", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(FacebookProvider(CLIENT), {
          id: "fb-1",
          name: "Zed",
          email: "z@e.com",
          picture: { data: { url: "https://img/z.jpg" } },
        }),
      );
      expect(info).toMatchObject({
        id: "fb-1",
        name: "Zed",
        email: "z@e.com",
        picture: "https://img/z.jpg",
      });
    }),
  );

  it.effect("twitter: unwraps the data envelope and has no email", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(TwitterProvider(CLIENT), {
          data: { id: "tw-1", name: "Bird", profile_image_url: "https://img/b.jpg" },
        }),
      );
      expect(info).toMatchObject({ id: "tw-1", name: "Bird", picture: "https://img/b.jpg" });
      expect(info.email).toBeUndefined();
    }),
  );

  it.effect("spotify: maps display_name and images[0].url", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(SpotifyProvider(CLIENT), {
          id: "sp-1",
          display_name: "DJ",
          email: "dj@e.com",
          images: [{ url: "https://img/dj.jpg" }],
        }),
      );
      expect(info).toMatchObject({
        id: "sp-1",
        name: "DJ",
        email: "dj@e.com",
        picture: "https://img/dj.jpg",
      });
    }),
  );

  it.effect("dropbox: uses a POST userinfo request and account_id", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(
          DropboxProvider(CLIENT),
          { account_id: "db-1", email: "d@e.com", name: { display_name: "Drop" } },
          "POST",
        ),
      );
      expect(info).toMatchObject({ id: "db-1", email: "d@e.com", name: "Drop" });
      expect(info.email_verified).toBe(false);
    }),
  );

  it.effect("dropbox: reads its own email_verified", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(
          DropboxProvider(CLIENT),
          { account_id: "db-1", email: "d@e.com", email_verified: true },
          "POST",
        ),
      );
      expect(info.email_verified).toBe(true);
    }),
  );

  it.effect("slack: keys the account on the workspace and the user", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(SlackProvider(CLIENT), {
          sub: "U1",
          "https://slack.com/team_id": "T1",
          email: "s@e.com",
          email_verified: true,
          name: "Sam",
        }),
      );
      expect(info).toMatchObject({ id: "T1:U1", email: "s@e.com", email_verified: true });
    }),
  );

  it.effect("slack: refuses a profile without its workspace", () =>
    Effect.gen(function* () {
      const error = yield* Effect.promise(() =>
        withFetch(
          (url) =>
            url.includes("/token")
              ? json({ access_token: "at", token_type: "bearer" })
              : json({ sub: "U1", email: "s@e.com" }),
          () => runPromiseHttp(Effect.flip(SlackProvider(CLIENT).getUserInfo("at"))),
        ),
      );
      expect(error._tag).toBe("OAuthProviderError");
    }),
  );

  it.effect("kick: pulls the first element of data[]", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(KickProvider(CLIENT), {
          data: [
            {
              user_id: "k-1",
              name: "Streamer",
              email: "k@e.com",
              profile_picture: "https://img/k.jpg",
            },
          ],
        }),
      );
      expect(info).toMatchObject({
        id: "k-1",
        name: "Streamer",
        email: "k@e.com",
        picture: "https://img/k.jpg",
      });
    }),
  );

  it.effect("tiktok: reads data.user and open_id", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(TikTokProvider(CLIENT), {
          data: {
            user: { open_id: "tt-1", display_name: "Toker", avatar_url: "https://img/t.jpg" },
          },
        }),
      );
      expect(info).toMatchObject({ id: "tt-1", name: "Toker", picture: "https://img/t.jpg" });
    }),
  );

  it.effect("zoom: joins first_name and last_name", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        getProfile(ZoomProvider(CLIENT), {
          id: "z-1",
          first_name: "Ada",
          last_name: "Lovelace",
          email: "a@e.com",
        }),
      );
      expect(info).toMatchObject({ id: "z-1", name: "Ada Lovelace", email: "a@e.com" });
    }),
  );
});

// --- Profile-mapping helpers -------------------------------------------------

describe("profile-mapping helpers (str / nested / profile / ProfileMap)", () => {
  describe("str", () => {
    it("returns the value for a string", () => {
      expect(str("hello")).toEqual(Option.some("hello"));
    });
    it("returns None for non-string values", () => {
      expect(str(42)).toEqual(Option.none());
      expect(str(null)).toEqual(Option.none());
      expect(str(undefined)).toEqual(Option.none());
      expect(str({})).toEqual(Option.none());
    });
  });

  describe("nested", () => {
    it("traverses a well-formed path", () => {
      expect(nested({ a: { b: { c: "deep" } } }, "a", "b", "c")).toBe("deep");
    });
    it("returns undefined when a key is missing", () => {
      expect(nested({ a: {} }, "a", "missing")).toBeUndefined();
    });
    it("returns undefined when an intermediate value is not an object", () => {
      expect(nested({ a: 42 }, "a", "b")).toBeUndefined();
    });
    it("returns the value itself when given no path segments", () => {
      expect(nested("leaf")).toBe("leaf");
    });
  });

  describe("profile", () => {
    it("spreads the base record and sets canonical fields", () => {
      const raw = { id: "u1", extra: true };
      const result = profile(raw, {
        id: "u1",
        email: Option.some("a@b.com"),
        name: Option.some("Alice"),
      });
      expect(result).toMatchObject({ id: "u1", email: "a@b.com", name: "Alice", extra: true });
    });
    it("omits optional fields that are absent or None", () => {
      const result = profile({}, { id: "u2", name: Option.none() });
      expect(result.id).toBe("u2");
      expect("email" in result).toBe(false);
      expect("name" in result).toBe(false);
      expect("picture" in result).toBe(false);
      expect("email_verified" in result).toBe(false);
    });
    it("coerces a numeric id to string", () => {
      expect(profile({}, { id: 99 }).id).toBe("99");
    });
    it("drops the base's email and email_verified: only the mapped fields set them", () => {
      const raw = { id: "u3", email: "raw@b.com", email_verified: true };
      const result = profile(raw, { id: "u3" });
      expect("email" in result).toBe(false);
      expect("email_verified" in result).toBe(false);
    });
  });

  describe("ProfileMap namespace", () => {
    it("re-exports the same functions", () => {
      expect(ProfileMap.str).toBe(str);
      expect(ProfileMap.nested).toBe(nested);
      expect(ProfileMap.profile).toBe(profile);
    });

    it("supports a custom mapProfile using ProfileMap ergonomics", async () => {
      const customProvider = OAuth.provider(
        "custom",
        {
          clientId: "id",
          clientSecret: Redacted.make("secret"),
          redirectUri: "https://app/cb",
          authorizationEndpoint: "https://custom.example/oauth/authorize",
          tokenEndpoint: "https://custom.example/oauth/token",
          userInfoEndpoint: "https://custom.example/api/me",
          scopes: ["read"],
          mapProfile: (raw) =>
            ProfileMap.profile(raw, {
              id: raw["uid"],
              email: ProfileMap.str(raw["email_address"]),
              name: ProfileMap.str(ProfileMap.nested(raw["profile"], "display_name")),
              picture: ProfileMap.str(raw["avatar"]),
            }),
        },
        false,
      );

      const rawPayload = {
        uid: "c-1",
        email_address: "custom@example.com",
        profile: { display_name: "Custom User" },
        avatar: "https://img/custom.jpg",
      };

      await withFetch(
        () => json(rawPayload),
        async () => {
          const info = await runPromiseHttp(
            customProvider.getProfile({ access_token: "tok", token_type: "bearer" }),
          );
          expect(info).toMatchObject({
            id: "c-1",
            email: "custom@example.com",
            name: "Custom User",
            picture: "https://img/custom.jpg",
          });
        },
      );
    });
  });
});

// --- OIDC id_token verification ---------------------------------------------

interface SigningKey {
  privateKey: CryptoKey;
  jwks: { keys: unknown[] };
}

/** Web Crypto keygen params per JWS alg (keeps test fixtures off the Node crypto module). */
type IdTokenAlg = "RS256" | "PS256" | "ES256" | "ES384" | "EdDSA";

const rsaKeyGen = (name: string) => ({
  name,
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
});

const KEY_GEN_PARAMS: Record<IdTokenAlg, RsaHashedKeyGenParams | EcKeyGenParams | Algorithm> = {
  RS256: rsaKeyGen("RSASSA-PKCS1-v1_5"),
  PS256: rsaKeyGen("RSA-PSS"),
  ES256: { name: "ECDSA", namedCurve: "P-256" },
  ES384: { name: "ECDSA", namedCurve: "P-384" },
  EdDSA: { name: "Ed25519" },
};

const keyGenParams = (alg: IdTokenAlg) => KEY_GEN_PARAMS[alg];

const SIGN_PARAMS: Record<IdTokenAlg, AlgorithmIdentifier | RsaPssParams | EcdsaParams> = {
  RS256: "RSASSA-PKCS1-v1_5",
  PS256: { name: "RSA-PSS", saltLength: 32 },
  ES256: { name: "ECDSA", hash: "SHA-256" },
  ES384: { name: "ECDSA", hash: "SHA-384" },
  EdDSA: "Ed25519",
};

const signParams = (alg: IdTokenAlg) => SIGN_PARAMS[alg];

const makeSigningKey = async (alg: IdTokenAlg, kid = "test-kid"): Promise<SigningKey> => {
  const keyPair = await globalThis.crypto.subtle.generateKey(keyGenParams(alg), true, [
    "sign",
    "verify",
  ]);
  // Every algorithm `keyGenParams` names is asymmetric, so the result is a pair.
  assert("privateKey" in keyPair, `${alg} generates a key pair`);
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  return { privateKey: keyPair.privateKey, jwks: { keys: [{ ...jwk, kid, alg, use: "sig" }] } };
};

const b64u = (obj: Schema.Json): string =>
  Buffer.from(encodeJson(obj), "utf8").toString("base64url");

const signIdToken = async (
  alg: IdTokenAlg,
  key: CryptoKey,
  claims: Schema.JsonObject,
  kid = "test-kid",
): Promise<string> => {
  const signingInput = `${b64u({ alg, kid, typ: "JWT" })}.${b64u(claims)}`;
  const data = new TextEncoder().encode(signingInput);
  const signature = await globalThis.crypto.subtle.sign(signParams(alg), key, data);
  return `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
};

const JWKS_URL = "https://idp/jwks";
const baseClaims = (now: number) => ({
  iss: "https://idp",
  aud: "client-123",
  sub: "user-1",
  email: "u@idp.com",
  email_verified: true,
  name: "Ida",
  exp: Math.floor(now / 1000) + 600,
  iat: Math.floor(now / 1000),
});

const expectFailure = async (
  token: string,
  jwks: { keys: unknown[] },
  params: Parameters<typeof verifyIdToken>[1],
) =>
  withFetch(
    () => json(jwks),
    () => runPromiseHttp(Effect.flip(verifyIdToken(token, params))),
  );

const verifyIdTokenWithJwks = (
  token: string,
  jwks: { keys: unknown[] },
  params: Parameters<typeof verifyIdToken>[1],
) =>
  Effect.gen(function* () {
    const original = globalThis.fetch;
    globalThis.fetch = () => Promise.resolve(json(jwks));
    return yield* verifyIdToken(token, params).pipe(
      Effect.provide(globalFetchHttpClient),
      Effect.ensuring(
        Effect.sync(() => {
          globalThis.fetch = original;
        }),
      ),
    );
  });

describe("verifyIdToken", () => {
  const now = 1_700_000_000_000;

  Array.forEach(["RS256", "PS256", "ES256", "ES384", "EdDSA"] as const, (alg) => {
    it.effect(`verifies a valid ${alg} id_token`, () =>
      Effect.gen(function* () {
        const key = yield* Effect.promise(() => makeSigningKey(alg));
        const token = yield* Effect.promise(() =>
          signIdToken(alg, key.privateKey, baseClaims(now)),
        );
        const claims = yield* Effect.promise(() =>
          withFetch(
            () => json(key.jwks),
            () =>
              runPromiseHttp(
                verifyIdToken(token, {
                  provider: "idp",
                  jwksEndpoint: JWKS_URL,
                  issuer: "https://idp",
                  audience: "client-123",
                  now,
                }),
              ),
          ),
        );
        expect(claims["sub"]).toBe("user-1");
        expect(claims["email"]).toBe("u@idp.com");
      }),
    );
  });

  it("fetches the JWKS once per endpoint where a service caches key sets", async () => {
    const key = await makeSigningKey("ES256");
    const token = await signIdToken("ES256", key.privateKey, baseClaims(now));
    const params = {
      provider: "idp",
      jwksEndpoint: JWKS_URL,
      issuer: "https://idp",
      audience: "client-123",
      now,
    };
    const calls = await withFetch(
      () => json(key.jwks),
      async (recorded) => {
        await runPromiseHttp(
          Effect.gen(function* () {
            yield* verifyIdToken(token, params);
            yield* verifyIdToken(token, params);
          }).pipe(Effect.provideServiceEffect(RemoteJwks.KeySets, RemoteJwks.makeKeySets())),
        );
        return recorded.length;
      },
    );
    expect(calls).toBe(1);
  });

  it.effect("rejects a tampered signature", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, baseClaims(now)),
      );
      const tampered = `${token.slice(0, -4)}AAAA`;
      const err = yield* Effect.promise(() =>
        expectFailure(tampered, key.jwks, {
          provider: "idp",
          jwksEndpoint: JWKS_URL,
          issuer: "https://idp",
          audience: "client-123",
          now,
        }),
      );
      expect(err.message).toMatch(/signature/i);
    }),
  );

  it.effect("rejects an issuer mismatch", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, baseClaims(now)),
      );
      const err = yield* Effect.promise(() =>
        expectFailure(token, key.jwks, {
          provider: "idp",
          jwksEndpoint: JWKS_URL,
          issuer: "https://evil",
          audience: "client-123",
          now,
        }),
      );
      expect(err.message).toMatch(/issuer/i);
    }),
  );

  it.effect("rejects an audience mismatch", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, baseClaims(now)),
      );
      const err = yield* Effect.promise(() =>
        expectFailure(token, key.jwks, {
          provider: "idp",
          jwksEndpoint: JWKS_URL,
          issuer: "https://idp",
          audience: "other-client",
          now,
        }),
      );
      expect(err.message).toMatch(/audience/i);
    }),
  );

  it.effect("accepts an id_token 1 ms before exp and rejects it at exp", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const current = yield* Clock.currentTimeMillis;
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, {
          ...baseClaims(current),
          exp: current / 1000 + 1,
        }),
      );
      const params = {
        provider: "idp",
        jwksEndpoint: JWKS_URL,
        issuer: "https://idp",
        audience: "client-123",
      };
      yield* TestClock.adjust("999 millis");
      const claims = yield* verifyIdTokenWithJwks(token, key.jwks, params);
      expect(claims["sub"]).toBe("user-1");

      yield* TestClock.adjust("1 millis");
      const err = yield* Effect.flip(verifyIdTokenWithJwks(token, key.jwks, params));
      expect(err.message).toMatch(/expired/i);
    }),
  );

  it.effect("rejects a nonce mismatch", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, { ...baseClaims(now), nonce: "real" }),
      );
      const err = yield* Effect.promise(() =>
        expectFailure(token, key.jwks, {
          provider: "idp",
          jwksEndpoint: JWKS_URL,
          issuer: "https://idp",
          audience: "client-123",
          nonce: "expected",
          now,
        }),
      );
      expect(err.message).toMatch(/nonce/i);
    }),
  );

  const expectClaimFailure = async (
    claims: Types.JsonObject,
    issuer: string | ReadonlyArray<string>,
  ) => {
    const key = await makeSigningKey("ES256");
    const token = await signIdToken("ES256", key.privateKey, { ...baseClaims(now), ...claims });
    return expectFailure(token, key.jwks, {
      provider: "idp",
      jwksEndpoint: JWKS_URL,
      issuer,
      audience: "client-123",
      now,
    });
  };

  it.effect("rejects an id_token 1 ms before nbf and accepts it at nbf", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const current = yield* Clock.currentTimeMillis;
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, {
          ...baseClaims(current),
          nbf: Math.floor(current / 1000) + 1,
        }),
      );
      const params = {
        provider: "idp",
        jwksEndpoint: JWKS_URL,
        issuer: "https://idp",
        audience: "client-123",
      };
      yield* TestClock.adjust("999 millis");
      const early = yield* Effect.flip(verifyIdTokenWithJwks(token, key.jwks, params));
      expect(early.message).toBe("id_token not yet valid");

      yield* TestClock.adjust("1 millis");
      const claims = yield* verifyIdTokenWithJwks(token, key.jwks, params);
      expect(claims["sub"]).toBe("user-1");
    }),
  );

  it.effect("rejects a token for several audiences that does not name this client as azp", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        expectClaimFailure({ aud: ["client-123", "other"] }, "https://idp"),
      );
      expect(err.message).toBe("id_token authorized party mismatch");
    }),
  );

  it.effect("rejects an azp naming another client", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() => expectClaimFailure({ azp: "other" }, "https://idp"));
      expect(err.message).toBe("id_token authorized party mismatch");
    }),
  );

  it.effect("accepts several audiences with this client as azp, and an issuer from a list", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, {
          ...baseClaims(now),
          aud: ["client-123", "other"],
          azp: "client-123",
          nbf: Math.floor(now / 1000),
        }),
      );
      const claims = yield* Effect.promise(() =>
        withFetch(
          () => json(key.jwks),
          () =>
            runPromiseHttp(
              verifyIdToken(token, {
                provider: "idp",
                jwksEndpoint: JWKS_URL,
                issuer: ["https://other", "https://idp"],
                audience: "client-123",
                now,
              }),
            ),
        ),
      );
      expect(claims["sub"]).toBe("user-1");
    }),
  );
});

describe("getProfile via id_token", () => {
  it.effect("resolves the profile from a verified id_token instead of userinfo", () =>
    Effect.gen(function* () {
      const now = 1_700_000_000_000;
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      // getProfile validates against the real clock, so use a far-future exp.
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, {
          ...baseClaims(now),
          exp: 4_102_444_800,
        }),
      );
      const provider = OAuth.provider("idp", {
        clientId: "client-123",
        clientSecret: Redacted.make("s"),
        redirectUri: "https://app/cb",
        authorizationEndpoint: "https://idp/authorize",
        tokenEndpoint: "https://idp/token",
        jwksEndpoint: JWKS_URL,
        issuer: "https://idp",
        getUserInfoFromIdToken: true,
        scopes: ["openid", "email"],
      });

      const info = yield* Effect.promise(() =>
        withFetch(
          () => json(key.jwks),
          (calls) =>
            runPromiseHttp(
              provider.getProfile({ access_token: "at", token_type: "bearer", id_token: token }),
            ).then((result) => {
              // Only the JWKS was fetched — no userinfo call.
              expect(calls.every((call) => call.url === JWKS_URL)).toBe(true);
              return result;
            }),
        ),
      );
      expect(info).toMatchObject({ id: "user-1", email: "u@idp.com", name: "Ida" });
    }),
  );
});

// --- Generic OIDC discovery --------------------------------------------------

const discover = (doc: Schema.Json) =>
  withFetch(
    () => json(doc),
    () => runPromiseHttp(Effect.flip(discoverOAuthEndpoints("https://idp"))),
  );
const discoveryEndpoints = {
  authorization_endpoint: "https://idp/authorize",
  token_endpoint: "https://idp/token",
};

describe("discoverOAuthEndpoints", () => {
  it.effect("populates endpoints from an openid-configuration document", () =>
    Effect.gen(function* () {
      const doc = {
        issuer: "https://idp",
        authorization_endpoint: "https://idp/authorize",
        token_endpoint: "https://idp/token",
        userinfo_endpoint: "https://idp/userinfo",
        jwks_uri: "https://idp/jwks",
      };
      const endpoints = yield* Effect.promise(() =>
        withFetch(
          (url) => {
            expect(url).toBe("https://idp/.well-known/openid-configuration");
            return json(doc);
          },
          () => runPromiseHttp(discoverOAuthEndpoints("https://idp/")),
        ),
      );
      expect(endpoints).toEqual({
        issuer: "https://idp",
        authorizationEndpoint: "https://idp/authorize",
        tokenEndpoint: "https://idp/token",
        userInfoEndpoint: "https://idp/userinfo",
        jwksEndpoint: "https://idp/jwks",
      });

      // The discovered endpoints slot straight into a generic provider.
      const provider = OAuth.provider("generic", {
        ...endpoints,
        clientId: "c",
        clientSecret: Redacted.make("s"),
        redirectUri: "https://app/cb",
        scopes: ["openid"],
      });
      expect(provider.config.authorizationEndpoint).toBe("https://idp/authorize");
    }),
  );

  it.effect("refuses a document that names another issuer, or none", () =>
    Effect.gen(function* () {
      expect(
        (yield* Effect.promise(() => discover({ ...discoveryEndpoints, issuer: "https://evil" })))
          .message,
      ).toMatch(/another issuer/);
      expect((yield* Effect.promise(() => discover(discoveryEndpoints))).message).toMatch(
        /another issuer/,
      );
    }),
  );

  it.effect("refuses an endpoint that is not https", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        discover({
          ...discoveryEndpoints,
          issuer: "https://idp",
          jwks_uri: "http://idp/jwks",
        }),
      );
      expect(err.message).toMatch(/not https/);
    }),
  );

  it.effect("fails when the document lacks required endpoints", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        withFetch(
          () => json({ issuer: "https://idp" }),
          () => runPromiseHttp(Effect.flip(discoverOAuthEndpoints("https://idp"))),
        ),
      );
      expect(err.message).toMatch(/missing/i);
    }),
  );
});

// --- Apple client secret -----------------------------------------------------

describe("OAuth.appleClientSecret", () => {
  it.effect("produces a verifiable ES256 JWT with Apple's claims", () =>
    Effect.gen(function* () {
      const { publicKeyJwk, privateKeyPem } = testJwsKeyPair("ES256");
      const now = 1_700_000_000_000;
      const secret = yield* OAuth.appleClientSecret({
        teamId: "TEAM123",
        clientId: "com.example.app",
        keyId: "KEY123",
        privateKey: Redacted.make(privateKeyPem),
        now,
      });

      const [headerSeg, payloadSeg, signatureSeg] = yield* Schema.decodeUnknownEffect(
        Schema.Tuple([Schema.String, Schema.String, Schema.String]),
      )(secret.split("."));
      const header = decodeJson(Buffer.from(headerSeg, "base64url").toString("utf8"));
      const payload = yield* Schema.decodeEffect(
        Schema.fromJsonString(
          Schema.Struct({
            iss: Schema.String,
            sub: Schema.String,
            aud: Schema.String,
            iat: Schema.Finite,
            exp: Schema.Finite,
          }),
        ),
      )(Buffer.from(payloadSeg, "base64url").toString("utf8"));
      expect(header).toMatchObject({ alg: "ES256", kid: "KEY123" });
      expect(payload).toMatchObject({
        iss: "TEAM123",
        sub: "com.example.app",
        aud: "https://appleid.apple.com",
      });
      expect(payload.exp).toBeGreaterThan(payload.iat);

      const valid = testVerifyJws(
        "ES256",
        Buffer.from(`${headerSeg}.${payloadSeg}`),
        Buffer.from(signatureSeg, "base64url"),
        publicKeyJwk,
      );
      expect(valid).toBe(true);
    }),
  );
});

// --- Token encryption --------------------------------------------------------

const TEST_SECRET = "test-secret-for-aes-256-gcm-cipher";

/** The default cipher over `secret`, its methods bound to the platform's WebCrypto. */
const makeCipher = (secret: string) => PlatformCrypto.provide(Cipher.aes256GcmCipher(secret));

describe("Cipher.aes256GcmCipher", () => {
  it.effect("encrypts and decrypts round-trip", () =>
    Effect.gen(function* () {
      const cipher = yield* makeCipher(TEST_SECRET);
      const token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345";
      const encrypted = yield* cipher.encrypt(token);
      expect(encrypted).not.toBe(token);
      expect(yield* cipher.decrypt(encrypted)).toBe(token);
    }),
  );

  it.effect("produces a different ciphertext on each call (random IV)", () =>
    Effect.gen(function* () {
      const cipher = yield* makeCipher(TEST_SECRET);
      const e1 = yield* cipher.encrypt("same-plaintext");
      const e2 = yield* cipher.encrypt("same-plaintext");
      expect(e1).not.toBe(e2);
    }),
  );

  it.effect("fails loudly on tampered ciphertext (GCM auth-tag)", () =>
    Effect.gen(function* () {
      const cipher = yield* makeCipher(TEST_SECRET);
      const encrypted = yield* cipher.encrypt("hello");
      const buf = Buffer.from(encrypted, "base64url");
      const index = buf.length - 1;
      const last = buf[index];
      assert(last !== undefined);
      buf[index] = last ^ 0xff;
      const err = yield* Effect.flip(cipher.decrypt(buf.toString("base64url")));
      expect(err._tag).toBe("AuthError");
      expect(err.message).toMatch(/decrypt/i);
    }),
  );

  it.effect("fails on ciphertext that is too short", () =>
    Effect.gen(function* () {
      const cipher = yield* makeCipher(TEST_SECRET);
      const err = yield* Effect.flip(cipher.decrypt("dG9vc2hvcnQ"));
      expect(err._tag).toBe("AuthError");
    }),
  );
});

const makeAccountStore = () => {
  const stored = MutableHashMap.empty<string, OAuthAccount>();
  const layer = Layer.succeed(OAuthAccountStore, {
    create: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          stored,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return oAuthAccount;
      }),
    get: (path, id) => Effect.succeed(MutableHashMap.get(stored, `${path}:${id}`)),
    getByUserId: (uid) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(stored)).filter((value) => value.userId === uid),
      ),
    update: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          stored,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return Option.fromNullishOr(oAuthAccount);
      }),
    linkToUser: (uid, oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(stored, `${oAuthAccount.provider}:${oAuthAccount.providerId}`, {
          ...oAuthAccount,
          userId: uid,
        });
      }),
    deleteByUserId: () => Effect.void,
    unlinkFromUser: (uid, path) =>
      Effect.sync(() => {
        MutableHashMap.forEach(stored, (oAuthAccount, key) => {
          if (oAuthAccount.userId === uid && oAuthAccount.provider === path)
            MutableHashMap.remove(stored, key);
        });
      }),
    delete: (path, id) =>
      Effect.sync(() => {
        MutableHashMap.remove(stored, `${path}:${id}`);
      }),
  });
  return { stored, layer };
};

/** Open a stored token as the service would, under `encryption`. */
const openStored = (
  stored: string,
  row: string,
  encryption?: RootSecret.Encryption,
): Promise<string> =>
  Effect.runPromise(
    Effect.flatMap(RootSecret.sealerFor("oauth-tokens", encryption), (sealer) =>
      sealer.open(stored, row),
    ).pipe(Effect.provide(testCryptoLayer)),
  );

describe("OAuthService encryptTokens", () => {
  // SAFETY: OAuth.make resolves OAuthStateStore | OAuthAccountStore |
  // OAuthUserStore | IdentifierStore | UserStore | EmailPasswordStore |
  // SessionService at construction time. These tests only exercise
  // refreshAccessToken (which only touches OAuthAccountStore, via closure), so
  // the `undefined` others are never invoked.
  const unusedDepsLayer = Layer.mergeAll(
    Layer.mock(OAuthStateStore, {}),
    Layer.mock(OAuthUserStore, {}),
    Layer.mock(IdentifierStore, {}),
    Layer.mock(UserStore, {}),
    Layer.succeed(EmailPasswordStore)(memoryEmailPasswordStore()),
    Layer.mock(SessionService, {}),
    testCryptoLayer,
  );

  const githubProvider = OAuth.provider(
    "github",
    {
      clientId: "c",
      clientSecret: Redacted.make("s"),
      redirectUri: "https://app/cb",
      authorizationEndpoint: "https://github.com/login/oauth/authorize",
      tokenEndpoint: "https://github.com/login/oauth/access_token",
      userInfoEndpoint: "https://api.github.com/user",
      scopes: ["user:email"],
    },
    false,
  );
  const accessRow = "github\u0000gh-1\u0000access";

  it("reads tokens the override secret's legacy cipher wrote, and rewrites them sealed to their row", async () => {
    const { stored, layer: accountStoreLive } = makeAccountStore();
    const cipher = await Effect.runPromise(makeCipher(TEST_SECRET));

    const PLAIN_ACCESS = "plain-access-token";
    const PLAIN_REFRESH = "plain-refresh-token";
    const NEW_ACCESS = "new-access-token-after-refresh";

    // Pre-populate store with encrypted tokens (as the service would have stored them).
    const encAccess = await Effect.runPromise(cipher.encrypt(PLAIN_ACCESS));
    const encRefresh = await Effect.runPromise(cipher.encrypt(PLAIN_REFRESH));
    MutableHashMap.set(stored, "github:gh-1", {
      id: "acc-1",
      userId: "user-1",
      provider: "github",
      providerId: "gh-1",
      accessToken: encAccess,
      refreshToken: encRefresh,
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
    });

    const service = await runPromiseHttp(
      OAuth.make(
        { github: githubProvider },
        { encryptTokens: { secret: Redacted.make(TEST_SECRET) } },
      ).pipe(Effect.provide(Layer.mergeAll(accountStoreLive, unusedDepsLayer))),
    );

    let capturedRefreshToken = Option.none<string>();
    const tokenResp: OAuthTokenResponse = { access_token: NEW_ACCESS, token_type: "bearer" };

    const newAccessToken = await withFetch(
      (_url, init) => {
        const body = requestBodyText(init?.body);
        capturedRefreshToken = Option.fromNullishOr(new URLSearchParams(body).get("refresh_token"));
        return json(tokenResp);
      },
      () =>
        Effect.runPromise(
          service.refreshAccessToken("user-1", "github").pipe(Effect.provide(accountStoreLive)),
        ),
    );

    // HTTP call must use the decrypted refresh token.
    expect(capturedRefreshToken).toEqual(Option.some(PLAIN_REFRESH));
    // Returned access token must be plaintext.
    expect(newAccessToken).toBe(NEW_ACCESS);
    // The new token is sealed in the current format, which the legacy cipher cannot open.
    const updated = Option.getOrUndefined(MutableHashMap.get(stored, "github:gh-1"));
    assert(updated !== undefined, "the account is stored");
    expect(updated.accessToken.startsWith(Cipher.SEALED_PREFIX)).toBe(true);
    expect(await Effect.runPromise(Effect.isFailure(cipher.decrypt(updated.accessToken)))).toBe(
      true,
    );
    const encryption = { secret: Redacted.make(TEST_SECRET) };
    expect(await openStored(updated.accessToken, accessRow, encryption)).toBe(NEW_ACCESS);
    // The root secret's key is not the override's.
    await expect(openStored(updated.accessToken, accessRow)).rejects.toThrow(/Decryption failed/);
  });

  it("by default reads plaintext rows and seals new tokens under the root secret, bound to their row", async () => {
    const { stored, layer: accountStoreLive } = makeAccountStore();

    const PLAIN_ACCESS = "plain-access-token";
    const PLAIN_REFRESH = "plain-refresh-token";
    const NEW_ACCESS = "new-access-token-after-refresh";

    MutableHashMap.set(stored, "github:gh-1", {
      id: "acc-1",
      userId: "user-1",
      provider: "github",
      providerId: "gh-1",
      accessToken: PLAIN_ACCESS,
      refreshToken: PLAIN_REFRESH,
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
    });

    const service = await runPromiseHttp(
      OAuth.make({ github: githubProvider }).pipe(
        Effect.provide(Layer.mergeAll(accountStoreLive, unusedDepsLayer)),
      ),
    );
    const tokenResp: OAuthTokenResponse = { access_token: NEW_ACCESS, token_type: "bearer" };

    const newAccessToken = await withFetch(
      () => json(tokenResp),
      () =>
        Effect.runPromise(
          service.refreshAccessToken("user-1", "github").pipe(Effect.provide(accountStoreLive)),
        ),
    );

    expect(newAccessToken).toBe(NEW_ACCESS);
    const updated = Option.getOrUndefined(MutableHashMap.get(stored, "github:gh-1"));
    assert(updated !== undefined, "the account is stored");
    expect(updated.accessToken.startsWith(Cipher.SEALED_PREFIX)).toBe(true);
    expect(await openStored(updated.accessToken, accessRow)).toBe(NEW_ACCESS);
    // A ciphertext moved to another account or field does not open.
    await expect(openStored(updated.accessToken, "github\u0000gh-2\u0000access")).rejects.toThrow(
      /Decryption failed/,
    );
    await expect(openStored(updated.accessToken, "github\u0000gh-1\u0000refresh")).rejects.toThrow(
      /Decryption failed/,
    );
  });

  it("clears the replaced token's expiresAt when the refresh response states no lifetime", async () => {
    const { stored, layer: accountStoreLive } = makeAccountStore();
    const past = DateTime.makeUnsafe("2020-01-01T00:00:00Z");
    MutableHashMap.set(stored, "github:gh-1", {
      id: "acc-1",
      userId: "user-1",
      provider: "github",
      providerId: "gh-1",
      accessToken: "old-access",
      refreshToken: "old-refresh",
      expiresAt: past,
      createdAt: past,
      updatedAt: past,
    });
    const service = await runPromiseHttp(
      OAuth.make({ github: githubProvider }).pipe(
        Effect.provide(Layer.mergeAll(accountStoreLive, unusedDepsLayer)),
      ),
    );
    const refresh = (tokens: OAuthTokenResponse) =>
      withFetch(
        () => json(tokens),
        () =>
          Effect.runPromise(
            service.refreshAccessToken("user-1", "github").pipe(Effect.provide(accountStoreLive)),
          ),
      ).then(() => Option.getOrUndefined(MutableHashMap.get(stored, "github:gh-1")));

    const unknown = await refresh({ access_token: "a1", token_type: "bearer" });
    expect(unknown?.expiresAt).toBeUndefined();
    expect(unknown?.refreshToken).toBeDefined();

    const known = await refresh({ access_token: "a2", token_type: "bearer", expires_in: 3600 });
    assert(known?.expiresAt !== undefined, "a stated lifetime is stored");
    expect(DateTime.isGreaterThan(known.expiresAt, past)).toBe(true);
  });
  it("accepts a custom TokenCipher via { cipher }", async () => {
    const { stored, layer: accountStoreLive } = makeAccountStore();
    const customCipher = await Effect.runPromise(makeCipher(TEST_SECRET));

    const PLAIN_REFRESH = "custom-cipher-refresh-token";
    const NEW_ACCESS = "new-access-from-custom-cipher";

    const encRefresh = await Effect.runPromise(customCipher.encrypt(PLAIN_REFRESH));
    MutableHashMap.set(stored, "github:gh-2", {
      id: "acc-2",
      userId: "user-2",
      provider: "github",
      providerId: "gh-2",
      accessToken: await Effect.runPromise(customCipher.encrypt("old-access")),
      refreshToken: encRefresh,
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
    });

    const service = await runPromiseHttp(
      OAuth.make({ github: githubProvider }, { encryptTokens: { cipher: customCipher } }).pipe(
        Effect.provide(Layer.mergeAll(accountStoreLive, unusedDepsLayer)),
      ),
    );

    let capturedRefreshToken = Option.none<string>();
    const tokenResp: OAuthTokenResponse = { access_token: NEW_ACCESS, token_type: "bearer" };

    await withFetch(
      (_url, init) => {
        const body = requestBodyText(init?.body);
        capturedRefreshToken = Option.fromNullishOr(new URLSearchParams(body).get("refresh_token"));
        return json(tokenResp);
      },
      () =>
        Effect.runPromise(
          service.refreshAccessToken("user-2", "github").pipe(Effect.provide(accountStoreLive)),
        ),
    );

    expect(capturedRefreshToken).toEqual(Option.some(PLAIN_REFRESH));
  });
});

const baseAccount = (overrides?: Partial<OAuthAccount>): OAuthAccount => ({
  id: "acc-1",
  userId: "user-1",
  provider: "github",
  providerId: "gh-1",
  accessToken: "at",
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  ...overrides,
});

const makeLinkedAccountLayer = (accounts: OAuthAccount[], hasPassword?: boolean) => {
  const stored = MutableHashMap.fromIterable<string, OAuthAccount>(
    accounts.map((account) => [`${account.provider}:${account.providerId}`, account]),
  );
  return Layer.succeed(OAuthAccountStore, {
    create: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          stored,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return oAuthAccount;
      }),
    get: (path, id) => Effect.succeed(MutableHashMap.get(stored, `${path}:${id}`)),
    getByUserId: (uid) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(stored)).filter((value) => value.userId === uid),
      ),
    update: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          stored,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return Option.fromNullishOr(oAuthAccount);
      }),
    linkToUser: (uid, oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(stored, `${oAuthAccount.provider}:${oAuthAccount.providerId}`, {
          ...oAuthAccount,
          userId: uid,
        });
      }),
    deleteByUserId: () => Effect.void,
    unlinkFromUser: (uid, path) =>
      Effect.sync(() => {
        MutableHashMap.forEach(stored, (oAuthAccount, key) => {
          if (oAuthAccount.userId === uid && oAuthAccount.provider === path)
            MutableHashMap.remove(stored, key);
        });
      }),
    delete: (path, id) =>
      Effect.sync(() => {
        MutableHashMap.remove(stored, `${path}:${id}`);
      }),
    ...(hasPassword !== undefined && { hasPassword: () => Effect.succeed(hasPassword) }),
  });
};

// ---------------------------------------------------------------------------
// unlinkAccount — last-credential lockout guard
// ---------------------------------------------------------------------------

describe("OAuthService unlinkAccount guard", () => {
  const githubProvider = OAuth.provider(
    "github",
    {
      clientId: "c",
      clientSecret: Redacted.make("s"),
      redirectUri: "https://app/cb",
      authorizationEndpoint: "https://github.com/login/oauth/authorize",
      tokenEndpoint: "https://github.com/login/oauth/access_token",
      userInfoEndpoint: "https://api.github.com/user",
      scopes: ["user:email"],
    },
    false,
  );

  // SAFETY: unlinkAccount only touches OAuthAccountStore (resolved in `make`'s
  // closure); the `undefined` construction-time deps are never invoked here.
  const unusedDeps = Layer.mergeAll(
    Layer.mock(OAuthStateStore, {}),
    Layer.mock(OAuthUserStore, {}),
    Layer.mock(IdentifierStore, {}),
    Layer.mock(UserStore, {}),
    Layer.succeed(EmailPasswordStore)(memoryEmailPasswordStore()),
    Layer.mock(SessionService, {}),
    testCryptoLayer,
  );

  const buildService = (accountLayer: Layer.Layer<OAuthAccountStore>) =>
    runPromiseHttp(
      OAuth.make({ github: githubProvider }).pipe(
        Effect.provide(Layer.mergeAll(accountLayer, unusedDeps)),
      ),
    );

  it.effect(
    "fails with OAuthLastCredentialError when the account is the only credential (no password)",
    () =>
      Effect.gen(function* () {
        const service = yield* Effect.promise(() =>
          buildService(makeLinkedAccountLayer([baseAccount()], false)),
        );

        const err = yield* Effect.flip(service.unlinkAccount("user-1", "github"));

        expect(err).toBeInstanceOf(OAuthLastCredentialError);
      }),
  );

  it("succeeds when the user has another linked OAuth account", async () => {
    const service = await buildService(
      makeLinkedAccountLayer(
        [baseAccount(), baseAccount({ id: "acc-2", provider: "google", providerId: "gl-1" })],
        false,
      ),
    );

    await expect(
      Effect.runPromise(service.unlinkAccount("user-1", "github")),
    ).resolves.toBeUndefined();
  });

  it("succeeds when the user has a password (hasPassword returns true)", async () => {
    const service = await buildService(makeLinkedAccountLayer([baseAccount()], true));

    await expect(
      Effect.runPromise(service.unlinkAccount("user-1", "github")),
    ).resolves.toBeUndefined();
  });

  it("fails open: permits unlinking the last account when hasPassword is not implemented", async () => {
    const service = await buildService(makeLinkedAccountLayer([baseAccount()]));

    await expect(
      Effect.runPromise(service.unlinkAccount("user-1", "github")),
    ).resolves.toBeUndefined();
  });

  it("succeeds with allowUnlinkingAll: true even when the account is the only credential", async () => {
    const service = await buildService(makeLinkedAccountLayer([baseAccount()], false));

    await expect(
      Effect.runPromise(service.unlinkAccount("user-1", "github", { allowUnlinkingAll: true })),
    ).resolves.toBeUndefined();
  });

  it.effect("fails with OAuthAccountNotFoundError when the provider is not linked", () =>
    Effect.gen(function* () {
      const service = yield* Effect.promise(() => buildService(makeLinkedAccountLayer([])));

      const err = yield* Effect.flip(service.unlinkAccount("user-1", "github"));

      expect(err._tag).toBe("OAuthAccountNotFoundError");
    }),
  );
});

// ---------------------------------------------------------------------------
// linkAccount / signInWithCallback — linking controls (allowDifferentEmails,
// trustedProviders, updateUserInfoOnLink)
// ---------------------------------------------------------------------------

/** An OAuth sign-in refused over a claimed email: a conflict on the address, nothing linked, minted or revoked, the password and the address as they were. */
const refusedClaim = (localVerified: boolean) => ({
  failure: expect.objectContaining({ _tag: "EmailInUseError", email: "user@example.com" }),
  accounts: 0,
  minted: [],
  journal: [],
  password: "squatter-hash",
  address: { userId: "user-existing", verified: localVerified },
});

const makeTestProvider = (name: string) =>
  OAuth.provider(
    name,
    {
      clientId: "c",
      clientSecret: Redacted.make("s"),
      redirectUri: "https://app/cb",
      authorizationEndpoint: `https://${name}.example/authorize`,
      tokenEndpoint: `https://${name}.example/token`,
      userInfoEndpoint: `https://${name}.example/userinfo`,
      scopes: ["profile"],
    },
    false,
  );

const makeState = (
  provider: string,
  stateValue = "state-123",
  linkUserId?: string,
): OAuthState => ({
  state: stateValue,
  provider,
  ...(linkUserId !== undefined && { linkUserId }),
  expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
  createdAt: DateTime.nowUnsafe(),
});

/** A store answering each of `states` on every consume (not single-use). */
const makeStateLayer = (...states: ReadonlyArray<OAuthState>) =>
  Layer.succeed(OAuthStateStore, {
    create: (oAuthState) => Effect.succeed(oAuthState),
    consume: (key) =>
      Effect.succeed(Array.findFirst(states, (state) => key === stateKey(state.state))),
  });

const makeAccountLayer = (
  existing?: OAuthAccount,
  stored = MutableHashMap.fromIterable<string, OAuthAccount>(
    existing ? [[`${existing.provider}:${existing.providerId}`, existing]] : [],
  ),
) => {
  return Layer.succeed(OAuthAccountStore, {
    create: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          stored,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return oAuthAccount;
      }),
    get: (path, id) => Effect.succeed(MutableHashMap.get(stored, `${path}:${id}`)),
    getByUserId: (uid) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(stored)).filter((value) => value.userId === uid),
      ),
    update: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          stored,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return Option.fromNullishOr(oAuthAccount);
      }),
    linkToUser: (uid, oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(stored, `${oAuthAccount.provider}:${oAuthAccount.providerId}`, {
          ...oAuthAccount,
          userId: uid,
        });
      }),
    deleteByUserId: () => Effect.void,
    unlinkFromUser: () => Effect.void,
    delete: (path, id) =>
      Effect.sync(() => {
        MutableHashMap.remove(stored, `${path}:${id}`);
      }),
  });
};

const makeUser = (overrides?: Partial<Types.User>): Types.User => ({
  id: "u1",
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  attributes: {},
  ...overrides,
});

/**
 * Identifier fixture: a memory store optionally pre-seeded with email
 * identifiers (the identifier-model equivalent of the old
 * `user.email`/`emailVerified` seeding).
 */
const makeIdentifiers = (
  ...seeds: ReadonlyArray<{ userId: string; email: string; verified?: boolean }>
) => {
  const records = MutableHashMap.empty<string, Identifier>();
  Array.forEach(seeds, (seed) => {
    const identifier = makeIdentifier({
      userId: seed.userId,
      type: "email",
      value: seed.email,
      verified: seed.verified ?? true,
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(records, identifier.id, identifier);
  });
  const store = memoryIdentifierStore(records);
  return { records, store, layer: Layer.succeed(IdentifierStore)(store) };
};

/** Core user-by-id store used by signInWithCallback's auto-link resolution. */
const makeCoreUserLayer = (...users: ReadonlyArray<Types.User>) =>
  Layer.succeed(UserStore, {
    get: (id) => Effect.succeed(Array.findFirst(users, (user) => user.id === id)),
  });

const mockUserInfo = (
  overrides?: Partial<{
    email: string;
    name: string;
    picture: string;
    id: string;
    email_verified: boolean;
  }>,
) => ({
  id: "provider-uid-1",
  email: "user@example.com",
  name: "Test User",
  picture: "https://img/user.jpg",
  email_verified: true,
  ...overrides,
});

const makeUserLayer = (
  user: Types.User,
  onUpdate?: (id: string, u: { name?: string; image?: string }) => void,
) =>
  Layer.succeed(OAuthUserStore, {
    getUser: (id) =>
      id === user.id ? Effect.succeed(user) : Effect.fail(new AuthError({ message: "not found" })),
    createUser: ({ attributes, ...input }) =>
      Effect.succeed({
        user: makeUser({ ...input, ...(attributes !== undefined && { attributes }) }),
        created: true,
      }),
    ...(onUpdate && {
      updateUser: (id: string, input: { name?: string; image?: string }) => {
        onUpdate(id, input);
        return Effect.succeed({ ...user, ...input });
      },
    }),
  });

/**
 * A `SessionService` stub. `minted` collects the user ids sessions were
 * created for; `journal` records both mints and revocations, in order.
 */
const makeSessionLayer = (
  userId: string,
  minted: Array<string> = [],
  journal: Array<string> = [],
) => {
  const session: Types.Session = {
    id: "sess-test",
    userId,
    expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 3600_000 }),
    createdAt: DateTime.nowUnsafe(),
    lastActivityAt: DateTime.nowUnsafe(),
    attributes: {},
  };
  const user: Types.User = makeUser({ id: userId });
  return Layer.succeed(SessionService, {
    createSession: (id) =>
      Effect.sync(() => {
        minted.push(id);
        journal.push(`mint:${id}`);
        return { session, token: "token-test" };
      }),
    validateSession: () => Effect.succeed({ session, user }),
    invalidateSession: () => Effect.void,
    invalidateUserSessions: (id) => Effect.sync(() => void journal.push(`revoke:${id}`)),
    listSessions: () => Effect.succeed([]),
    revokeSessionById: () => Effect.succeed(false),
    revokeOtherSessions: () => Effect.void,
    setSessionAttributes: () => Effect.succeed(session),
  });
};

describe("OAuthService linking controls", () => {
  // SAFETY: linkAccount never touches SessionService, so the `undefined` stub is
  // never invoked by the tests that use it.
  const noSession = Layer.mock(SessionService, {});

  /** A password store holding no passwords, for the tests that never prove an address. */
  const noPasswordsLayer = Layer.succeed(EmailPasswordStore)(memoryEmailPasswordStore());

  const mockTokenResponse = { access_token: "at-new", token_type: "bearer" };

  const withProviderFetch = <A>(
    userInfo: ReturnType<typeof mockUserInfo>,
    thunk: () => Promise<A>,
  ) =>
    withFetch((url) => (url.includes("/token") ? json(mockTokenResponse) : json(userInfo)), thunk);

  it("allowDifferentEmails: false (default) rejects linking when emails differ", async () => {
    const user = makeUser();
    const identifiers = makeIdentifiers({ userId: user.id, email: "other@example.com" });
    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "state-123", "u1")),
            makeAccountLayer(),
            makeUserLayer(user),
            identifiers.layer,
            makeCoreUserLayer(user),
            noSession,
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    const err = await withProviderFetch(mockUserInfo({ email: "user@example.com" }), () =>
      Effect.runPromise(Effect.flip(service.linkAccount("u1", "github", "code-abc", "state-123"))),
    );

    expect(err).toBeInstanceOf(OAuthEmailMismatchError);
  });

  it("allowDifferentEmails: true allows linking when emails differ", async () => {
    const user = makeUser();
    const identifiers = makeIdentifiers({ userId: user.id, email: "other@example.com" });
    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }, { allowDifferentEmails: true }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "state-123", "u1")),
            makeAccountLayer(),
            makeUserLayer(user),
            identifiers.layer,
            makeCoreUserLayer(user),
            noSession,
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    const account = await withProviderFetch(mockUserInfo({ email: "user@example.com" }), () =>
      Effect.runPromise(service.linkAccount("u1", "github", "code-abc", "state-123")),
    );

    expect(account.userId).toBe("u1");
  });

  const noEmail = (providerId: string) => (url: string) =>
    url.includes("/token") ? json(mockTokenResponse) : json({ id: providerId, name: "Snoo" });

  it("a provider without email is link-only: it links, then signs that user in, but never signs up", async () => {
    const user = makeUser();
    const identifiers = makeIdentifiers({ userId: user.id, email: "user@example.com" });
    const stored = MutableHashMap.empty<string, OAuthAccount>();
    const minted: Array<string> = [];
    const layer = Layer.mergeAll(
      makeStateLayer(makeState("reddit"), makeState("reddit", "link-state", "u1")),
      makeAccountLayer(undefined, stored),
      makeUserLayer(user),
      identifiers.layer,
      makeCoreUserLayer(user),
      makeSessionLayer(user.id, minted),
      noPasswordsLayer,
      testCryptoLayer,
    );
    const service = await runPromiseHttp(
      OAuth.make({ reddit: makeTestProvider("reddit") }).pipe(Effect.provide(layer)),
    );

    const strangerError = await withFetch(noEmail("someone-else"), () =>
      Effect.runPromise(Effect.flip(service.signInWithCallback("state-123", "code"))),
    );
    expect(strangerError).toBeInstanceOf(OAuthMissingEmailError);
    expect(minted).toEqual([]);

    const linked = await withFetch(noEmail("snoo-1"), () =>
      Effect.runPromise(service.linkAccount(user.id, "reddit", "code", "link-state")),
    );
    expect(linked.userId).toBe(user.id);

    const signedIn = await withFetch(noEmail("snoo-1"), () =>
      Effect.runPromise(service.signInWithCallback("state-123", "code")),
    );
    expect(signedIn.user.id).toBe(user.id);
    expect(signedIn.isNewUser).toBe(false);
  });

  it("allowDifferentEmails: false succeeds when emails match", async () => {
    const user = makeUser();
    const identifiers = makeIdentifiers({ userId: user.id, email: "user@example.com" });
    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "state-123", "u1")),
            makeAccountLayer(),
            makeUserLayer(user),
            identifiers.layer,
            makeCoreUserLayer(user),
            noSession,
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    const account = await withProviderFetch(mockUserInfo({ email: "user@example.com" }), () =>
      Effect.runPromise(service.linkAccount("u1", "github", "code-abc", "state-123")),
    );

    expect(account.provider).toBe("github");
  });

  /**
   * Run `signInWithCallback` for a provider identity that is new, against one
   * existing user holding `user@example.com` (verified or not) with a
   * password, and report what the flow wrote: the accounts it created, the
   * sessions it minted and revoked (in order), the password left on the
   * account and the address afterwards.
   */
  const signInOverClaimedEmail = async (
    options: OAuth.OAuthServiceOptions,
    claim: { readonly localVerified: boolean; readonly providerVerified: boolean },
  ) => {
    const existingUser = makeUser({ id: "user-existing" });
    const identifiers = makeIdentifiers({
      userId: existingUser.id,
      email: "user@example.com",
      verified: claim.localVerified,
    });
    const accounts = MutableHashMap.empty<string, OAuthAccount>();
    const minted: Array<string> = [];
    const journal: Array<string> = [];
    const table = memoryUserTable();
    MutableHashMap.set(table.passwordHashes, existingUser.id, "squatter-hash");
    const passwords = memoryEmailPasswordStore(table);
    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }, options).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "claimed-state")),
            makeAccountLayer(undefined, accounts),
            makeUserLayer(existingUser),
            identifiers.layer,
            makeCoreUserLayer(existingUser),
            makeSessionLayer(existingUser.id, minted, journal),
            Layer.succeed(EmailPasswordStore)(passwords),
            testCryptoLayer,
          ),
        ),
      ),
    );
    const result = await withProviderFetch(
      mockUserInfo({
        email: "user@example.com",
        id: "gh-claimed",
        email_verified: claim.providerVerified,
      }),
      () =>
        Effect.runPromise(
          Effect.result(service.signInWithCallback("claimed-state", "code-claimed")),
        ),
    );
    const address = await Effect.runPromise(
      identifiers.store.getByValue("email", "user@example.com"),
    );
    const password = await Effect.runPromise(passwords.getPasswordHash(existingUser.id));
    return {
      result,
      existingUser,
      accounts: MutableHashMap.size(accounts),
      minted,
      journal,
      password,
      address,
    };
  };
  type ClaimedEmailOutcome = Awaited<ReturnType<typeof signInOverClaimedEmail>>;

  /** What a sign-in left behind: the error it failed with and the writes it made. */
  const aftermath = ({
    result,
    accounts,
    minted,
    journal,
    password,
    address,
  }: ClaimedEmailOutcome) => ({
    failure: Result.isFailure(result) ? result.failure : null,
    accounts,
    minted,
    journal,
    password: Option.getOrNull(password),
    address: Option.getOrNull(
      Option.map(address, ({ userId, verified }) => ({ userId, verified })),
    ),
  });

  /** A first-proof takeover: the squatter's password and sessions cleared, then the link and the prover's session. */
  const provenClaim = {
    failure: null,
    accounts: 1,
    minted: ["user-existing"],
    journal: ["revoke:user-existing", "mint:user-existing"],
    password: null,
    address: { userId: "user-existing", verified: true },
  };

  it.effect(
    "auto-links a provider-verified email to a verified local address by default, keeping its password and sessions",
    () =>
      Effect.gen(function* () {
        const outcome = yield* Effect.promise(() =>
          signInOverClaimedEmail({}, { localVerified: true, providerVerified: true }),
        );

        assert(Result.isSuccess(outcome.result));
        expect(outcome.result.success.isNewUser).toBe(false);
        expect(outcome.result.success.user.id).toBe(outcome.existingUser.id);
        expect(outcome.result.success.token).toBe("token-test");
        expect(aftermath(outcome)).toEqual({
          ...provenClaim,
          journal: ["mint:user-existing"],
          password: "squatter-hash",
        });
      }),
  );

  it.effect(
    "a provider-verified email proves an unverified local address: the squatter's password and sessions are cleared before the link",
    () =>
      Effect.gen(function* () {
        // The squatter signed up with the victim's address and a password; the
        // victim's provider verified it. That is the address's first proof: the
        // victim lands in the account, and the squatter keeps nothing.
        const outcome = yield* Effect.promise(() =>
          signInOverClaimedEmail({}, { localVerified: false, providerVerified: true }),
        );

        assert(Result.isSuccess(outcome.result));
        expect(outcome.result.success.isNewUser).toBe(false);
        expect(outcome.result.success.user.id).toBe(outcome.existingUser.id);
        expect(aftermath(outcome)).toEqual(provenClaim);
      }),
  );

  it.effect(
    "trustedProviders: refuses to link an unverified provider email to a verified local address",
    () =>
      Effect.gen(function* () {
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail(
                { trustedProviders: ["github"] },
                { localVerified: true, providerVerified: false },
              ),
            ),
          ),
        ).toEqual(refusedClaim(true));
      }),
  );

  it.effect(
    "trustedProviders: an unverified provider email never takes over an unverified local address",
    () =>
      Effect.gen(function* () {
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail(
                { trustedProviders: ["github"] },
                { localVerified: false, providerVerified: false },
              ),
            ),
          ),
        ).toEqual(refusedClaim(false));
      }),
  );

  it.effect(
    "an unverified provider email never takes over an unverified local address by default",
    () =>
      Effect.gen(function* () {
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail({}, { localVerified: false, providerVerified: false }),
            ),
          ),
        ).toEqual(refusedClaim(false));
      }),
  );

  it.effect(
    "trustedProviders: a trusted provider proves an unverified local address with auto-link off",
    () =>
      Effect.gen(function* () {
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail(
                { autoLinkByVerifiedEmail: false, trustedProviders: ["github"] },
                { localVerified: false, providerVerified: true },
              ),
            ),
          ),
        ).toEqual(provenClaim);
      }),
  );

  it.effect(
    "trustedProviders: a trusted provider auto-links a verified match with auto-link off",
    () =>
      Effect.gen(function* () {
        const outcome = yield* Effect.promise(() =>
          signInOverClaimedEmail(
            { autoLinkByVerifiedEmail: false, trustedProviders: ["github"] },
            { localVerified: true, providerVerified: true },
          ),
        );

        assert(Result.isSuccess(outcome.result));
        expect(outcome.result.success.user.id).toBe(outcome.existingUser.id);
        expect(outcome.accounts).toBe(1);
      }),
  );

  it.effect(
    "autoLinkByVerifiedEmail: false refuses a verified match from an untrusted provider with a conflict",
    () =>
      Effect.gen(function* () {
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail(
                { autoLinkByVerifiedEmail: false },
                { localVerified: true, providerVerified: true },
              ),
            ),
          ),
        ).toEqual(refusedClaim(true));
      }),
  );

  it.effect(
    "autoLinkByVerifiedEmail: false never takes over an unverified local address for an untrusted provider",
    () =>
      Effect.gen(function* () {
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail(
                { autoLinkByVerifiedEmail: false },
                { localVerified: false, providerVerified: true },
              ),
            ),
          ),
        ).toEqual(refusedClaim(false));
      }),
  );

  it.effect(
    "trustedProviders: untrusted provider refuses a claimed email without email_verified",
    () =>
      Effect.gen(function* () {
        // Without email_verified the flow must not auto-link, and it must not
        // double-claim the email either.
        expect(
          aftermath(
            yield* Effect.promise(() =>
              signInOverClaimedEmail(
                { trustedProviders: [] },
                { localVerified: true, providerVerified: false },
              ),
            ),
          ),
        ).toEqual(refusedClaim(true));
      }),
  );
  it("trustedProviders: unclaimed unverified email creates a new user with an unverified identifier", async () => {
    const newUser = makeUser({ id: "new-user-id" });
    const identifiers = makeIdentifiers();
    const createdWith: Array<OAuthCreateUserInput["identifier"]> = [];

    const userLayer = Layer.succeed(OAuthUserStore, {
      getUser: () => Effect.succeed(newUser),
      createUser: (input) => {
        createdWith.push(input.identifier);
        return Effect.succeed({ user: newUser, created: true });
      },
    });

    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }, { trustedProviders: [] }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "fresh-state")),
            makeAccountLayer(),
            userLayer,
            identifiers.layer,
            makeCoreUserLayer(newUser),
            makeSessionLayer(newUser.id),
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    const result = await withProviderFetch(
      mockUserInfo({ email: "user@example.com", id: "gh-fresh", email_verified: false }),
      () => Effect.runPromise(service.signInWithCallback("fresh-state", "code-fresh")),
    );

    expect(result.isNewUser).toBe(true);
    const claimed = await Effect.runPromise(
      identifiers.store.getByValue("email", "user@example.com"),
    );
    expect(Option.getOrUndefined(claimed)?.userId).toBe(newUser.id);
    expect(Option.getOrUndefined(claimed)?.verified).toBe(false);
    // The store was handed the address to create the user with.
    expect(createdWith).toEqual([{ type: "email", value: "user@example.com", verified: false }]);
  });

  it.effect(
    "answers a second-factor challenge, and no session, for a linked user the gate requires one of",
    () =>
      Effect.gen(function* () {
        const user = makeUser({ id: "enrolled-user" });
        const now = yield* DateTime.now;
        const minted: Array<string> = [];
        const challenged: Array<string> = [];
        const signIn = (gate: Layer.Layer<SecondFactorGate>) =>
          Effect.gen(function* () {
            const service = yield* OAuth.make({ github: makeTestProvider("github") });
            return yield* service.signInWithCallback("linked-state", "code-linked");
          }).pipe(
            Effect.provide(
              Layer.mergeAll(
                makeStateLayer(makeState("github", "linked-state")),
                makeAccountLayer({
                  id: "acc-enrolled",
                  userId: user.id,
                  provider: "github",
                  providerId: "gh-enrolled",
                  accessToken: "at-old",
                  createdAt: now,
                  updatedAt: now,
                }),
                Layer.succeed(OAuthUserStore, {
                  getUser: () => Effect.succeed(user),
                  createUser: () => Effect.die("no user is created"),
                }),
                makeIdentifiers({ userId: user.id, email: "enrolled@example.com", verified: true })
                  .layer,
                makeCoreUserLayer(user),
                makeSessionLayer(user.id, minted),
                noPasswordsLayer,
                testCryptoLayer,
                gate,
              ),
            ),
          );
        const userInfo = mockUserInfo({ email: "enrolled@example.com", id: "gh-enrolled" });

        const gated = yield* Effect.promise(() =>
          withProviderFetch(userInfo, () => runPromiseHttp(signIn(enrolledGate(challenged)))),
        );
        expect(gated.secondFactor).toEqual(testChallenge);
        expect(gated.session).toBeUndefined();
        expect(challenged).toEqual([user.id]);
        expect(minted).toEqual([]);

        const exempt = yield* Effect.promise(() =>
          withProviderFetch(userInfo, () =>
            runPromiseHttp(
              signIn(Layer.merge(enrolledGate(challenged), exemptFromSecondFactor("oauth"))),
            ),
          ),
        );
        expect(exempt.secondFactor).toBeUndefined();
        expect(exempt.token).toBe("token-test");
        expect(minted).toEqual([user.id]);
      }),
  );

  it("an unclaimed email the provider verified creates a new user with a verified identifier", async () => {
    const newUser = makeUser({ id: "new-user-id" });
    const identifiers = makeIdentifiers();
    const createdWith: Array<OAuthCreateUserInput["identifier"]> = [];

    const userLayer = Layer.succeed(OAuthUserStore, {
      getUser: () => Effect.succeed(newUser),
      createUser: (input) => {
        createdWith.push(input.identifier);
        return Effect.succeed({ user: newUser, created: true });
      },
    });

    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "verified-state")),
            makeAccountLayer(),
            userLayer,
            identifiers.layer,
            makeCoreUserLayer(newUser),
            makeSessionLayer(newUser.id),
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    const result = await withProviderFetch(
      mockUserInfo({ email: "user@example.com", id: "gh-verified", email_verified: true }),
      () => Effect.runPromise(service.signInWithCallback("verified-state", "code-verified")),
    );

    expect(result.isNewUser).toBe(true);
    const claimed = await Effect.runPromise(
      identifiers.store.getByValue("email", "user@example.com"),
    );
    expect(Option.getOrUndefined(claimed)?.userId).toBe(newUser.id);
    expect(Option.getOrUndefined(claimed)?.verified).toBe(true);
    expect(Option.getOrUndefined(claimed)?.verifiedAt).toSatisfy(DateTime.isDateTime);
    expect(createdWith).toEqual([
      {
        type: "email",
        value: "user@example.com",
        verified: true,
        verifiedAt: expect.objectContaining({ _tag: "Utc" }),
      },
    ]);
  });

  it("refuses when the store's writer returns the existing owner, and links nothing to the owner", async () => {
    const owner = makeUser({ id: "owner-id" });
    const identifiers = makeIdentifiers();
    const accounts = MutableHashMap.empty<string, OAuthAccount>();
    const accountLayer = Layer.succeed(OAuthAccountStore, {
      create: (oAuthAccount) =>
        Effect.sync(
          () => (MutableHashMap.set(accounts, oAuthAccount.id, oAuthAccount), oAuthAccount),
        ),
      get: () => Effect.succeedNone,
      getByUserId: (uid) =>
        Effect.succeed(
          Array.fromIterable(MutableHashMap.values(accounts)).filter(
            (value) => value.userId === uid,
          ),
        ),
      update: (oAuthAccount) =>
        Effect.sync(() =>
          Option.fromNullishOr(
            (MutableHashMap.set(accounts, oAuthAccount.id, oAuthAccount), oAuthAccount),
          ),
        ),
      linkToUser: (uid, oAuthAccount) =>
        Effect.sync(
          () =>
            void MutableHashMap.set(accounts, oAuthAccount.id, { ...oAuthAccount, userId: uid }),
        ),
      deleteByUserId: () => Effect.void,
      unlinkFromUser: () => Effect.void,
      delete: () => Effect.void,
    });
    // A writer that finds or creates on the address. The owner's row, holding
    // the address unverified, lands between the flow's lookup and its insert,
    // so the writer returns the owner and reports that it inserted nothing.
    const userLayer = Layer.succeed(OAuthUserStore, {
      getUser: () => Effect.succeed(owner),
      createUser: () =>
        Effect.sync(() => {
          const held = makeIdentifier({
            userId: owner.id,
            type: "email",
            value: "owner@example.com",
            verified: false,
            now: DateTime.nowUnsafe(),
          });
          MutableHashMap.set(identifiers.records, held.id, held);
          return { user: owner, created: false };
        }),
    });

    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "owner-state")),
            accountLayer,
            userLayer,
            identifiers.layer,
            makeCoreUserLayer(owner),
            makeSessionLayer(owner.id),
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    const err = await withProviderFetch(
      mockUserInfo({ email: "owner@example.com", id: "gh-attacker", email_verified: true }),
      () => Effect.runPromise(Effect.flip(service.signInWithCallback("owner-state", "code-owner"))),
    );

    assert.instanceOf(err, EmailInUseError);
    expect(err.message).toMatch(/already associated/i);
    // No account linked to the owner, and the owner's address is still unverified.
    expect(MutableHashMap.size(accounts)).toBe(0);
    const held = await Effect.runPromise(
      identifiers.store.getByValue("email", "owner@example.com"),
    );
    expect(Option.getOrUndefined(held)).toMatchObject({ userId: owner.id, verified: false });
  });

  it("updateUserInfoOnLink: false (default) does not update the user profile", async () => {
    let updateCalled = false;
    const user = makeUser();
    const service = await runPromiseHttp(
      OAuth.make({ github: makeTestProvider("github") }, { allowDifferentEmails: true }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "state-123", "u1")),
            makeAccountLayer(),
            makeUserLayer(user, () => {
              updateCalled = true;
            }),
            makeIdentifiers({ userId: user.id, email: "user@example.com" }).layer,
            makeCoreUserLayer(user),
            noSession,
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    await withProviderFetch(
      mockUserInfo({ email: "different@example.com", name: "New Name" }),
      () => Effect.runPromise(service.linkAccount("u1", "github", "code-abc", "state-123")),
    );

    expect(updateCalled).toBe(false);
  });

  it("updateUserInfoOnLink: true updates the user name and image from the provider", async () => {
    const updates: { name?: string; image?: string }[] = [];
    const user = makeUser();
    const service = await runPromiseHttp(
      OAuth.make(
        { github: makeTestProvider("github") },
        { allowDifferentEmails: true, updateUserInfoOnLink: true },
      ).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeStateLayer(makeState("github", "state-123", "u1")),
            makeAccountLayer(),
            makeUserLayer(user, (_, input) => updates.push(input)),
            makeIdentifiers({ userId: user.id, email: "user@example.com" }).layer,
            makeCoreUserLayer(user),
            noSession,
            noPasswordsLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

    await withProviderFetch(
      mockUserInfo({
        email: "different@example.com",
        name: "Updated Name",
        picture: "https://img/new.jpg",
      }),
      () => Effect.runPromise(service.linkAccount("u1", "github", "code-abc", "state-123")),
    );

    expect(updates.length).toBe(1);
    expect(updates[0]).toMatchObject({ name: "Updated Name", image: "https://img/new.jpg" });
  });
});

const makeStateStore = (...seed: ReadonlyArray<OAuthState>) => {
  const states = MutableHashMap.fromIterable<string, OAuthState>(
    seed.map((oAuthState) => [stateKey(oAuthState.state), oAuthState]),
  );
  const store: typeof OAuthStateStore.Service = {
    create: (oAuthState) =>
      Effect.sync(() => {
        MutableHashMap.set(states, oAuthState.state, oAuthState);
        return oAuthState;
      }),
    consume: (key) =>
      Effect.sync(() => {
        const entry = Option.getOrNull(MutableHashMap.get(states, key));
        MutableHashMap.remove(states, key);
        return Option.fromNullishOr(entry);
      }),
  };
  return { states, store };
};

const makeAccounts = (...seed: ReadonlyArray<OAuthAccount>) => {
  const accounts = MutableHashMap.fromIterable<string, OAuthAccount>(
    seed.map((oAuthAccount) => [
      `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
      oAuthAccount,
    ]),
  );
  const store: typeof OAuthAccountStore.Service = {
    create: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          accounts,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return oAuthAccount;
      }),
    get: (path, id) => Effect.succeed(MutableHashMap.get(accounts, `${path}:${id}`)),
    getByUserId: (uid) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(accounts)).filter((value) => value.userId === uid),
      ),
    update: (oAuthAccount) =>
      Effect.sync(() => {
        MutableHashMap.set(
          accounts,
          `${oAuthAccount.provider}:${oAuthAccount.providerId}`,
          oAuthAccount,
        );
        return Option.fromNullishOr(oAuthAccount);
      }),
    linkToUser: () => Effect.void,
    deleteByUserId: () => Effect.void,
    unlinkFromUser: () => Effect.void,
    delete: () => Effect.void,
  };
  return { accounts, store };
};

const liveState = (overrides?: Partial<OAuthState>): OAuthState => ({
  state: "st-1",
  provider: "github",
  createdAt: DateTime.makeUnsafe(0),
  // Far in the future: 2100-01-01.
  expiresAt: DateTime.makeUnsafe(4_102_444_800_000),
  ...overrides,
});

const providerFetch = <A>(
  tokens: OAuthTokenResponse,
  userInfo: {
    readonly id: string;
    readonly email?: string;
    readonly name?: string;
    readonly picture?: string;
  },
  thunk: () => Promise<A>,
) => withFetch((url) => (url.includes("/token") ? json(tokens) : json(userInfo)), thunk);

/** The real `KeyValueStore`-backed store, holding one live state. */
const kvStateStore = (overrides?: Partial<OAuthState>): typeof OAuthStateStore.Service => {
  const store = Effect.runSync(oauthStateStoreKV.pipe(Effect.provide(KeyValueStore.layerMemory)));
  Effect.runSync(store.create({ ...liveState(overrides), state: stateKey("st-1") }));
  return store;
};

describe("OAuthService handleCallback and generateAuthorizationUrl", () => {
  const github = OAuth.provider(
    "github",
    {
      clientId: "c",
      clientSecret: Redacted.make("s"),
      redirectUri: "https://app/cb",
      authorizationEndpoint: "https://github.example/authorize",
      tokenEndpoint: "https://github.example/token",
      userInfoEndpoint: "https://github.example/userinfo",
      scopes: ["profile"],
    },
    false,
  );

  // handleCallback and generateAuthorizationUrl touch only the state and
  // account stores; the services below are resolved at construction only.
  const unusedByCallbackLayer = Layer.mergeAll(
    // SAFETY: never called by handleCallback or generateAuthorizationUrl.
    Layer.mock(OAuthUserStore, {}),
    // linkAccount's enrolment gate reads the linking user's identifiers.
    Layer.succeed(IdentifierStore)(
      makeIdentifiers({ userId: "u-1", email: "u-1@example.com" }).store,
    ),
    // SAFETY: never called by handleCallback or generateAuthorizationUrl.
    Layer.mock(UserStore, {}),
    Layer.succeed(EmailPasswordStore)(memoryEmailPasswordStore()),
    // SAFETY: never called by handleCallback or generateAuthorizationUrl.
    Layer.mock(SessionService, {}),
  );

  const makeService = (
    stateStore: typeof OAuthStateStore.Service,
    accountStore: typeof OAuthAccountStore.Service = makeAccounts().store,
  ) =>
    runPromiseHttp(
      OAuth.make({ github }).pipe(
        Effect.provide(
          Layer.mergeAll(
            Layer.succeed(OAuthStateStore)(stateStore),
            Layer.succeed(OAuthAccountStore)(accountStore),
            unusedByCallbackLayer,
            testCryptoLayer,
          ),
        ),
      ),
    );

  describe("handleCallback", () => {
    it.effect("fails with OAuthStateNotFoundError for an unknown state", () =>
      Effect.gen(function* () {
        const service = yield* Effect.promise(() => makeService(makeStateStore().store));
        const err = yield* Effect.flip(service.handleCallback("nope", "code"));
        expect(err._tag).toBe("OAuthStateNotFoundError");
      }),
    );

    it.effect("fails with OAuthStateExpiredError and drops an expired state", () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const { states, store } = makeStateStore(liveState({ expiresAt: DateTime.makeUnsafe(1) }));
        const service = yield* Effect.promise(() => makeService(store));
        const err = yield* Effect.flip(service.handleCallback("st-1", "code"));
        expect(err._tag).toBe("OAuthStateExpiredError");
        expect(MutableHashMap.has(states, stateKey("st-1"))).toBe(false);
      }),
    );

    it.effect("fails with OAuthProviderError when the state names an unregistered provider", () =>
      Effect.gen(function* () {
        const { store } = makeStateStore(liveState({ provider: "gitlab" }));
        const service = yield* Effect.promise(() => makeService(store));
        const err = yield* Effect.flip(service.handleCallback("st-1", "code"));
        expect(err._tag).toBe("OAuthProviderError");
      }),
    );

    it("creates an unlinked account for a new provider identity", async () => {
      const { states, store } = makeStateStore(liveState());
      const accounts = makeAccounts();
      const service = await makeService(store, accounts.store);

      const result = await providerFetch(
        { access_token: "at-1", token_type: "bearer" },
        { id: "gh-9", email: "new@example.com", name: "New" },
        () => Effect.runPromise(service.handleCallback("st-1", "code")),
      );

      expect(result.isNewUser).toBe(true);
      expect(result.user).toBeUndefined();
      expect(result.account).toMatchObject({
        userId: "",
        provider: "github",
        providerId: "gh-9",
        email: "new@example.com",
        name: "New",
        accessToken: "at-1",
      });
      expect(result.account.refreshToken).toBeUndefined();
      expect(result.account.expiresAt).toBeUndefined();
      // The store holds the same account with its tokens sealed.
      const stored = Option.getOrUndefined(MutableHashMap.get(accounts.accounts, "github:gh-9"));
      expect(stored).toEqual({ ...result.account, accessToken: expect.stringMatching(/^v2\./) });
      // The state is single-use.
      expect(MutableHashMap.has(states, stateKey("st-1"))).toBe(false);
    });

    it("reports a provider account linked concurrently as OAuthAccountConflictError and keeps its user", async () => {
      const { store } = makeStateStore(liveState({ linkUserId: "u-7" }));
      const rival: OAuthAccount = {
        id: "acc-rival",
        userId: "u-rival",
        provider: "github",
        providerId: "gh-9",
        accessToken: "rival-at",
        createdAt: DateTime.makeUnsafe(1),
        updatedAt: DateTime.makeUnsafe(1),
      };
      const accounts = memoryOAuthAccountStore();
      await Effect.runPromise(accounts.create(rival));
      // The concurrent callback links the account after this one's lookup missed.
      let lookups = 0;
      const racing: typeof OAuthAccountStore.Service = {
        ...accounts,
        get: (provider, providerId) =>
          lookups++ === 0 ? Effect.succeedNone : accounts.get(provider, providerId),
      };
      const service = await makeService(store, racing);

      const err = await providerFetch(
        { access_token: "at-1", token_type: "bearer" },
        { id: "gh-9", email: "new@example.com" },
        () =>
          Effect.runPromise(
            Effect.flip(service.handleCallback("st-1", "code", { linkToUserId: "u-7" })),
          ),
      );

      expect(err._tag).toBe("OAuthAccountConflictError");
      expect(await Effect.runPromise(accounts.get("github", "gh-9"))).toEqual(Option.some(rival));
    });

    it("links a new account to linkToUserId and reports the user", async () => {
      const { store } = makeStateStore(liveState({ linkUserId: "u-7" }));
      const service = await makeService(store);

      const result = await providerFetch(
        { access_token: "at-1", token_type: "bearer", refresh_token: "rt-1", expires_in: 60 },
        { id: "gh-9", email: "new@example.com", name: "New", picture: "https://img/p.png" },
        () => Effect.runPromise(service.handleCallback("st-1", "code", { linkToUserId: "u-7" })),
      );

      expect(result.isNewUser).toBe(true);
      expect(result.user).toEqual({ id: "u-7", email: "new@example.com", name: "New" });
      expect(result.account).toMatchObject({
        userId: "u-7",
        picture: "https://img/p.png",
        refreshToken: "rt-1",
      });
      expect(
        DateTime.isGreaterThan(
          result.account.expiresAt ?? result.account.createdAt,
          result.account.createdAt,
        ),
      ).toBe(true);
    });

    it("refreshes the tokens of an existing account", async () => {
      const { store } = makeStateStore(liveState());
      const existing: OAuthAccount = {
        id: "acc-1",
        userId: "u-1",
        provider: "github",
        providerId: "gh-9",
        accessToken: "old-at",
        createdAt: DateTime.makeUnsafe(1),
        updatedAt: DateTime.makeUnsafe(1),
      };
      const accounts = makeAccounts(existing);
      const service = await makeService(store, accounts.store);

      const result = await providerFetch(
        { access_token: "new-at", token_type: "bearer", refresh_token: "rt-2", expires_in: 60 },
        { id: "gh-9" },
        () => Effect.runPromise(service.handleCallback("st-1", "code")),
      );

      expect(result.isNewUser).toBe(false);
      expect(result.account).toMatchObject({
        id: "acc-1",
        userId: "u-1",
        accessToken: "new-at",
        refreshToken: "rt-2",
      });
      expect(DateTime.isGreaterThan(result.account.updatedAt, DateTime.makeUnsafe(1))).toBe(true);
      // The store holds the same account with its tokens sealed.
      const stored = Option.getOrUndefined(MutableHashMap.get(accounts.accounts, "github:gh-9"));
      expect(stored).toEqual({
        ...result.account,
        accessToken: expect.stringMatching(/^v2\./),
        refreshToken: expect.stringMatching(/^v2\./),
      });
    });
  });

  describe("the callback is bound to its provider and its flow", () => {
    const tokens = { access_token: "at-1", token_type: "bearer" };

    it("refuses a callback on another provider's route before the exchange", async () => {
      const { states, store } = makeStateStore(liveState());
      const service = await makeService(store);
      let exchanged = false;
      const err = await withFetch(
        () => {
          exchanged = true;
          return json(tokens);
        },
        () =>
          Effect.runPromise(
            Effect.flip(service.signInWithCallback("st-1", "code", { provider: "evil" })),
          ),
      );
      expect(err._tag).toBe("OAuthProviderError");
      expect(exchanged).toBe(false);
      // The state is spent all the same.
      expect(MutableHashMap.has(states, stateKey("st-1"))).toBe(false);
    });

    it("refuses an iss that is not the provider's issuer (RFC 9207)", async () => {
      const service = await makeService(makeStateStore(liveState()).store);
      const err = await providerFetch(tokens, { id: "gh-9" }, () =>
        Effect.runPromise(
          Effect.flip(
            service.handleCallback("st-1", "code", {
              provider: "github",
              iss: "https://evil.example",
            }),
          ),
        ),
      );
      expect(err._tag).toBe("OAuthProviderError");
    });

    it("accepts the provider's own route", async () => {
      const service = await makeService(makeStateStore(liveState()).store);
      const result = await providerFetch(tokens, { id: "gh-9" }, () =>
        Effect.runPromise(service.handleCallback("st-1", "code", { provider: "github" })),
      );
      expect(result.account.providerId).toBe("gh-9");
    });

    it.effect("records the link intent on the state", () =>
      Effect.gen(function* () {
        const { states, store } = makeStateStore();
        const service = yield* Effect.promise(() => makeService(store));
        const { state } = yield* service.generateAuthorizationUrl("github", { linkUserId: "u-1" });
        const stored = Option.getOrUndefined(MutableHashMap.get(states, stateKey(state)));
        expect(stored?.linkUserId).toBe("u-1");
      }),
    );

    it("refuses to link with a sign-in state, before the exchange", async () => {
      const service = await makeService(makeStateStore(liveState()).store);
      const err = await failingIdp(() =>
        Effect.runPromise(Effect.flip(service.linkAccount("u-1", "github", "code", "st-1"))),
      );
      expect(err._tag).toBe("OAuthStateNotFoundError");
    });

    it("refuses to link with another user's link state", async () => {
      const service = await makeService(
        makeStateStore(liveState({ linkUserId: "attacker" })).store,
      );
      const err = await failingIdp(() =>
        Effect.runPromise(Effect.flip(service.linkAccount("victim", "github", "code", "st-1"))),
      );
      expect(err._tag).toBe("OAuthStateNotFoundError");
    });

    it("refuses to sign in with a link state", async () => {
      const service = await makeService(makeStateStore(liveState({ linkUserId: "u-1" })).store);
      const err = await failingIdp(() =>
        Effect.runPromise(Effect.flip(service.signInWithCallback("st-1", "code"))),
      );
      expect(err._tag).toBe("OAuthStateNotFoundError");
    });

    it("handleCallback links only with a link state for that user", async () => {
      const service = await makeService(makeStateStore(liveState()).store);
      const err = await failingIdp(() =>
        Effect.runPromise(
          Effect.flip(service.handleCallback("st-1", "code", { linkToUserId: "u-7" })),
        ),
      );
      expect(err._tag).toBe("OAuthStateNotFoundError");
    });
  });

  describe("the callback state is single-use", () => {
    it("refuses handleCallback replayed after the first exchange failed", async () => {
      const service = await makeService(kvStateStore());
      const failed = await failingIdp(() =>
        Effect.runPromise(Effect.flip(service.handleCallback("st-1", "code-1"))),
      );
      expect(failed._tag).toBe("OAuthProviderError");

      const replay = await providerFetch(
        { access_token: "at-1", token_type: "bearer" },
        { id: "gh-9" },
        () => Effect.runPromise(Effect.flip(service.handleCallback("st-1", "code-2"))),
      );
      expect(replay._tag).toBe("OAuthStateNotFoundError");
    });

    it("refuses handleCallback replayed after a success", async () => {
      const service = await makeService(kvStateStore());
      const callback = () => service.handleCallback("st-1", "code-1");
      const tokens = { access_token: "at-1", token_type: "bearer" };
      const first = await providerFetch(tokens, { id: "gh-9" }, () =>
        Effect.runPromise(callback()),
      );
      expect(first.account.providerId).toBe("gh-9");
      const replay = await providerFetch(tokens, { id: "gh-9" }, () =>
        Effect.runPromise(Effect.flip(callback())),
      );
      expect(replay._tag).toBe("OAuthStateNotFoundError");
    });

    it("admits only one of two concurrent handleCallback calls with the same state", async () => {
      const service = await makeService(kvStateStore());
      const callback = Effect.result(service.handleCallback("st-1", "code-1"));
      const results = await providerFetch(
        { access_token: "at-1", token_type: "bearer" },
        { id: "gh-9" },
        () => Effect.runPromise(Effect.all([callback, callback], { concurrency: "unbounded" })),
      );
      const refusals = Array.filter(results, Result.isFailure).map((result) => result.failure._tag);
      expect(Array.filter(results, Result.isSuccess)).toHaveLength(1);
      expect(refusals).toEqual(["OAuthStateNotFoundError"]);
    });

    it("refuses linkAccount replayed after the first exchange failed", async () => {
      const service = await makeService(kvStateStore({ linkUserId: "u-1" }));
      const failed = await failingIdp(() =>
        Effect.runPromise(Effect.flip(service.linkAccount("u-1", "github", "code-1", "st-1"))),
      );
      expect(failed._tag).toBe("OAuthProviderError");

      const replay = await providerFetch(
        { access_token: "at-1", token_type: "bearer" },
        { id: "gh-9" },
        () =>
          Effect.runPromise(Effect.flip(service.linkAccount("u-1", "github", "code-2", "st-1"))),
      );
      expect(replay._tag).toBe("OAuthStateNotFoundError");
    });
  });

  describe("generateAuthorizationUrl", () => {
    it.effect("fails with OAuthProviderError for an unregistered provider", () =>
      Effect.gen(function* () {
        const service = yield* Effect.promise(() => makeService(makeStateStore().store));
        const err = yield* Effect.flip(service.generateAuthorizationUrl("gitlab"));
        expect(err._tag).toBe("OAuthProviderError");
      }),
    );

    it.effect("reads an inherited property name as an unregistered provider, not a defect", () =>
      Effect.gen(function* () {
        const service = yield* Effect.promise(() => makeService(makeStateStore().store));
        const err = yield* Effect.flip(service.generateAuthorizationUrl("constructor"));
        expect(err._tag).toBe("OAuthProviderError");
      }),
    );

    it.effect("stores a state without returnTo by default, honouring custom scopes", () =>
      Effect.gen(function* () {
        const { states, store } = makeStateStore();
        const service = yield* Effect.promise(() => makeService(store));
        const result = yield* service.generateAuthorizationUrl("github", {
          scopes: ["read", "write"],
        });
        expect(new URL(result.url).searchParams.get("scope")).toBe("read write");
        expect(
          Option.getOrUndefined(MutableHashMap.get(states, stateKey(result.state)))?.returnTo,
        ).toBeUndefined();
      }),
    );

    it.effect("records returnTo on the stored state", () =>
      Effect.gen(function* () {
        const { states, store } = makeStateStore();
        const service = yield* Effect.promise(() => makeService(store));
        const result = yield* service.generateAuthorizationUrl("github", { returnTo: "/after" });
        expect(
          Option.getOrUndefined(MutableHashMap.get(states, stateKey(result.state))),
        ).toMatchObject({
          provider: "github",
          returnTo: "/after",
        });
      }),
    );

    it("derives the PKCE verifier from the state rather than storing it, and sends it on the callback", async () => {
      const { states, store } = makeStateStore();
      const pkceGithub = OAuth.provider("github", github.config, true);
      const service = await runPromiseHttp(
        OAuth.make({ github: pkceGithub }).pipe(
          Effect.provide(
            Layer.mergeAll(
              Layer.succeed(OAuthStateStore)(store),
              Layer.succeed(OAuthAccountStore)(makeAccounts().store),
              unusedByCallbackLayer,
              testCryptoLayer,
            ),
          ),
        ),
      );
      const { url, state } = await Effect.runPromise(service.generateAuthorizationUrl("github"));
      const challenge = new URL(url).searchParams.get("code_challenge");
      const stored = Option.getOrUndefined(MutableHashMap.get(states, stateKey(state)));
      assert(stored !== undefined, "the state is stored under its digest");
      expect(stored.codeVerifier).toBeUndefined();

      const calls = await withFetch(
        (fetchUrl) =>
          fetchUrl.includes("/token")
            ? json({ access_token: "at-1", token_type: "bearer" })
            : json({ id: "gh-9" }),
        async (captured) => {
          await Effect.runPromise(service.handleCallback(state, "code"));
          return captured;
        },
      );
      const tokenCall = calls.find((call) => call.url.includes("/token"));
      const sentVerifier = new URLSearchParams(tokenCall?.body ?? "").get("code_verifier");
      assert(sentVerifier !== null, "the token request carries a code_verifier");
      expect(createHash("sha256").update(sentVerifier).digest("base64url")).toBe(challenge);
    });

    it.effect("fails with AuthError when the state vanishes before returnTo is recorded", () =>
      Effect.gen(function* () {
        const { store } = makeStateStore();
        const service = yield* Effect.promise(() =>
          makeService({ ...store, consume: () => Effect.succeedNone }),
        );
        const err = yield* Effect.flip(
          service.generateAuthorizationUrl("github", { returnTo: "/after" }),
        );
        expect(err).toBeInstanceOf(AuthError);
      }),
    );
  });
});

describe("OAuthService first proof over the real services", () => {
  const github = OAuth.provider(
    "github",
    {
      clientId: "c",
      clientSecret: Redacted.make("s"),
      redirectUri: "https://app/cb",
      authorizationEndpoint: "https://github.example/authorize",
      tokenEndpoint: "https://github.example/token",
      userInfoEndpoint: "https://github.example/userinfo",
      scopes: ["user:email"],
    },
    false,
  );

  const services = Layer.mergeAll(
    OAuth.OAuthService.layer({ github }),
    EmailPasswordService.layer(),
  ).pipe(
    Layer.provideMerge(
      SessionService.layer({
        sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 },
      }),
    ),
    Layer.provideMerge(Layer.mergeAll(memoryStores, PasswordHasher.layer(), Hooks.Default)),
    Layer.provideMerge(testCryptoLayer),
  );

  it.effect(
    "a squatter's password sign-up is taken over by the address's holder signing in with a provider that verified it",
    () =>
      Effect.gen(function* () {
        const outcome = yield* Effect.promise(() =>
          withFetch(
            (url) =>
              url.includes("/token")
                ? json({ access_token: "at", token_type: "bearer" })
                : json({ id: "gh-victim", email: "victim@example.com", email_verified: true }),
            () =>
              runPromiseHttp(
                Effect.gen(function* () {
                  const emailPassword = yield* EmailPasswordService;
                  const sessions = yield* SessionService;
                  const oauth = yield* OAuth.OAuthService;
                  const identifiers = yield* IdentifierStore;

                  // The squatter signs up with the victim's address and a password.
                  const squatter = yield* emailPassword.signUp({
                    email: "victim@example.com",
                    password: "squatter password 123",
                  });
                  assert(squatter.token !== undefined, "the squatter's sign-up issued a session");

                  // The victim signs in with a provider that verified the address.
                  const { state } = yield* oauth.generateAuthorizationUrl("github");
                  const victim = yield* oauth.signInWithCallback(state, "code");

                  return {
                    squatter,
                    victim,
                    squatterSession: yield* Effect.result(sessions.validateSession(squatter.token)),
                    squatterPassword: yield* Effect.result(
                      emailPassword.signIn({
                        email: "victim@example.com",
                        password: "squatter password 123",
                      }),
                    ),
                    victimSession: yield* Effect.result(
                      sessions.validateSession(victim.token ?? ""),
                    ),
                    address: yield* lookupIdentifier(identifiers, "email", "victim@example.com"),
                  };
                }).pipe(Effect.provide(services)),
              ),
          ),
        );

        // The victim lands in the account the address names, now verified.
        expect(outcome.victim.isNewUser).toBe(false);
        expect(outcome.victim.user.id).toBe(outcome.squatter.user.id);
        expect(Option.getOrUndefined(outcome.address)).toMatchObject({
          userId: outcome.squatter.user.id,
          verified: true,
        });
        assert(Result.isSuccess(outcome.victimSession));
        expect(outcome.victimSession.success.user.id).toBe(outcome.squatter.user.id);
        // The squatter's session and password are gone.
        assert(Result.isFailure(outcome.squatterSession));
        assert(Result.isFailure(outcome.squatterPassword));
        expect(outcome.squatterPassword.failure).toMatchObject({ _tag: "InvalidCredentialsError" });
      }),
  );

  it.effect(
    "the address's holder signing in with a provider also removes the squatter's other links, API keys, multi-factor enrolment and trusted devices, and keeps the link made now",
    () =>
      Effect.gen(function* () {
        const outcome = yield* Effect.promise(() =>
          withFetch(
            (url) =>
              url.includes("/token")
                ? json({ access_token: "at", token_type: "bearer" })
                : json({ id: "gh-victim", email: "victim@example.com", email_verified: true }),
            () =>
              runPromiseHttp(
                Effect.gen(function* () {
                  const emailPassword = yield* EmailPasswordService;
                  const oauth = yield* OAuth.OAuthService;
                  const accounts = yield* OAuthAccountStore;
                  const apiKeys = yield* ApiKeyStore;
                  const multiFactor = yield* MultiFactorStore;
                  const trustedDevices = yield* TrustedDeviceStore;

                  // The squatter signs up with the victim's address, links a
                  // provider that reports the email unverified, mints an API key,
                  // enrols a second factor and trusts a device.
                  const { user } = yield* emailPassword.signUp({
                    email: "victim@example.com",
                    password: "squatter password 123",
                  });
                  yield* accounts.create({
                    id: "squatter-link",
                    userId: user.id,
                    provider: "gitlab",
                    providerId: "gl-squatter",
                    accessToken: "squatter-access",
                    createdAt: DateTime.makeUnsafe(0),
                    updatedAt: DateTime.makeUnsafe(0),
                  });
                  yield* apiKeys.create({
                    id: "squatter-key",
                    start: "abcdef",
                    keyHash: "squatter-key-hash",
                    userId: user.id,
                    enabled: true,
                    metadata: {},
                    createdAt: DateTime.makeUnsafe(0),
                    updatedAt: DateTime.makeUnsafe(0),
                  });
                  yield* multiFactor.upsert({
                    userId: user.id,
                    secret: "JBSWY3DPEHPK3PXP",
                    backupCodes: ["backup-code-hash"],
                    verified: true,
                    createdAt: DateTime.makeUnsafe(0),
                  });
                  yield* trustedDevices.upsert({
                    tokenHash: "squatter-device",
                    userId: user.id,
                    createdAt: DateTime.makeUnsafe(0),
                    expiresAt: DateTime.makeUnsafe(4_102_444_800_000),
                  });

                  // The victim signs in with a provider that verified the address.
                  const { state } = yield* oauth.generateAuthorizationUrl("github");
                  const victim = yield* oauth.signInWithCallback(state, "code");

                  return {
                    squatterId: user.id,
                    victim,
                    links: (yield* accounts.getByUserId(user.id)).map(
                      (account) => account.providerId,
                    ),
                    apiKeys: yield* apiKeys.listByUserId(user.id),
                    multiFactor: yield* multiFactor.get(user.id),
                    trustedDevice: yield* trustedDevices.getByTokenHash("squatter-device"),
                  };
                }).pipe(Effect.provide(services)),
              ),
          ),
        );

        expect(outcome.victim.user.id).toBe(outcome.squatterId);
        // Only the link the victim made now is left.
        expect(outcome.links).toEqual(["gh-victim"]);
        expect(outcome.apiKeys).toEqual([]);
        expect(Option.isNone(outcome.multiFactor)).toBe(true);
        expect(Option.isNone(outcome.trustedDevice)).toBe(true);
      }),
  );
});

const profileFrom = (
  oauthProvider: OAuthProvider,
  handler: (url: string, init?: RequestInit) => Response,
) =>
  withFetch(handler, () =>
    runPromiseHttp(oauthProvider.getProfile({ access_token: "at", token_type: "bearer" })),
  );

describe("OAuth presets that read the address", () => {
  it.effect("google: reads verified_email as email_verified", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        profileFrom(OAuth.GoogleProvider(CLIENT), () =>
          json({ id: "g-1", email: "g@gmail.com", verified_email: true, name: "G" }),
        ),
      );
      expect(info).toMatchObject({ id: "g-1", email: "g@gmail.com", email_verified: true });
    }),
  );

  it.effect("microsoft: takes mail, else an address-shaped userPrincipalName, never verified", () =>
    Effect.gen(function* () {
      const withMail = yield* Effect.promise(() =>
        profileFrom(OAuth.MicrosoftProvider(CLIENT), () =>
          json({
            id: "m-1",
            mail: "m@contoso.com",
            userPrincipalName: "m@contoso.onmicrosoft.com",
          }),
        ),
      );
      expect(withMail).toMatchObject({ id: "m-1", email: "m@contoso.com" });
      expect(withMail.email_verified).toBeUndefined();

      const upnOnly = yield* Effect.promise(() =>
        profileFrom(OAuth.MicrosoftProvider(CLIENT), () =>
          json({ id: "m-2", mail: null, userPrincipalName: "n@contoso.com", displayName: "N" }),
        ),
      );
      expect(upnOnly).toMatchObject({ id: "m-2", email: "n@contoso.com", name: "N" });

      const guest = yield* Effect.promise(() =>
        profileFrom(OAuth.MicrosoftProvider(CLIENT), () =>
          json({ id: "m-3", userPrincipalName: "g_example.com#EXT#@contoso.onmicrosoft.com" }),
        ),
      );
      expect(guest.email).toBeUndefined();

      // A raw `email_verified` never reaches the profile, so it never auto-links.
      const claimed = yield* Effect.promise(() =>
        profileFrom(OAuth.MicrosoftProvider(CLIENT), () =>
          json({ id: "m-4", mail: "m@contoso.com", email_verified: true }),
        ),
      );
      expect(claimed.email_verified).toBeUndefined();
    }),
  );

  it.effect("github: takes the primary address from /user/emails with its verification", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        profileFrom(OAuth.GitHubProvider(CLIENT), (url) =>
          url.endsWith("/user/emails")
            ? new Response(
                encodeJson([
                  { email: "old@e.com", primary: false, verified: true },
                  { email: "private@users.noreply.github.com", primary: true, verified: true },
                ]),
                { headers: { "content-type": "application/json" } },
              )
            : json({ id: 42, login: "octo", email: null }),
        ),
      );
      expect(info).toMatchObject({
        id: "42",
        name: "octo",
        email: "private@users.noreply.github.com",
        email_verified: true,
      });
    }),
  );

  it.effect("github: keeps the public address, unverified, when the lookup fails", () =>
    Effect.gen(function* () {
      const info = yield* Effect.promise(() =>
        profileFrom(OAuth.GitHubProvider(CLIENT), (url) =>
          url.endsWith("/user/emails")
            ? new Response("forbidden", { status: 403 })
            : json({ id: 42, login: "octo", email: "public@e.com" }),
        ),
      );
      expect(info).toMatchObject({ id: "42", email: "public@e.com" });
      expect(info.email_verified).toBeUndefined();
    }),
  );

  it.live("reads a string email_verified (Apple's) as a boolean", () =>
    Effect.gen(function* () {
      const now = DateTime.toEpochMillis(yield* DateTime.now);
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const idToken = yield* Effect.promise(() =>
        signIdToken("ES256", key.privateKey, {
          ...baseClaims(now),
          email_verified: "true",
        }),
      );
      const idTokenProvider = OAuth.provider("apple-like", {
        ...CLIENT,
        authorizationEndpoint: "https://idp/authorize",
        tokenEndpoint: "https://idp/token",
        jwksEndpoint: JWKS_URL,
        issuer: "https://idp",
        getUserInfoFromIdToken: true,
        scopes: [],
      });
      const info = yield* Effect.promise(() =>
        withFetch(
          () => json(key.jwks),
          () =>
            runPromiseHttp(
              idTokenProvider.getProfile({
                access_token: "at",
                token_type: "bearer",
                id_token: idToken,
              }),
            ),
        ),
      );
      expect(info.email_verified).toBe(true);
    }),
  );
});

describe("OAuth profile and id_token refusals", () => {
  const now = 1_700_000_000_000;

  it.effect("refuses a profile without an account id", () =>
    Effect.gen(function* () {
      const error = yield* Effect.promise(() =>
        withFetch(
          () => json({ error: "invalid_token" }),
          () =>
            runPromiseHttp(
              Effect.flip(
                FacebookProvider(CLIENT).getProfile({ access_token: "at", token_type: "bearer" }),
              ),
            ),
        ),
      );
      expect(error).toMatchObject({ _tag: "OAuthProviderError", provider: "facebook" });
      expect(error.message).toContain("account id");
    }),
  );

  it.effect("refuses an id_token without exp", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const { exp: _exp, ...claims } = baseClaims(now);
      const token = yield* Effect.promise(() => signIdToken("ES256", key.privateKey, claims));
      const error = yield* Effect.promise(() =>
        withFetch(
          () => json(key.jwks),
          () =>
            runPromiseHttp(
              Effect.flip(
                verifyIdToken(token, {
                  provider: "idp",
                  jwksEndpoint: JWKS_URL,
                  issuer: "https://idp",
                  audience: "client-123",
                  now,
                }),
              ),
            ),
        ),
      );
      expect(error.message).toBe("id_token has no exp");
    }),
  );

  it.effect("refuses an id_token whose key is not of the header's algorithm", () =>
    Effect.gen(function* () {
      const rsa = yield* Effect.promise(() => makeSigningKey("RS256"));
      const ec = yield* Effect.promise(() => makeSigningKey("ES256"));
      const token = yield* Effect.promise(() =>
        signIdToken("ES256", ec.privateKey, baseClaims(now)),
      );
      // The set holds only an RSA key under the token's kid.
      const error = yield* Effect.promise(() =>
        withFetch(
          () => json(rsa.jwks),
          () =>
            runPromiseHttp(
              Effect.flip(
                verifyIdToken(token, {
                  provider: "idp",
                  jwksEndpoint: JWKS_URL,
                  issuer: "https://idp",
                  audience: "client-123",
                  now,
                }),
              ),
            ),
        ),
      );
      expect(error.message).toBe("id_token key is not a ES256 key");
    }),
  );

  it.effect("refuses to read an id_token profile without an issuer to check", () =>
    Effect.gen(function* () {
      const key = yield* Effect.promise(() => makeSigningKey("ES256"));
      const idToken = yield* Effect.promise(() =>
        signIdToken(
          "ES256",
          key.privateKey,
          baseClaims(DateTime.toEpochMillis(DateTime.nowUnsafe())),
        ),
      );
      const noIssuer = OAuth.provider("no-issuer", {
        ...CLIENT,
        authorizationEndpoint: "https://idp/authorize",
        tokenEndpoint: "https://idp/token",
        jwksEndpoint: JWKS_URL,
        getUserInfoFromIdToken: true,
        scopes: [],
      });
      const error = yield* Effect.promise(() =>
        withFetch(
          () => json(key.jwks),
          () =>
            runPromiseHttp(
              Effect.flip(
                noIssuer.getProfile({
                  access_token: "at",
                  token_type: "bearer",
                  id_token: idToken,
                }),
              ),
            ),
        ),
      );
      expect(error.message).toContain("issuer");
    }),
  );
});
