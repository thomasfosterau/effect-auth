/**
 * FedCM sign-in end to end: the browser client and `Http.make` on the relying
 * party's side, and this library's own OIDC provider as the identity provider.
 */
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { it } from "@effect/vitest";
import { describe, expect, vi } from "vite-plus/test";
import {
  type AuthClientOptions,
  AuthClientError,
  createAuthClient,
  FedCmClientError,
  type FedCmPrompt,
  type FedCmPromptOptions,
} from "./client/index.ts";
import {
  FIXTURE_ORIGIN,
  makeCookieJarFetch,
  makeServerFixture,
  type ServerFixtureOptions,
} from "./client/testing/fixture.ts";
import { FedCmConfigError, type FedCmProvider, google } from "./FedCm.ts";
import { exemptFromSecondFactor } from "./email/EmailPassword.ts";
import { generateHotp } from "./multifactor/Otp.ts";
import type { TrustedOidcClient } from "./OidcProvider.ts";
import { sha256Hex } from "./testing/Sha256.ts";

const ISSUER = "https://op.test";
const PASSWORD = "password-123-strong";

const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const trusted = (clientId: string, more: Partial<TrustedOidcClient> = {}): TrustedOidcClient => ({
  clientId,
  name: clientId,
  redirectUris: [`${FIXTURE_ORIGIN}/cb`],
  skipConsent: true,
  ...more,
});

/** The identity provider, with `email` signed in and, unless told otherwise, its address verified. */
const makeIdp = (email = "ada@example.com", verified = true) => {
  const server = makeServerFixture({
    oidcProvider: {
      issuer: ISSUER,
      loginPage: `${ISSUER}/login`,
      trustedClients: [trusted("rp"), trusted("someone-else")],
      fedCm: {},
    },
  });
  const browser = makeCookieJarFetch(server.handler);
  const client = createAuthClient({ baseUrl: ISSUER, fetch: browser });
  const webidentity = { "sec-fetch-dest": "webidentity", "sec-fetch-site": "cross-site" };
  /** What a browser's prompt does once the user picks the account. */
  const assertion = async (clientId: string, nonce: string): Promise<string> => {
    const accounts = await browser(`${ISSUER}/fedcm/accounts`, { headers: webidentity });
    const answer = await browser(`${ISSUER}/fedcm/assertion`, {
      method: "POST",
      headers: { ...webidentity, origin: FIXTURE_ORIGIN },
      body: new URLSearchParams({
        client_id: clientId,
        account_id: decodeAccounts(await accounts.json()).accounts[0]?.id ?? "",
        disclosure_text_shown: "true",
        is_auto_selected: "false",
        fields: "name,email,picture",
        params: toJson({ nonce }),
      }),
    });
    return decodeToken(await answer.json()).token;
  };
  const ready = client.signUp({ email, password: PASSWORD, name: "Ada" }).then(() => {
    MutableHashMap.forEach(server.identifierRecords, (identifier, id) => {
      MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified });
    });
    return undefined;
  });
  return { assertion, ready, server };
};
type Idp = ReturnType<typeof makeIdp>;

const decodeAccounts = Schema.decodeUnknownSync(
  Schema.Struct({ accounts: Schema.Array(Schema.Struct({ id: Schema.String })) }),
);
const decodeToken = Schema.decodeUnknownSync(Schema.Struct({ token: Schema.String }));

const PROVIDER: FedCmProvider = {
  id: "op",
  configUrl: `${ISSUER}/fedcm/config.json`,
  clientId: "rp",
  issuer: ISSUER,
  jwksEndpoint: `${ISSUER}/.well-known/jwks.json`,
  redirectUrl: "/sign-in/op",
};

/** The relying party, and a browser of its own whose prompt `prompt` answers. */
const makeRp = (
  idp: Idp,
  prompt: Option.Option<FedCmPrompt> = Option.some(pickFrom(idp)),
  autoLinkByVerifiedEmail = true,
  more: ServerFixtureOptions = {},
) => {
  const server = makeServerFixture({
    ...more,
    fedCm: {
      providers: [
        PROVIDER,
        google({ clientId: "g", fields: ["email"], params: { hd: "example.com" } }),
      ],
      autoLinkByVerifiedEmail,
      fetch: (input, init) => idp.server.handler(new Request(input, init)),
    },
  });
  const options: AuthClientOptions = {
    baseUrl: FIXTURE_ORIGIN,
    fetch: makeCookieJarFetch(server.handler),
    ...(Option.isSome(prompt) && { fedCmPrompt: prompt.value }),
  };
  return { client: createAuthClient(options), server };
};

/** A prompt whose user picks the first provider, `clientId` and `nonce` as the test bends them. */
const pickFrom =
  (
    idp: Idp,
    { clientId, nonceOf = (nonce) => nonce, seen = [] }: PromptOptions = {},
  ): FedCmPrompt =>
  async (options) => {
    seen.push(options);
    const [provider] = options.identity.providers;
    if (provider === undefined) return Option.none();
    const token = await idp.assertion(
      clientId ?? provider.clientId,
      nonceOf(provider.params.nonce),
    );
    return Option.some({ token, configURL: provider.configURL });
  };
interface PromptOptions {
  readonly clientId?: string;
  readonly nonceOf?: (nonce: string) => string;
  readonly seen?: Array<FedCmPromptOptions>;
}

/** What a call was refused with. */
const refusalOf = <A>(run: () => Promise<A>) =>
  Effect.promise(() =>
    run().then(
      () => expect.unreachable("the call succeeded"),
      (error) => {
        if (error instanceof AuthClientError) {
          return { status: error.status, code: Option.getOrUndefined(error.code) };
        }
        return error instanceof FedCmClientError
          ? error.reason
          : expect.unreachable(`an unexpected ${String(error)}`);
      },
    ),
  );

const userOf = (rp: ReturnType<typeof makeRp>) =>
  Effect.promise(() => rp.client.getSession()).pipe(
    Effect.map((session) => Option.getOrUndefined(session)?.user),
  );

describe("FedCM sign-in", () => {
  it.live("signs a new user in with the token the prompt returned, and the same user again", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const seen: Array<FedCmPromptOptions> = [];
      const rp = makeRp(idp, Option.some(pickFrom(idp, { seen })));

      const first = yield* Effect.promise(() => rp.client.fedCm.signIn({ loginHint: "ada" }));
      expect(first.type).toBe("signed-in");
      const user = yield* userOf(rp);
      expect(user?.name).toBe("Ada");
      expect(MutableHashMap.size(rp.server.usersById)).toBe(1);

      const [asked] = seen;
      const nonce = asked?.identity.providers[0]?.nonce ?? "";
      expect(nonce.length).toBeGreaterThan(20);
      expect(asked?.identity).toEqual({
        mode: "active",
        providers: [
          {
            configURL: PROVIDER.configUrl,
            clientId: "rp",
            nonce,
            params: { nonce },
            loginHint: "ada",
          },
          {
            configURL: "https://accounts.google.com/gsi/fedcm.json",
            clientId: "g",
            nonce,
            params: { hd: "example.com", nonce },
            fields: ["email"],
            loginHint: "ada",
          },
        ],
      });

      yield* Effect.promise(() => rp.client.fedCm.signIn({ providers: ["op"] }));
      expect((yield* userOf(rp))?.id).toBe(user?.id);
      expect(seen[1]?.identity.providers).toHaveLength(1);
      expect(seen[1]?.identity.providers[0]?.nonce).not.toBe(nonce);
      expect(MutableHashMap.size(rp.server.usersById)).toBe(1);
    }),
  );

  it.live("accepts the nonce's SHA-256, as Google's library writes it", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp, Option.some(pickFrom(idp, { nonceOf: sha256Hex })));
      const { type } = yield* Effect.promise(() => rp.client.fedCm.signIn());
      expect(type).toBe("signed-in");
    }),
  );

  it.live("refuses a token for another client or with another nonce", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const invalid = { status: 401, code: "FEDCM_TOKEN_INVALID" };
      const bent: ReadonlyArray<PromptOptions> = [
        { clientId: "someone-else" },
        { nonceOf: () => "not-ours" },
      ];
      yield* Effect.forEach(
        bent,
        (options) =>
          Effect.gen(function* () {
            const rp = makeRp(idp, Option.some(pickFrom(idp, options)));
            expect(yield* refusalOf(() => rp.client.fedCm.signIn())).toEqual(invalid);
            expect(yield* userOf(rp)).toBeUndefined();
          }),
        { concurrency: 1 },
      );
    }),
  );

  it.live("spends the nonce, so a captured token is worth nothing", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp);
      const replayed: FedCmPrompt = async (options) => {
        const picked = await pickFrom(idp)(options);
        const nonce = options.identity.providers[0]?.nonce ?? "";
        const token = Option.match(picked, {
          onNone: () => "",
          onSome: (credential) => credential.token,
        });
        const thief = makeCookieJarFetch(rp.server.handler);
        const body = toJson({
          data: {
            type: "sessions",
            attributes: { credential: { method: "fedcm", provider: "op", token, nonce } },
          },
        });
        const headers = { "content-type": "application/vnd.api+json" };
        const stolen = await thief(`${FIXTURE_ORIGIN}/sessions`, { method: "POST", headers, body });
        expect(stolen.status).toBe(201);
        return picked;
      };
      const client = createAuthClient({
        baseUrl: FIXTURE_ORIGIN,
        fetch: makeCookieJarFetch(rp.server.handler),
        fedCmPrompt: replayed,
      });
      expect(yield* refusalOf(() => client.fedCm.signIn())).toEqual({
        status: 401,
        code: "FEDCM_NONCE_UNKNOWN",
      });
    }),
  );

  it.live("creates nobody from an email the provider has not verified", () =>
    Effect.gen(function* () {
      const idp = makeIdp("eve@example.com", false);
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp);
      expect(yield* refusalOf(() => rp.client.fedCm.signIn())).toEqual({
        status: 401,
        code: "FEDCM_EMAIL_UNVERIFIED",
      });
      expect(MutableHashMap.size(rp.server.usersById)).toBe(0);
    }),
  );

  it.live("joins the user who holds the verified email, clearing what a squatter set", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp);
      const credentials = { email: "ada@example.com", password: PASSWORD };
      const squatter = yield* Effect.promise(() => rp.client.signUp(credentials));
      yield* Effect.promise(() => rp.client.fedCm.signIn());
      expect((yield* userOf(rp))?.id).toBe(squatter.user?.id);
      expect(yield* refusalOf(() => rp.client.signIn(credentials))).toMatchObject({ status: 401 });
    }),
  );

  it.live("knows a linked user by the provider's subject, whatever became of the email", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp);
      yield* Effect.promise(() => rp.client.fedCm.signIn());
      const user = yield* userOf(rp);
      MutableHashMap.forEach(idp.server.identifierRecords, (identifier, id) => {
        MutableHashMap.set(idp.server.identifierRecords, id, { ...identifier, verified: false });
      });
      yield* Effect.promise(() => rp.client.fedCm.signIn());
      expect((yield* userOf(rp))?.id).toBe(user?.id);

      MutableHashMap.clear(rp.server.usersById);
      expect(yield* refusalOf(() => rp.client.fedCm.signIn())).toEqual({
        status: 401,
        code: "FEDCM_ACCOUNT_UNAVAILABLE",
      });
    }),
  );

  it.live("refuses that user when emails do not link accounts", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp, Option.some(pickFrom(idp)), false);
      const credentials = { email: "ada@example.com", password: PASSWORD };
      yield* Effect.promise(() => rp.client.signUp(credentials));
      expect(yield* refusalOf(() => rp.client.fedCm.signIn())).toEqual({
        status: 401,
        code: "FEDCM_EMAIL_IN_USE",
      });
      yield* Effect.promise(() => rp.client.signIn(credentials));
    }),
  );

  it.live("asks an enrolled user for the second factor, unless FedCM is exempt", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      /** A FedCM sign-in by a user of the site who has a second factor. */
      const signInEnrolled = Effect.fnUntraced(function* (more: ServerFixtureOptions) {
        const rp = makeRp(idp, Option.some(pickFrom(idp)), true, { features: true, ...more });
        const { client, server } = rp;
        yield* Effect.promise(() =>
          client.signUp({ email: "ada@example.com", password: PASSWORD }),
        );
        MutableHashMap.forEach(server.identifierRecords, (identifier, id) => {
          MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });
        });
        const { secret } = yield* Effect.promise(() =>
          client.multiFactor.enable({ password: PASSWORD }),
        );
        const step = Math.floor((yield* Clock.currentTimeMillis) / 30_000);
        const code = yield* generateHotp(secret, step);
        yield* Effect.promise(() => client.multiFactor.confirm({ code }));
        yield* Effect.promise(() => client.signOut());
        const outcome = yield* Effect.promise(() => client.fedCm.signIn());

        return { outcome, user: yield* userOf(rp) };
      });

      const gated = yield* signInEnrolled({});
      expect(gated.outcome).toMatchObject({
        result: { secondFactor: { token: expect.any(String) } },
      });
      expect(gated.user).toBeUndefined();

      const exempt = yield* signInEnrolled({ layer: exemptFromSecondFactor("fedcm") });
      expect(exempt.user).toBeDefined();
    }),
  );
});

describe("the FedCM client", () => {
  it.live("falls back to the provider's redirect for a click, never for a page load", () =>
    Effect.gen(function* () {
      const rp = makeRp(makeIdp(), Option.none());
      expect(rp.client.fedCm.isSupported()).toBe(false);
      const visited: Array<string> = [];
      const navigate = (url: string) => void visited.push(url);
      const answer = yield* Effect.promise(() => rp.client.fedCm.signIn({ navigate }));
      expect(answer).toEqual({ type: "redirecting", url: "/sign-in/op" });
      expect(yield* refusalOf(() => rp.client.fedCm.signIn({ mode: "passive", navigate }))).toBe(
        "unsupported",
      );
      expect(
        yield* refusalOf(() => rp.client.fedCm.signIn({ providers: ["google"], navigate })),
      ).toBe("unsupported");
      expect(visited).toEqual(["/sign-in/op"]);
    }),
  );

  it.live("runs the browser's own prompt when none is given", () =>
    Effect.gen(function* () {
      const idp = makeIdp();
      yield* Effect.promise(() => idp.ready);
      const rp = makeRp(idp, Option.none());
      expect(rp.client.fedCm.isSupported()).toBe(false);

      const get = vi.fn<(options: FedCmPromptOptions) => Promise<Schema.Json>>();
      vi.stubGlobal("IdentityCredential", {});
      vi.stubGlobal("navigator", { credentials: { get } });
      yield* Effect.addFinalizer(() => Effect.sync(() => vi.unstubAllGlobals()));
      expect(rp.client.fedCm.isSupported()).toBe(true);

      // A prompt that ended empty, another kind of credential, and one with no token to send.
      get
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce({ type: "password" })
        .mockResolvedValueOnce({ token: 1 });
      yield* Effect.forEach(
        [1, 2, 3],
        () =>
          Effect.map(
            refusalOf(() => rp.client.fedCm.signIn()),
            (refusal) => expect(refusal).toBe("no-credential"),
          ),
        { concurrency: 1 },
      );

      // Browsers that offer one provider leave `configURL` out.
      get.mockImplementationOnce(async ({ identity: { providers } }) => ({
        token: await idp.assertion("rp", providers[0]?.nonce ?? ""),
      }));
      yield* Effect.promise(() => rp.client.fedCm.signIn());
      expect((yield* userOf(rp))?.name).toBe("Ada");
    }),
  );

  it.live("says why no sign-in ran", () =>
    Effect.gen(function* () {
      const rp = makeRp(
        makeIdp(),
        Option.some(() => Promise.resolve(Option.none())),
      );
      expect(rp.client.fedCm.isSupported()).toBe(true);
      expect(yield* refusalOf(() => rp.client.fedCm.signIn())).toBe("no-credential");
      expect(yield* refusalOf(() => rp.client.fedCm.signIn({ providers: ["nobody"] }))).toBe(
        "no-provider",
      );
      const off = createAuthClient({
        baseUrl: FIXTURE_ORIGIN,
        fetch: makeCookieJarFetch(makeServerFixture().handler),
      });
      expect(yield* refusalOf(() => off.fedCm.signIn())).toMatchObject({ status: 404 });
    }),
  );
});

describe("FedCmService.layer", () => {
  it.each<[string, ReadonlyArray<FedCmProvider>]>([
    ["one id twice", [PROVIDER, { ...PROVIDER, configUrl: "https://other.test/c.json" }]],
    ["one config twice", [PROVIDER, { ...PROVIDER, id: "again" }]],
    ["a config over http", [{ ...PROVIDER, configUrl: "http://op.test/c.json" }]],
  ])("dies on %s", (_name, providers) => {
    expect(() => makeServerFixture({ fedCm: { providers, fetch: globalThis.fetch } })).toThrow(
      FedCmConfigError,
    );
  });
});
