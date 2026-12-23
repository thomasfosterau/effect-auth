// Integration: the browser client's wallet calls against the real `Http.make`
// handler, over in-memory stores and a test wallet.
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { afterEach, assert, beforeAll, describe, expect, it, vi } from "vite-plus/test";
import * as DigitalCredentials from "../digitalcredentials/index.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { enrolledGate } from "../testing/SecondFactor.ts";
import {
  answerIso,
  deviceResponse,
  issueMdoc,
  makeTestIssuer,
  type TestIssuer,
  type TestMdoc,
} from "../testing/TestWallet.ts";
import {
  AuthClientError,
  createAuthClient,
  isReauthenticationRequired,
  WalletError,
  type WalletCredentials,
} from "./Client.ts";
import {
  FIXTURE_ORIGIN,
  makeCookieJarFetch,
  makeServerFixture,
  type ServerFixtureOptions,
} from "./testing/fixture.ts";

const NS = DigitalCredentials.MDL_NAMESPACE;
const encodeJson = Schema.encodeUnknownSync(Schema.fromJsonString(Schema.Json));
const PW = "password-123-strong";
const HOUR = 60 * 60 * 1000;
const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  Effect.runPromise(effect.pipe(PlatformCrypto.provide));

let issuer: TestIssuer;
let licence: TestMdoc;
let stranger: TestMdoc;

beforeAll(async () => {
  // Real time: the handler reads the wall clock.
  const now = DateTime.toEpochMillis(DateTime.nowUnsafe()) - HOUR;
  const issue = (from: TestIssuer) =>
    run(issueMdoc(from, { elements: { document_number: "DL-1", age_over_18: true } }));
  issuer = await run(makeTestIssuer(now));
  licence = await issue(issuer);
  stranger = await issue(await run(makeTestIssuer(now)));
});

const wallets = (options: ServerFixtureOptions = {}): ServerFixtureOptions => ({
  ...options,
  wallets: {
    verifier: {
      formats: [
        DigitalCredentials.mdoc({
          issuers: [{ id: "utopia", certificates: [issuer.root] }],
          revocation: "none",
        }),
      ],
      requests: {
        licence: {
          credentials: [
            DigitalCredentials.mdocCredential({
              id: "mdl",
              doctype: DigitalCredentials.MDL_DOCTYPE,
              claims: [[NS, "document_number"]],
              account: { subject: [[NS, "document_number"]] },
            }),
          ],
        },
      },
    },
  },
});

/** A wallet holding `held`, answering over ISO 18013-7. */
const walletOf = (held: () => TestMdoc, origin = FIXTURE_ORIGIN): WalletCredentials => ({
  get: async ({ requests }) => {
    const request = requests.find(({ protocol }) => protocol === "org-iso-mdoc");
    assert(request !== undefined, "the request offers ISO 18013-7");
    return Option.some(answerIso(request, origin, deviceResponse(held(), request, { origin })));
  },
});

const browserOf = (
  server: ReturnType<typeof makeServerFixture>,
  wallet: WalletCredentials = walletOf(() => licence),
) =>
  createAuthClient({
    baseUrl: FIXTURE_ORIGIN,
    fetch: makeCookieJarFetch(server.handler),
    wallet,
  });

type Server = ReturnType<typeof makeServerFixture>;
type Client = ReturnType<typeof createAuthClient>;

/** Sign `email` up in `client` and verify its address, as enrolling a credential needs. */
const signUpVerified = async (server: Server, client: Client, email: string) => {
  const result = await client.signUp({ email, password: PW });
  MutableHashMap.forEach(server.identifierRecords, (identifier, id) => {
    if (identifier.value === email) {
      MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });
    }
  });
  assert(result.user !== undefined, "the sign-up issued a session");
  return result.user;
};

/** Move every session's last proof an hour back. */
const ageSessions = (server: Server) =>
  MutableHashMap.forEach(server.sessions, (session, id) => {
    MutableHashMap.set(server.sessions, id, {
      ...session,
      attributes: {
        ...session.attributes,
        authenticatedAt: DateTime.toEpochMillis(session.createdAt) - HOUR,
      },
    });
  });

const rejectionOf = async (attempt: Promise<unknown>) => {
  const [outcome] = await Promise.allSettled([attempt]);
  assert(outcome.status === "rejected", "expected the promise to reject");
  return outcome.reason;
};

const statusOf = async (attempt: Promise<unknown>) => {
  const error = await rejectionOf(attempt);
  assert(error instanceof AuthClientError, `the server refused, not: ${String(error)}`);
  return error.status;
};

const prompt = { request: "licence" };

afterEach(() => vi.unstubAllGlobals());

describe("wallet credentials over HTTP", () => {
  it("links a licence, signs in with it, lists it and unlinks it", async () => {
    const server = makeServerFixture(wallets());
    const client = browserOf(server);
    const user = await signUpVerified(server, client, "ada@client.test");
    const link = await client.digitalCredentials.link(prompt);
    expect(link).toEqual({
      id: expect.any(String),
      userId: user.id,
      issuerId: "utopia",
      createdAt: expect.any(Number),
    });
    await client.signOut();

    const signedIn = await client.digitalCredentials.signIn({ ...prompt, rememberMe: true });
    expect(signedIn.user?.id).toBe(user.id);
    expect(Option.isSome(await client.getSession())).toBe(true);

    expect(await client.digitalCredentials.list()).toEqual([link]);
    await client.digitalCredentials.delete(link.id);
    expect(await client.digitalCredentials.list()).toEqual([]);
    expect(await statusOf(client.digitalCredentials.delete(link.id))).toBe(404);
  });

  it("answers 202 with a challenge, and no session, when a second factor is due", async () => {
    const server = makeServerFixture(wallets({ layer: enrolledGate([]) }));
    const client = browserOf(server);
    await signUpVerified(server, client, "gated@client.test");
    await client.digitalCredentials.link(prompt);
    await client.signOut();
    const result = await client.digitalCredentials.signIn(prompt);
    expect(result.secondFactor).toBeDefined();
    expect(Option.isNone(await client.getSession())).toBe(true);
  });

  it("answers every refused sign-in with one 401", async () => {
    const server = makeServerFixture(wallets());
    const refusal = async (wallet: WalletCredentials) => {
      const error = await rejectionOf(browserOf(server, wallet).digitalCredentials.signIn(prompt));
      assert(error instanceof AuthClientError, "the server refused");
      return [error.status, error.message, error.code];
    };
    const refused = [401, "Wallet sign-in failed", Option.some("unauthorized")];
    expect(await refusal(walletOf(() => licence))).toEqual(refused);
    expect(await refusal(walletOf(() => stranger))).toEqual(refused);
    expect(await refusal(walletOf(() => licence, "https://evil.example"))).toEqual(refused);
  });

  it("refuses to link what does not verify, and what another account holds", async () => {
    const server = makeServerFixture(wallets());
    const ada = browserOf(server);
    await signUpVerified(server, ada, "ada@client.test");
    await ada.digitalCredentials.link(prompt);
    const eve = browserOf(server);
    await signUpVerified(server, eve, "eve@client.test");
    expect(await statusOf(eve.digitalCredentials.link(prompt))).toBe(409);
    expect(await eve.digitalCredentials.list()).toEqual([]);
    const forger = browserOf(
      server,
      walletOf(() => stranger),
    );
    await forger.signIn({ email: "eve@client.test", password: PW });
    expect(await statusOf(forger.digitalCredentials.link(prompt))).toBe(400);
  });

  it("asks for a fresh proof to link, which a linked credential then gives", async () => {
    const server = makeServerFixture(wallets());
    const client = browserOf(server);
    await signUpVerified(server, client, "stale@client.test");
    const link = await client.digitalCredentials.link(prompt);
    ageSessions(server);
    expect(
      isReauthenticationRequired(await rejectionOf(client.digitalCredentials.delete(link.id))),
    ).toBe(true);
    expect(await client.digitalCredentials.reauthenticate(prompt)).toEqual({ status: true });
    await client.digitalCredentials.delete(link.id);
  });

  it("refuses a request for a policy it does not have, and one for no one", async () => {
    const server = makeServerFixture(wallets());
    const client = browserOf(server);
    expect(await statusOf(client.digitalCredentials.signIn({ request: "other" }))).toBe(400);
    expect(await statusOf(client.digitalCredentials.link(prompt))).toBe(401);
    expect(await statusOf(client.digitalCredentials.reauthenticate(prompt))).toBe(401);
    expect(await statusOf(client.digitalCredentials.list())).toBe(401);
  });

  it("answers 404 when wallet credentials are not mounted", async () => {
    const client = browserOf(makeServerFixture());
    expect(await statusOf(client.digitalCredentials.signIn(prompt))).toBe(404);
  });
});

describe("the browser's wallet", () => {
  it("is unsupported without the Digital Credentials API, before any request", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>();
    const client = createAuthClient({ baseUrl: FIXTURE_ORIGIN, fetch });
    expect(client.digitalCredentials.isSupported()).toBe(false);
    const error = await rejectionOf(client.digitalCredentials.signIn(prompt));
    expect(error).toBeInstanceOf(WalletError);
    expect(error).toMatchObject({ reason: "unsupported" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("is asked through navigator.credentials, its data an object or JSON text", async () => {
    const server = makeServerFixture(wallets());
    const linked = browserOf(server);
    const user = await signUpVerified(server, linked, "browser@client.test");
    await linked.digitalCredentials.link(prompt);

    const signal = new AbortController().signal;
    const asked: Array<unknown> = [];
    const wallet = walletOf(() => licence);
    vi.stubGlobal("DigitalCredential", vi.fn());
    vi.stubGlobal("navigator", {
      credentials: {
        get: async (options: {
          readonly digital: Pick<Parameters<WalletCredentials["get"]>[0], "requests">;
        }) => {
          asked.push(options);
          const answer = await wallet.get(options.digital);
          return Option.getOrNull(
            Option.map(answer, ({ protocol, data }) => ({
              protocol,
              data: encodeJson(data),
            })),
          );
        },
      },
    });
    const client = createAuthClient({
      baseUrl: FIXTURE_ORIGIN,
      fetch: makeCookieJarFetch(server.handler),
    });
    expect(client.digitalCredentials.isSupported()).toBe(true);
    const result = await client.digitalCredentials.signIn({ ...prompt, signal });
    expect(result.user?.id).toBe(user.id);
    expect(asked).toEqual([
      { digital: { requests: expect.any(Array) }, mediation: "required", signal },
    ]);
  });

  it.each([
    ["nothing", Option.none()],
    ["an error the wallet returned", Option.some({ protocol: "x", data: { error: "denied" } })],
    ["text that is no JSON", Option.some({ protocol: "x", data: "{" })],
  ])("rejects when the prompt ends with %s", async (_, answer) => {
    const server = makeServerFixture(wallets());
    const client = browserOf(server, { get: async () => answer });
    const error = await rejectionOf(client.digitalCredentials.signIn(prompt));
    expect(error).toMatchObject({ name: "WalletError", reason: "no-credential" });
  });
});
