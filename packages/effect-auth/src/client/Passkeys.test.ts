// Integration: the browser client's passkey calls against the real `Http.make`
// handler, over in-memory stores and a software authenticator.
import * as DateTime from "effect/DateTime";
import * as MutableHashMap from "effect/MutableHashMap";
import { Base64Url } from "effect/encoding";
import * as Option from "effect/Option";
import { afterEach, assert, describe, expect, it, vi } from "vite-plus/test";
import { enrolledGate } from "../testing/SecondFactor.ts";
import {
  AuthClientError,
  type AuthClientOptions,
  type AuthResult,
  PasskeyError,
  createAuthClient,
  isReauthenticationRequired,
} from "./Client.ts";
import {
  FIXTURE_ORIGIN,
  makeCookieJarFetch,
  makeServerFixture,
  makeSoftAuthenticator,
  type ServerFixtureOptions,
  type SoftAuthenticator,
} from "./testing/fixture.ts";

const PW = "password-123-strong";
const JSON_API = "application/vnd.api+json";

/** A server and a `browser(authenticator)` factory, each browser with its own cookie jar. */
const withServer = (options: ServerFixtureOptions = { passkeys: true }) => {
  const server = makeServerFixture(options);
  const browser = (
    authenticator: SoftAuthenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN }),
    fetch: AuthClientOptions["fetch"] = makeCookieJarFetch(server.handler),
  ) => createAuthClient({ baseUrl: FIXTURE_ORIGIN, fetch, credentials: authenticator });
  return { server, browser };
};

/** Sign `email` up in `client` and verify its address, as enrolling a credential needs. */
const signUpVerified = async (
  server: ReturnType<typeof makeServerFixture>,
  client: ReturnType<typeof createAuthClient>,
  email: string,
) => {
  const result = await client.signUp({ email, password: PW });
  MutableHashMap.forEach(server.identifierRecords, (identifier, id) => {
    if (identifier.value === email) {
      MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });
    }
  });
  assert(result.user !== undefined, "the sign-up issued a session");
  return result.user;
};

/** Sign `email` up in `client`, verified, and register a passkey for it there. */
const withPasskey = async (
  server: ReturnType<typeof makeServerFixture>,
  client: ReturnType<typeof createAuthClient>,
  email: string,
) => {
  const user = await signUpVerified(server, client, email);
  await client.passkeys.register();
  return user;
};

const rejectionOf = <E>(promise: Promise<unknown>, type: abstract new (...args: never) => E) =>
  promise.then(
    () => assert.fail("expected the promise to reject"),
    (error) =>
      error instanceof type ? error : assert.fail(`expected ${type.name}, got ${String(error)}`),
  );

const statusOf = (promise: Promise<unknown>) =>
  rejectionOf(promise, AuthClientError).then((error) => error.status);

const signedIn = (result: AuthResult) => {
  assert(result.user !== undefined, "the call issued a session");
  return result.user;
};

describe("passkey registration", () => {
  it("registers, lists, renames and deletes a passkey", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN, backupEligible: true });
    const client = browser(authenticator);
    const user = await signUpVerified(server, client, "keys@client.test");

    const passkey = await client.passkeys.register({ name: "Laptop" });
    expect(passkey).toMatchObject({ userId: user.id, name: "Laptop", backupEligible: true });
    expect(authenticator.credentials().map(({ id }) => id)).toStrictEqual([passkey.id]);
    // The user handle is the user id, so a usernameless sign-in names its account.
    expect(authenticator.credentials()[0]?.userHandle).toBe(
      Base64Url.encode(new TextEncoder().encode(user.id)),
    );

    expect(await client.passkeys.list()).toStrictEqual([passkey]);
    expect(await client.passkeys.rename(passkey.id, "Work laptop")).toStrictEqual({
      ...passkey,
      name: "Work laptop",
    });
    await client.passkeys.delete(passkey.id);
    expect(await client.passkeys.list()).toStrictEqual([]);
  });

  it("excludes the passkeys the account already holds", async () => {
    const { server, browser } = withServer();
    const client = browser();
    await signUpVerified(server, client, "twice@client.test");
    await client.passkeys.register();

    const refused = await rejectionOf(client.passkeys.register(), DOMException);
    expect(refused.name).toBe("InvalidStateError");
  });

  it("refuses an account with no verified address", async () => {
    const { browser } = withServer();
    const client = browser();
    await client.signUp({ email: "unproven@client.test", password: PW });

    const refused = await rejectionOf(client.passkeys.register(), AuthClientError);
    expect(refused.status).toBe(403);
    expect(Option.getOrUndefined(refused.code)).toBe("ACCOUNT_NOT_VERIFIED");
  });

  it("refuses a registration completed by another account", async () => {
    const { server, browser } = withServer();
    const ownerFetch = makeCookieJarFetch(server.handler);
    await signUpVerified(server, browser(undefined, ownerFetch), "owner@client.test");
    const ownerRegistration = await ownerFetch(`${FIXTURE_ORIGIN}/passkey-registrations`, {
      method: "POST",
      headers: { accept: JSON_API },
    });
    const ownerOptions = await ownerRegistration.text();

    // The thief's browser runs the ceremony over the owner's challenge.
    const thiefFetch = makeCookieJarFetch(server.handler);
    const thief = browser(undefined, async (input, init) => {
      const request = new Request(input, init);
      return new URL(request.url).pathname === "/passkey-registrations"
        ? new Response(ownerOptions, { status: 201, headers: { "content-type": JSON_API } })
        : thiefFetch(request);
    });
    await signUpVerified(server, thief, "thief@client.test");

    expect(await statusOf(thief.passkeys.register())).toBe(400);
    expect(MutableHashMap.size(server.passkeyCredentials)).toBe(0);
  });

  it("answers 404 when the server mounts no passkeys", async () => {
    const { server, browser } = withServer({});
    const client = browser();
    await signUpVerified(server, client, "off@client.test");

    expect(await statusOf(client.passkeys.list())).toBe(404);
    expect(await statusOf(client.passkeys.register())).toBe(404);
    expect(await statusOf(browser().passkeys.signIn())).toBe(404);
  });

  it("answers 401 without a session", async () => {
    const { browser } = withServer();

    expect(await statusOf(browser().passkeys.list())).toBe(401);
    expect(await statusOf(browser().passkeys.register())).toBe(401);
  });

  it("hides another user's passkey as a missing one", async () => {
    const { server, browser } = withServer();
    const owner = browser();
    await signUpVerified(server, owner, "mine@client.test");
    const passkey = await owner.passkeys.register();
    const stranger = browser();
    await signUpVerified(server, stranger, "yours@client.test");

    expect(await statusOf(stranger.passkeys.rename(passkey.id, "Mine now"))).toBe(404);
    expect(await statusOf(stranger.passkeys.delete(passkey.id))).toBe(404);
    expect(await owner.passkeys.list()).toStrictEqual([passkey]);
  });

  it("asks for a fresh sign-in before a change on an old session", async () => {
    const { server, browser } = withServer();
    const client = browser();
    const user = await signUpVerified(server, client, "stale@client.test");
    const passkey = await client.passkeys.register();
    MutableHashMap.forEach(server.sessions, (session, id) => {
      if (session.userId === user.id) {
        MutableHashMap.set(server.sessions, id, {
          ...session,
          attributes: {
            ...session.attributes,
            authenticatedAt: DateTime.toEpochMillis(DateTime.nowUnsafe()) - 30 * 60 * 1000,
          },
        });
      }
    });

    const refused = await rejectionOf(client.passkeys.delete(passkey.id), AuthClientError);
    expect(isReauthenticationRequired(refused)).toBe(true);
  });
});

describe("passkey sign-in", () => {
  it("signs a new browser in with the passkey", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const user = await withPasskey(server, browser(authenticator), "in@client.test");

    const client = browser(authenticator);
    expect(signedIn(await client.passkeys.signIn()).id).toBe(user.id);
    expect(Option.map(await client.getSession(), (current) => current.user.id)).toStrictEqual(
      Option.some(user.id),
    );
  });

  it("refuses a replayed assertion", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const setup = browser(authenticator);
    await signUpVerified(server, setup, "replay@client.test");
    await setup.passkeys.register();

    const bodies: Array<string> = [];
    const recording = makeCookieJarFetch(server.handler);
    const client = browser(authenticator, async (input, init) => {
      const request = new Request(input, init);
      if (request.method === "POST" && new URL(request.url).pathname === "/sessions") {
        bodies.push(await request.clone().text());
      }
      return recording(request);
    });
    signedIn(await client.passkeys.signIn());

    const replay = await server.handler(
      new Request(`${FIXTURE_ORIGIN}/sessions`, {
        method: "POST",
        headers: { "content-type": JSON_API },
        body: bodies[0] ?? "",
      }),
    );
    expect(replay.status).toBe(401);
    expect(replay.headers.getSetCookie()).toStrictEqual([]);
  });

  it("refuses a passkey the server does not hold, saying which refusal it is", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const client = browser(authenticator);
    await signUpVerified(server, client, "gone@client.test");
    const passkey = await client.passkeys.register();
    await client.passkeys.delete(passkey.id);

    const refused = await rejectionOf(browser(authenticator).passkeys.signIn(), AuthClientError);
    expect(refused.status).toBe(401);
    expect(refused.message).toBe("Passkey sign-in failed");
    expect(Option.getOrUndefined(refused.code)).toBe("PASSKEY_UNKNOWN");
  });

  it("lets a user-verified passkey stand for the second factor by default", async () => {
    const challenged: Array<string> = [];
    const { server, browser } = withServer({ passkeys: true, layer: enrolledGate(challenged) });
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const user = await withPasskey(server, browser(authenticator), "uv@client.test");

    expect(signedIn(await browser(authenticator).passkeys.signIn()).id).toBe(user.id);
    expect(challenged).toStrictEqual([]);
  });

  it("asks for the second factor after a passkey that did not verify the user", async () => {
    const challenged: Array<string> = [];
    const { server, browser } = withServer({
      passkeys: true,
      webAuthn: { userVerification: "preferred" },
      layer: enrolledGate(challenged),
    });
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const user = await withPasskey(server, browser(authenticator), "up@client.test");
    authenticator.setUserVerified(false);

    const client = browser(authenticator);
    const result = await client.passkeys.signIn();
    expect(result.user).toBeUndefined();
    expect(result.secondFactor).toBeDefined();
    expect(challenged).toStrictEqual([user.id]);
    expect(await client.getSession()).toStrictEqual(Option.none());
  });

  it("asks for the second factor after any passkey when configured to", async () => {
    const challenged: Array<string> = [];
    const { server, browser } = withServer({
      passkeys: { userVerifiedSkipsSecondFactor: false },
      layer: enrolledGate(challenged),
    });
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const user = await withPasskey(server, browser(authenticator), "strict@client.test");

    expect((await browser(authenticator).passkeys.signIn()).secondFactor).toBeDefined();
    expect(challenged).toStrictEqual([user.id]);
  });

  it("rejects with the browser's refusal when the authenticator holds no passkey", async () => {
    const { browser } = withServer();

    const refused = await rejectionOf(browser().passkeys.signIn(), DOMException);
    expect(refused.name).toBe("NotAllowedError");
  });
});

describe("passkeys without WebAuthn", () => {
  it("rejects with PasskeyError before any request", async () => {
    let requests = 0;
    const client = createAuthClient({
      baseUrl: FIXTURE_ORIGIN,
      fetch: async () => {
        requests += 1;
        return new Response(null, { status: 500 });
      },
    });

    const refused = await rejectionOf(client.passkeys.signIn(), PasskeyError);
    expect(refused.reason).toBe("unsupported");
    expect(await rejectionOf(client.passkeys.register(), PasskeyError)).toMatchObject({
      reason: "unsupported",
    });
    expect(requests).toBe(0);
    expect(await client.passkeys.isConditionalMediationAvailable()).toBe(false);
  });
});

const decode = (text: string) =>
  Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (character) =>
    character.charCodeAt(0),
  );

const text = (bytes: ArrayBuffer) => Base64Url.encode(new Uint8Array(bytes));

/** What a page's `PublicKeyCredential` was told, as `[method, argument]` pairs. */
type Signal = readonly [string, PasskeySignal];

/** The members the three signal methods take between them. */
interface PasskeySignal {
  readonly rpId: string;
  readonly userId?: string;
  readonly credentialId?: string;
  readonly allAcceptedCredentialIds?: ReadonlyArray<string>;
  readonly name?: string;
  readonly displayName?: string;
}

/** A browser whose `PublicKeyCredential` has the Signal API and `capabilities`. */
const stubPublicKeyCredential = (capabilities: Record<string, boolean> = {}) => {
  const signals: Array<Signal> = [];
  const record = (method: string) => async (signal: PasskeySignal) => {
    signals.push([method, signal]);
  };
  vi.stubGlobal(
    "PublicKeyCredential",
    Object.assign(() => {}, {
      getClientCapabilities: () => Promise.resolve(capabilities),
      signalAllAcceptedCredentials: record("signalAllAcceptedCredentials"),
      signalCurrentUserDetails: record("signalCurrentUserDetails"),
      signalUnknownCredential: record("signalUnknownCredential"),
    }),
  );
  return signals;
};

/** A `fetch` for a call that must send nothing. */
const noRequest: AuthClientOptions["fetch"] = () => assert.fail("no request expected");

const RP_ID = new URL(FIXTURE_ORIGIN).hostname;
const userHandle = (id: string) => Base64Url.encode(new TextEncoder().encode(id));

describe("password manager signals", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("tells the password manager which passkeys remain after a delete", async () => {
    const { server, browser } = withServer();
    const client = browser();
    const user = await signUpVerified(server, client, "signal@client.test");
    const passkey = await client.passkeys.register();

    const signals = stubPublicKeyCredential();
    await client.passkeys.delete(passkey.id);
    expect(signals).toStrictEqual([
      [
        "signalAllAcceptedCredentials",
        { rpId: RP_ID, userId: userHandle(user.id), allAcceptedCredentialIds: [] },
      ],
      [
        "signalCurrentUserDetails",
        {
          rpId: RP_ID,
          userId: userHandle(user.id),
          name: "signal@client.test",
          displayName: "signal@client.test",
        },
      ],
    ]);
  });

  it("names the accepted passkeys on demand", async () => {
    const { server, browser } = withServer();
    const client = browser();
    await signUpVerified(server, client, "sync@client.test");
    const first = await client.passkeys.register();

    const signals = stubPublicKeyCredential();
    await client.passkeys.syncWithAuthenticator();
    const [accepted] = signals;
    assert(accepted !== undefined);
    expect(accepted[1]).toMatchObject({
      allAcceptedCredentialIds: [first.id],
    });
  });

  it("deletes a passkey even when the password manager refuses the signal", async () => {
    const { server, browser } = withServer();
    const client = browser();
    await signUpVerified(server, client, "refused@client.test");
    const passkey = await client.passkeys.register();

    stubPublicKeyCredential();
    vi.spyOn(PublicKeyCredential, "signalAllAcceptedCredentials").mockRejectedValue(
      new TypeError("invalid"),
    );
    await client.passkeys.delete(passkey.id);
    expect(await client.passkeys.list()).toStrictEqual([]);
  });

  it("makes no request when the browser has no Signal API", async () => {
    const client = createAuthClient({
      baseUrl: FIXTURE_ORIGIN,
      fetch: noRequest,
    });
    await expect(client.passkeys.syncWithAuthenticator()).resolves.toBeUndefined();
  });

  it("tells the password manager to drop a passkey the server does not hold", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const client = browser(authenticator);
    await signUpVerified(server, client, "stale@client.test");
    const passkey = await client.passkeys.register();
    await client.passkeys.delete(passkey.id);

    const signals = stubPublicKeyCredential();
    expect(await statusOf(browser(authenticator).passkeys.signIn())).toBe(401);
    expect(signals).toStrictEqual([
      ["signalUnknownCredential", { rpId: RP_ID, credentialId: passkey.id }],
    ]);
  });

  it("keeps a passkey the server holds when its assertion is refused", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    await withPasskey(server, browser(authenticator), "kept@client.test");
    authenticator.setUserVerified(false);

    const signals = stubPublicKeyCredential();
    const refused = await rejectionOf(browser(authenticator).passkeys.signIn(), AuthClientError);
    expect(refused.status).toBe(401);
    expect(Option.getOrUndefined(refused.code)).not.toBe("PASSKEY_UNKNOWN");
    expect(signals).toStrictEqual([]);
  });
});

describe("passkey upgrade", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("adds a passkey without a prompt, which then signs in", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const client = browser(authenticator);
    const user = await signUpVerified(server, client, "upgrade@client.test");
    await client.signIn({ email: "upgrade@client.test", password: PW });
    stubPublicKeyCredential({ conditionalCreate: true });

    const upgraded = await client.passkeys.upgrade();
    expect(Option.map(upgraded, (passkey) => [passkey])).toStrictEqual(
      Option.some(await client.passkeys.list()),
    );
    expect(signedIn(await browser(authenticator).passkeys.signIn()).id).toBe(user.id);
  });

  it("answers none, without a request, when the browser cannot", async () => {
    const client = createAuthClient({
      baseUrl: FIXTURE_ORIGIN,
      fetch: noRequest,
    });
    expect(await client.passkeys.upgrade()).toStrictEqual(Option.none());
    stubPublicKeyCredential({ conditionalCreate: false });
    expect(await client.passkeys.upgrade()).toStrictEqual(Option.none());
    expect(await client.passkeys.capabilities()).toStrictEqual({ conditionalCreate: false });
  });

  it("answers none when the browser declines, and rejects any other failure", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const failing = (error: Error): SoftAuthenticator => ({
      ...authenticator,
      create: async () => {
        throw error;
      },
    });
    const fetch = makeCookieJarFetch(server.handler);
    await signUpVerified(server, browser(authenticator, fetch), "declined@client.test");
    stubPublicKeyCredential({ conditionalCreate: true });

    const declined = failing(new DOMException("no recent autofill", "NotAllowedError"));
    expect(await browser(declined, fetch).passkeys.upgrade()).toStrictEqual(Option.none());
    const broken = failing(new DOMException("bad relying party", "SecurityError"));
    const refused = await rejectionOf(browser(broken, fetch).passkeys.upgrade(), DOMException);
    expect(refused.name).toBe("SecurityError");
  });

  it("answers none when the authenticator already holds a passkey for the account", async () => {
    const { server, browser } = withServer();
    const client = browser();
    await withPasskey(server, client, "held@client.test");
    stubPublicKeyCredential({ conditionalCreate: true });

    expect(await client.passkeys.upgrade()).toStrictEqual(Option.none());
    expect(await client.passkeys.list()).toHaveLength(1);
  });
});

describe("WebAuthn options", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("hands the server's hints to both ceremonies", async () => {
    const { server, browser } = withServer({
      passkeys: true,
      webAuthn: { hints: ["security-key"] },
    });
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const seen: Array<unknown> = [];
    const client = browser({
      ...authenticator,
      create: (options) => {
        seen.push(options.publicKey);
        return authenticator.create(options);
      },
      get: (options) => {
        seen.push(options.publicKey);
        return authenticator.get(options);
      },
    });
    await signUpVerified(server, client, "hints@client.test");
    await client.passkeys.register();
    await client.passkeys.signIn();
    const hints = ["security-key"];
    expect(seen).toMatchObject([{ hints }, { hints }]);
  });

  it("records PRF support and never sends a PRF output", async () => {
    const { server, browser } = withServer({ passkeys: true, webAuthn: { prf: true } });
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN, prf: true });
    const bodies: Array<string> = [];
    const recording = makeCookieJarFetch(server.handler);
    const client = browser(
      {
        ...authenticator,
        create: async (options) =>
          Option.map(await authenticator.create(options), (attestation) => ({
            ...attestation,
            getClientExtensionResults: () => ({
              prf: { enabled: true, results: { first: new TextEncoder().encode("prf-output") } },
            }),
          })),
      },
      async (input, init) => {
        const request = new Request(input, init);
        bodies.push(await request.clone().text());
        return recording(request);
      },
    );
    await signUpVerified(server, client, "prf@client.test");

    expect(await client.passkeys.register()).toMatchObject({ prfEnabled: true });
    expect(bodies.join("\n")).toContain('"prfEnabled":true');
    expect(bodies.join("\n")).not.toContain("results");
  });

  it("uses the browser's own JSON parsers when it has them", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const parsed: Array<string> = [];
    vi.stubGlobal(
      "PublicKeyCredential",
      Object.assign(() => {}, {
        parseCreationOptionsFromJSON: (options: PublicKeyCredentialCreationOptionsJSON) => {
          parsed.push("create");
          return {
            ...options,
            challenge: decode(options.challenge),
            user: { ...options.user, id: decode(options.user.id) },
            excludeCredentials: [],
          };
        },
        parseRequestOptionsFromJSON: (options: PublicKeyCredentialRequestOptionsJSON) => {
          parsed.push("get");
          return { ...options, challenge: decode(options.challenge), allowCredentials: [] };
        },
      }),
    );
    const client = browser(authenticator);
    const user = await withPasskey(server, client, "json@client.test");
    expect(signedIn(await client.passkeys.signIn()).id).toBe(user.id);
    expect(parsed).toStrictEqual(["create", "get"]);
  });

  it("prefers a credential's own toJSON", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const opaque = new ArrayBuffer(0);
    const client = browser({
      ...authenticator,
      create: async (options) =>
        Option.map(await authenticator.create(options), ({ rawId, response }) => ({
          rawId: opaque,
          response: { attestationObject: opaque, clientDataJSON: opaque },
          toJSON: () => ({
            id: text(rawId),
            response: {
              attestationObject: text(response.attestationObject),
              clientDataJSON: text(response.clientDataJSON),
            },
          }),
        })),
      get: async (options) =>
        Option.map(await authenticator.get(options), ({ rawId, response }) => ({
          rawId: opaque,
          response: { authenticatorData: opaque, clientDataJSON: opaque, signature: opaque },
          toJSON: () => ({
            id: text(rawId),
            response: {
              authenticatorData: text(response.authenticatorData),
              clientDataJSON: text(response.clientDataJSON),
              signature: text(response.signature),
            },
          }),
        })),
    });
    const user = await withPasskey(server, client, "to-json@client.test");
    expect(signedIn(await client.passkeys.signIn()).id).toBe(user.id);
  });
});

const wellKnown = (server: ReturnType<typeof makeServerFixture>) =>
  server.handler(new Request(`${FIXTURE_ORIGIN}/.well-known/webauthn`));

describe("related origins", () => {
  it("lists them as the plain JSON a browser reads", async () => {
    const { server } = withServer({
      passkeys: true,
      webAuthn: { relatedOrigins: ["https://example.com.au", "https://example.de"] },
    });
    const response = await wellKnown(server);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toMatch(/^application\/json\b/);
    expect(response.headers.get("cache-control")).toBe("public, max-age=3600");
    expect(await response.json()).toStrictEqual({
      origins: ["https://example.com.au", "https://example.de"],
    });
  });

  it("answers 404 when none are configured, or no passkeys are mounted", async () => {
    expect((await wellKnown(withServer().server)).status).toBe(404);
    expect((await wellKnown(withServer({}).server)).status).toBe(404);
  });
});
