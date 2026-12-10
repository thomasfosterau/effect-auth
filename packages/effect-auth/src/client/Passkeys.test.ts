// Integration: the browser client's passkey calls against the real `Http.make`
// handler, over in-memory stores and a software authenticator.
import * as DateTime from "effect/DateTime";
import * as MutableHashMap from "effect/MutableHashMap";
import { Base64Url } from "effect/encoding";
import * as Option from "effect/Option";
import { assert, describe, expect, it } from "vite-plus/test";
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

  it("refuses a passkey the server does not hold, as it refuses a bad signature", async () => {
    const { server, browser } = withServer();
    const authenticator = makeSoftAuthenticator({ origin: FIXTURE_ORIGIN });
    const client = browser(authenticator);
    await signUpVerified(server, client, "gone@client.test");
    const passkey = await client.passkeys.register();
    await client.passkeys.delete(passkey.id);

    expect(await statusOf(browser(authenticator).passkeys.signIn())).toBe(401);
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
