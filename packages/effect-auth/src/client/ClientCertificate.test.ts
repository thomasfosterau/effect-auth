// Integration: smartcard sign-in through `POST /sessions` against the real
// `Http.make` handler, the proxy's forwarded certificate added to each request.
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import { assert, beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { enrolledGate } from "../testing/SecondFactor.ts";
import {
  alternativeNames,
  basicConstraints,
  certificate,
  keyUsage,
  makeSigner,
  pem,
} from "../testing/X509Builder.ts";
import { AuthClientError, createAuthClient } from "./Client.ts";
import {
  FIXTURE_ORIGIN,
  makeCookieJarFetch,
  makeServerFixture,
  type ServerFixtureOptions,
} from "./testing/fixture.ts";

const DAY = 24 * 60 * 60 * 1000;
const NOW = DateTime.toEpochMillis(DateTime.nowUnsafe());
const SECRET = "proxy-s3cret";
const EMAIL = "ada@example.gov";
const PW = "password-123-strong";

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  Effect.runPromise(effect.pipe(PlatformCrypto.provide));

let rootDer: Uint8Array;
let leafDer: Uint8Array;

beforeAll(async () => {
  const root = await run(makeSigner("Test Root CA"));
  const leaf = await run(makeSigner("ADA LOVELACE"));
  const valid = { notBefore: NOW - DAY, notAfter: NOW + 365 * DAY };
  rootDer = await run(
    certificate({
      subject: root,
      issuer: root,
      ...valid,
      extensions: [basicConstraints(true), keyUsage(5, 6)],
    }),
  );
  leafDer = await run(
    certificate({
      subject: leaf,
      issuer: root,
      ...valid,
      extensions: [basicConstraints(false), keyUsage(0), alternativeNames({ emails: [EMAIL] })],
    }),
  );
});

const smartcards = (): ServerFixtureOptions => ({
  clientCertificates: {
    verifier: {
      trustAnchors: [rootDer],
      forwarded: { proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) } },
      revocation: "none",
    },
    signIn: { mapping: ["email"] },
  },
});

/** A browser behind the proxy: every request carries `headers` beside the cookie jar's. */
const browserBehindProxy = (
  server: ReturnType<typeof makeServerFixture>,
  headers: Record<string, string>,
) => {
  const jar = makeCookieJarFetch(server.handler);
  return createAuthClient({
    baseUrl: FIXTURE_ORIGIN,
    fetch: (input, init) => {
      const request = new Request(input, init);
      Record.toEntries(headers).forEach(([name, value]) => request.headers.set(name, value));
      return jar(request);
    },
  });
};

const withCard = (secret = SECRET) => ({
  "x-client-certificate": encodeURIComponent(pem(leafDer)),
  "x-proxy-secret": secret,
});

/** Sign `EMAIL` up through `client`, verify it, and sign out again. */
const signUpVerified = async (
  server: ReturnType<typeof makeServerFixture>,
  client: ReturnType<typeof createAuthClient>,
) => {
  const result = await client.signUp({ email: EMAIL, password: PW });
  MutableHashMap.forEach(server.identifierRecords, (identifier, id) => {
    if (identifier.value === EMAIL) {
      MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });
    }
  });
  await client.signOut();
  assert(result.user !== undefined, "the sign-up issued a session");
  return result.user;
};

const statusOf = async (attempt: Promise<unknown>) => {
  const error = await attempt.then(
    () => undefined,
    (cause: unknown) => cause,
  );
  assert(error instanceof AuthClientError, "the call failed");
  return error.status;
};

describe("POST /sessions with a client certificate", () => {
  it.effect("signs the card's holder in with a session cookie", () =>
    Effect.gen(function* () {
      const server = makeServerFixture(smartcards());
      const client = browserBehindProxy(server, withCard());
      const user = yield* Effect.promise(() => signUpVerified(server, client));
      const result = yield* Effect.promise(() => client.signInClientCertificate());
      expect(result.user?.id).toBe(user.id);
      const session = yield* Effect.promise(() => client.getSession());
      expect(Option.map(session, (current) => current.user.id)).toStrictEqual(Option.some(user.id));
    }),
  );

  it.effect("answers 202 with a challenge, and no session, when a second factor is due", () =>
    Effect.gen(function* () {
      const server = makeServerFixture({ ...smartcards(), layer: enrolledGate([]) });
      const client = browserBehindProxy(server, withCard());
      yield* Effect.promise(() => signUpVerified(server, client));
      const result = yield* Effect.promise(() => client.signInClientCertificate());
      expect(result.secondFactor).toBeDefined();
      expect(Option.isNone(yield* Effect.promise(() => client.getSession()))).toBe(true);
    }),
  );

  it.effect("answers 401 alike for no certificate, a wrong proxy secret and an unbound card", () =>
    Effect.gen(function* () {
      const server = makeServerFixture(smartcards());
      expect(
        yield* Effect.promise(() =>
          statusOf(browserBehindProxy(server, {}).signInClientCertificate()),
        ),
      ).toBe(401);
      expect(
        yield* Effect.promise(() =>
          statusOf(browserBehindProxy(server, withCard("wrong")).signInClientCertificate()),
        ),
      ).toBe(401);
      expect(
        yield* Effect.promise(() =>
          statusOf(browserBehindProxy(server, withCard()).signInClientCertificate()),
        ),
      ).toBe(401);
    }),
  );

  it.effect("answers 404 when smartcard sign-in is not mounted", () =>
    Effect.gen(function* () {
      const server = makeServerFixture();
      expect(
        yield* Effect.promise(() =>
          statusOf(browserBehindProxy(server, withCard()).signInClientCertificate()),
        ),
      ).toBe(404);
    }),
  );
});
