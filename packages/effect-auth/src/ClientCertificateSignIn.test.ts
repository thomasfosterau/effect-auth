import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import { beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as ClientCertificate from "./ClientCertificate.ts";
import { type ClientCertificateBinding, ClientCertificateStore } from "./ClientCertificateStore.ts";
import type * as Hooks from "./Hooks.ts";
import {
  type Identifier,
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
} from "./Identifier.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { AUTHENTICATION_METHODS_ATTRIBUTE } from "./Reauthentication.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import * as SessionResolution from "./SessionResolution.ts";
import { authenticateGate } from "./testing/AuthenticateGate.ts";
import {
  memoryClientCertificateStore,
  memorySessionStore,
  memoryUserStore,
  memoryUserTable,
} from "./testing/MemoryStores.ts";
import { enrolledGate } from "./testing/SecondFactor.ts";
import { defaultSessionConfig } from "./testing/ServiceLayers.ts";
import { fixtureUser } from "./testing/Users.ts";
import {
  alternativeNames,
  basicConstraints,
  certificate,
  extendedKeyUsage,
  keyUsage,
  makeSigner,
  pem,
  type Signer,
} from "./testing/X509Builder.ts";
import type * as Types from "./Types.ts";
import { PHISHING_RESISTANT_ONLY_ATTRIBUTE } from "./UserStanding.ts";
import { UserStore } from "./UserStore.ts";
import { TEST_EPOCH, atTestEpoch } from "./testing/TestEpoch.ts";

const DAY = 24 * 60 * 60 * 1000;
// A fixed instant: the tests set the test clock to it.
const NOW = TEST_EPOCH;
const SECRET = "proxy-s3cret";
const UPN = "Ada.Lovelace@EXAMPLE.gov";

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  Effect.runPromise(effect.pipe(PlatformCrypto.provide));

let root: Signer;
let rootDer: Uint8Array;
let leafDer: Uint8Array;
let strangerDer: Uint8Array;

beforeAll(async () => {
  root = await run(makeSigner("Test Root CA"));
  const leaf = await run(makeSigner("ADA LOVELACE"));
  const stranger = await run(makeSigner("Stranger CA"));
  const issue = (
    issuer: Signer,
    subject: Signer,
    extensions: Parameters<typeof certificate>[0]["extensions"],
  ) =>
    run(
      certificate({
        subject,
        issuer,
        notBefore: NOW - DAY,
        notAfter: NOW + 365 * DAY,
        ...(extensions !== undefined && { extensions }),
      }),
    );
  rootDer = await issue(root, root, [basicConstraints(true), keyUsage(5, 6)]);
  const leafExtensions = [
    basicConstraints(false),
    keyUsage(0),
    extendedKeyUsage("1.3.6.1.5.5.7.3.2"),
    alternativeNames({ emails: ["ada@example.gov"], upn: UPN }),
  ];
  leafDer = await issue(root, leaf, leafExtensions);
  strangerDer = await issue(stranger, leaf, leafExtensions);
});

const forwarded = (der: Uint8Array): SessionResolution.CredentialSource =>
  SessionResolution.fromHeaders({
    "x-client-certificate": encodeURIComponent(pem(der)),
    "x-proxy-secret": SECRET,
  });

interface World {
  readonly ada: Types.User;
  readonly bindings: MutableHashMap.MutableHashMap<string, ClientCertificateBinding>;
  readonly identifiers: MutableHashMap.MutableHashMap<string, Identifier>;
  readonly attempts: Array<Hooks.AuthenticateAttempt>;
  readonly challenged: Array<string>;
}

const makeWorld = (
  options: {
    readonly email?: { readonly verified: boolean };
    readonly attributes?: Types.User["attributes"];
  } = {},
): World => {
  const ada = fixtureUser({
    name: "Ada",
    ...(options.attributes && { attributes: options.attributes }),
  });
  const identifiers = MutableHashMap.empty<string, Identifier>();
  if (options.email !== undefined) {
    const identifier = makeIdentifier({
      userId: ada.id,
      type: "email",
      value: "ada@example.gov",
      verified: options.email.verified,
      now: DateTime.makeUnsafe(NOW),
    });
    MutableHashMap.set(identifiers, identifier.id, identifier);
  }
  return { ada, bindings: MutableHashMap.empty(), identifiers, attempts: [], challenged: [] };
};

const servicesFor = (
  world: World,
  config: ClientCertificate.ClientCertificateSignInConfig = {},
  gated = false,
) => {
  const table = memoryUserTable();
  MutableHashMap.set(table.users, world.ada.id, world.ada);
  const stores = Layer.mergeAll(
    Layer.succeed(UserStore, memoryUserStore(table)),
    Layer.succeed(SessionStore, memorySessionStore()),
    Layer.succeed(IdentifierStore, memoryIdentifierStore(world.identifiers)),
    Layer.succeed(ClientCertificateStore, memoryClientCertificateStore(world.bindings)),
    authenticateGate(world.attempts, false),
    gated ? enrolledGate(world.challenged) : Layer.empty,
    PlatformCrypto.layer,
  );
  const verifier = ClientCertificate.ClientCertificateVerifier.layer({
    trustAnchors: [rootDer],
    forwarded: { proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) } },
    revocation: "none",
  });
  const sessions = SessionService.layer(defaultSessionConfig);
  return ClientCertificate.ClientCertificateSignInService.layer(config).pipe(
    Layer.provideMerge(Layer.mergeAll(verifier, sessions)),
    Layer.provideMerge(stores),
  );
};

const using = <A, E>(
  world: World,
  body: (
    service: typeof ClientCertificate.ClientCertificateSignInService.Service,
  ) => Effect.Effect<A, E>,
  config?: ClientCertificate.ClientCertificateSignInConfig,
  gated?: boolean,
) =>
  Effect.flatMap(ClientCertificate.ClientCertificateSignInService, body).pipe(
    Effect.provide(servicesFor(world, config, gated)),
  );

const failureOf = <A, E extends { readonly _tag: string }>(effect: Effect.Effect<A, E>) =>
  Effect.map(Effect.flip(effect), (error) =>
    "reason" in error ? `${error._tag}:${String(error.reason)}` : error._tag,
  );

describe("ClientCertificateSignInService", () => {
  it.effect("refuses a certificate bound to no one, firing the gate unkeyed", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      expect(yield* using(world, (service) => failureOf(service.signIn(forwarded(leafDer))))).toBe(
        "ClientCertificateError:unbound",
      );
      expect(world.attempts).toStrictEqual([{ method: "client-certificate" }]);
    }),
  );

  it.effect("refuses a certificate that does not verify, firing the gate unkeyed", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      expect(
        yield* using(world, (service) => failureOf(service.signIn(forwarded(strangerDer)))),
      ).toBe("ClientCertificateError:untrusted");
      expect(world.attempts).toStrictEqual([{ method: "client-certificate" }]);
    }),
  );

  it.effect("enrols the card by fingerprint, then signs its holder in", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      const result = yield* using(world, (service) =>
        Effect.gen(function* () {
          const binding = yield* service.enroll(world.ada.id, forwarded(leafDer), {
            name: "PIV",
          });
          expect(binding.kind).toBe("fingerprint");
          return yield* service.signIn(forwarded(leafDer));
        }),
      );
      expect(result.user.id).toBe(world.ada.id);
      expect(result.session?.attributes[AUTHENTICATION_METHODS_ATTRIBUTE]).toStrictEqual([
        "client-certificate",
      ]);
      expect(world.attempts.at(-1)).toStrictEqual({
        method: "client-certificate",
        userId: world.ada.id,
      });
    }),
  );

  it.effect("refuses to enrol a card on an account with no verified identifier", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: false } });
      expect(
        yield* using(world, (service) =>
          failureOf(service.enroll(world.ada.id, forwarded(leafDer))),
        ),
      ).toBe("UnverifiedAccountError");
    }),
  );

  it.effect("refuses to bind a card value another binding holds", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      expect(
        yield* using(world, (service) =>
          Effect.andThen(
            service.enroll(world.ada.id, forwarded(leafDer)),
            failureOf(service.enroll(world.ada.id, forwarded(leafDer))),
          ),
        ),
      ).toBe("ClientCertificateError:unbound");
    }),
  );

  it.effect("binds by UPN, lower-cased, when asked, and maps by it", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      const result = yield* using(
        world,
        (service) =>
          Effect.gen(function* () {
            const binding = yield* service.enroll(world.ada.id, forwarded(leafDer), {
              kind: "upn",
            });
            expect(binding.value).toBe(UPN.toLowerCase());
            return yield* service.signIn(forwarded(leafDer));
          }),
        { mapping: ["upn"] },
      );
      expect(result.user.id).toBe(world.ada.id);
    }),
  );

  it.effect("refuses to bind a kind the certificate does not carry", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      expect(
        yield* using(world, (service) =>
          failureOf(service.enroll(world.ada.id, forwarded(leafDer), { kind: "fasc-n" })),
        ),
      ).toBe("ClientCertificateError:ambiguous");
    }),
  );

  it.effect("maps by a verified email identifier, never an unverified one", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const verified = makeWorld({ email: { verified: true } });
      const signedIn = yield* using(verified, (service) => service.signIn(forwarded(leafDer)), {
        mapping: ["email"],
      });
      expect(signedIn.user.id).toBe(verified.ada.id);
      const unverified = makeWorld({ email: { verified: false } });
      expect(
        yield* using(unverified, (service) => failureOf(service.signIn(forwarded(leafDer))), {
          mapping: ["email"],
        }),
      ).toBe("ClientCertificateError:unbound");
    }),
  );

  it.effect("consults the second-factor gate unless the card satisfies it", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const gated = makeWorld({ email: { verified: true } });
      const challenged = yield* using(
        gated,
        (service) => service.signIn(forwarded(leafDer)),
        { mapping: ["email"] },
        true,
      );
      expect(challenged.session).toBeUndefined();
      expect(challenged.secondFactor).toBeDefined();
      expect(gated.challenged).toStrictEqual([gated.ada.id]);
      const exempt = makeWorld({ email: { verified: true } });
      const signedIn = yield* using(
        exempt,
        (service) => service.signIn(forwarded(leafDer)),
        { mapping: ["email"], satisfiesSecondFactor: true },
        true,
      );
      expect(signedIn.session).toBeDefined();
      expect(exempt.challenged).toStrictEqual([]);
    }),
  );

  it.effect("signs in an account that may only use a phishing-resistant method", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({
        email: { verified: true },
        attributes: { [PHISHING_RESISTANT_ONLY_ATTRIBUTE]: true },
      });
      const result = yield* using(world, (service) => service.signIn(forwarded(leafDer)), {
        mapping: ["email"],
      });
      expect(result.session).toBeDefined();
    }),
  );

  it.effect("removes only the user's own binding", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const world = makeWorld({ email: { verified: true } });
      const left = yield* using(world, (service) =>
        Effect.gen(function* () {
          const binding = yield* service.enroll(world.ada.id, forwarded(leafDer));
          yield* service.remove("someone-else", binding.id);
          const kept = yield* service.list(world.ada.id);
          yield* service.remove(world.ada.id, binding.id);

          return [kept.length, (yield* service.list(world.ada.id)).length];
        }),
      );
      expect(left).toStrictEqual([1, 0]);
      expect(Option.isNone(MutableHashMap.get(world.bindings, "missing"))).toBe(true);
    }),
  );
});
