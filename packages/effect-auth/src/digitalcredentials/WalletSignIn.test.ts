import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import type * as Hooks from "../Hooks.ts";
import {
  type Identifier,
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
} from "../Identifier.ts";
import { type OAuthAccount, OAuthAccountStore } from "../oauth/OAuthAccount.ts";
import { memoryOidcJwtReplayStore, OidcJwtReplayStore } from "../OidcProvider.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { AUTHENTICATION_METHODS_ATTRIBUTE } from "../Reauthentication.ts";
import { ReauthenticationService } from "../ReauthenticationService.ts";
import { RootSecret } from "../RootSecret.ts";
import { CurrentSession } from "../SessionContext.ts";
import { SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { authenticateGate } from "../testing/AuthenticateGate.ts";
import {
  memoryOAuthAccountStore,
  memorySessionStore,
  memoryUserStore,
  memoryUserTable,
} from "../testing/MemoryStores.ts";
import { enrolledGate } from "../testing/SecondFactor.ts";
import { defaultSessionConfig } from "../testing/ServiceLayers.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { atTestEpoch, TEST_EPOCH } from "../testing/TestEpoch.ts";
import {
  answerOpenid4vp,
  issueSdJwt,
  makeTestIssuer,
  presentSdJwt,
  type TestIssuer,
  type TestSdJwt,
} from "../testing/TestWallet.ts";
import { fixtureUser } from "../testing/Users.ts";
import type * as Types from "../Types.ts";
import { UserStore } from "../UserStore.ts";
import * as DigitalCredentials from "./index.ts";

const { WalletSignInService } = DigitalCredentials;
const ORIGIN = "https://app.example";
const EMAIL = "ada@example.com";

const card = (
  claims: Array.NonEmptyReadonlyArray<
    DigitalCredentials.ClaimPath | DigitalCredentials.ClaimRequest
  >,
  account: DigitalCredentials.CredentialAccount,
) =>
  ({
    credentials: [
      DigitalCredentials.sdJwtVcCredential({
        id: "pid",
        types: ["https://credentials.example/pid"],
        claims,
        account,
      }),
    ],
  }) satisfies DigitalCredentials.RequestPolicy;

const requests = {
  identity: card([["number"], ["email"], { path: ["country"], retain: true }], {
    subject: [["number"]],
    email: ["email"],
  }),
  /** Finds an account by its email alone. */
  contact: card([["email"]], { email: ["email"] }),
  /** Finds no account. */
  age: card([["country"]], {}),
};

interface World {
  readonly ada: Types.User;
  readonly eve: Types.User;
  readonly links: MutableHashMap.MutableHashMap<string, OAuthAccount>;
  readonly attempts: Array<Hooks.AuthenticateAttempt>;
  readonly challenged: Array<string>;
  readonly issuer: TestIssuer;
}

const run = <A, E>(
  body: (
    world: World,
  ) => Effect.Effect<
    A,
    E,
    | DigitalCredentials.WalletSignInService
    | ReauthenticationService
    | SessionService
    | SessionStore
    | PlatformCrypto.Services
  >,
  options: {
    readonly config?: DigitalCredentials.WalletSignInConfig;
    readonly verified?: boolean;
    readonly gated?: boolean;
    readonly crypto?: Layer.Layer<RootSecret>;
    readonly world?: World;
  } = {},
) =>
  Effect.gen(function* () {
    yield* atTestEpoch;
    const world: World = options.world ?? {
      ada: fixtureUser({ name: "Ada" }),
      eve: fixtureUser({ name: "Eve" }),
      links: MutableHashMap.empty(),
      attempts: [],
      challenged: [],
      issuer: yield* PlatformCrypto.provide(makeTestIssuer(TEST_EPOCH)),
    };
    const table = memoryUserTable();
    const identifiers = MutableHashMap.empty<string, Identifier>();
    Array.forEach([world.ada, world.eve], (user) => {
      MutableHashMap.set(table.users, user.id, user);
      const identifier = makeIdentifier({
        userId: user.id,
        type: "email",
        value: user === world.ada ? EMAIL : "eve@example.com",
        verified: options.verified ?? true,
        now: DateTime.makeUnsafe(TEST_EPOCH),
      });
      MutableHashMap.set(identifiers, identifier.id, identifier);
    });
    const stores = Layer.mergeAll(
      Layer.succeed(UserStore, memoryUserStore(table)),
      Layer.succeed(SessionStore, memorySessionStore()),
      Layer.succeed(IdentifierStore, memoryIdentifierStore(identifiers)),
      Layer.succeed(OAuthAccountStore, memoryOAuthAccountStore(table, world.links)),
      Layer.sync(OidcJwtReplayStore, memoryOidcJwtReplayStore),
      authenticateGate(world.attempts, false),
      options.gated === true ? enrolledGate(world.challenged) : Layer.empty,
      testCryptoLayer,
    ).pipe(Layer.provideMerge(PlatformCrypto.layer));
    const secret = options.crypto ?? Layer.empty;
    const verifier = Layer.orDie(
      DigitalCredentials.DigitalCredentialVerifier.layer({
        origins: [ORIGIN],
        formats: [
          DigitalCredentials.sdJwtVc({
            issuers: [
              { id: "example", issuer: "https://issuer.example", jwks: [world.issuer.jwk] },
            ],
            revocation: "none",
          }),
        ],
        requests,
      }),
    );
    const layer = ReauthenticationService.layer.pipe(
      Layer.provideMerge(WalletSignInService.layer(options.config)),
      Layer.provideMerge(Layer.mergeAll(verifier, SessionService.layer(defaultSessionConfig))),
      Layer.provide(secret),
      Layer.provideMerge(stores),
    );
    return yield* Effect.provide(body(world), layer);
  });

const issue = (world: World, claims: Types.JsonObject = {}) =>
  issueSdJwt(world.issuer, {
    claims: { number: "PID-1", email: EMAIL, country: "UT", ...claims },
  });

/** Begin a request and answer it with `held`. */
const present = (
  held: TestSdJwt,
  options: { readonly request?: string } & (
    | { readonly purpose: "sign-in" }
    | { readonly purpose: "link" | "reauthenticate"; readonly userId: string }
  ),
) =>
  Effect.gen(function* () {
    const wallets = yield* WalletSignInService;
    const { state, requests: asked } = yield* wallets.begin(options.request ?? "identity", options);

    const request = Array.headNonEmpty(asked);
    const presented = presentSdJwt(held, request, { origin: ORIGIN, now: TEST_EPOCH });
    return [state, answerOpenid4vp(request, "pid", presented)] as const;
  });

const signIn = (held: TestSdJwt, request = "identity") =>
  Effect.gen(function* () {
    const wallets = yield* WalletSignInService;
    return yield* wallets.signIn(...(yield* present(held, { purpose: "sign-in", request })));
  });

const link = (userId: string, held: TestSdJwt) =>
  Effect.gen(function* () {
    const wallets = yield* WalletSignInService;
    return yield* wallets.link(userId, ...(yield* present(held, { purpose: "link", userId })));
  });

const failureOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(effect), (error) =>
    "reason" in error ? `${error._tag}:${String(error.reason)}` : error._tag,
  );

const UNBOUND = "DigitalCredentialError:unbound";
const LINKED = "DigitalCredentialError:linked";

/** Present a credential whose email is Ada's. */
const byEmail = (world: World) => Effect.flatMap(issue(world), (held) => signIn(held, "contact"));

const linkedSignIn = (world: World) =>
  Effect.gen(function* () {
    const held = yield* issue(world);
    yield* link(world.ada.id, held);

    return { result: yield* signIn(held), world };
  });

const freshSignIn = (world: World) => Effect.flatMap(issue(world), signIn);

/** Another current key, the test key now a previous one or gone. */
const rotated = (keepPrevious: boolean) =>
  Layer.effect(
    RootSecret,
    Effect.map(RootSecret, (held) =>
      RootSecret.of({
        key: () => Effect.succeed(new Uint8Array(32).fill(7)),
        ...(keepPrevious && {
          previousKeys: (purpose) => Effect.map(held.key(purpose), Array.of),
        }),
      }),
    ),
  ).pipe(Layer.provide(testCryptoLayer));

describe("wallet sign-in", () => {
  it.effect("signs in the account a credential is linked to, a renewed one included", () =>
    run((world) =>
      Effect.gen(function* () {
        const made = yield* link(world.ada.id, yield* issue(world));
        expect(made).toMatchObject({ userId: world.ada.id, issuerId: "example" });
        // A new credential of the same holder: another key, another signature.
        const result = yield* signIn(yield* issue(world));
        expect(result.user.id).toBe(world.ada.id);
        expect(result.session?.attributes[AUTHENTICATION_METHODS_ATTRIBUTE]).toEqual([
          "digital-credential",
        ]);
        expect(world.attempts.at(-1)).toEqual({
          method: "digital-credential",
          userId: world.ada.id,
        });
      }),
    ),
  );

  it.effect("refuses a credential no account is linked to, firing the gate unkeyed", () =>
    run((world) =>
      Effect.gen(function* () {
        yield* link(world.ada.id, yield* issue(world));
        expect(yield* failureOf(signIn(yield* issue(world, { number: "PID-2" })))).toBe(UNBOUND);
        expect(world.attempts).toEqual([{ method: "digital-credential" }]);
      }),
    ),
  );

  it.effect("refuses a presentation that does not verify, firing the gate unkeyed", () =>
    run((world) =>
      Effect.gen(function* () {
        const wallets = yield* WalletSignInService;
        const [state] = yield* present(yield* issue(world), { purpose: "sign-in" });
        const answer = { protocol: "openid4vp-v1-unsigned", data: { response: "a..b.c.d" } };
        expect(yield* failureOf(wallets.signIn(state, answer))).toBe(
          "DigitalCredentialError:decryption",
        );
        expect(world.attempts).toEqual([{ method: "digital-credential" }]);
      }),
    ),
  );

  it.effect("never reads an email unless the mapping says to", () =>
    run((world) =>
      Effect.gen(function* () {
        expect(yield* failureOf(signIn(yield* issue(world)))).toBe(UNBOUND);
        expect(yield* failureOf(signIn(yield* issue(world), "contact"))).toBe(
          "DigitalCredentialError:request",
        );
      }),
    ),
  );

  it.effect("maps by a verified email identifier, never an unverified one", () =>
    Effect.gen(function* () {
      const config = { mapping: ["email"] } as const;
      const user = yield* run(
        (world) => Effect.map(byEmail(world), (result) => [result.user.id, world.ada.id]),
        { config },
      );
      expect(user[0]).toBe(user[1]);
      expect(yield* run((world) => failureOf(byEmail(world)), { config, verified: false })).toBe(
        UNBOUND,
      );
    }),
  );

  it.effect("consults the second-factor gate unless configured to satisfy it", () =>
    Effect.gen(function* () {
      const gated = yield* run(linkedSignIn, { gated: true });
      expect(gated.result.session).toBeUndefined();
      expect(gated.result.secondFactor).toBeDefined();
      expect(gated.world.challenged).toEqual([gated.world.ada.id]);
      const exempt = yield* run(linkedSignIn, {
        gated: true,
        config: { satisfiesSecondFactor: true },
      });
      expect(exempt.result.session).toBeDefined();
      expect(exempt.world.challenged).toEqual([]);
    }),
  );

  it.effect("finds a link made under a previous root secret", () =>
    Effect.gen(function* () {
      const world = yield* run((made) =>
        Effect.gen(function* () {
          yield* link(made.ada.id, yield* issue(made));

          return made;
        }),
      );
      const user = yield* run(
        (again) => Effect.map(freshSignIn(again), (result) => result.user.id),
        {
          world,
          crypto: rotated(true),
        },
      );
      expect(user).toBe(world.ada.id);
      expect(
        yield* run((again) => failureOf(freshSignIn(again)), { world, crypto: rotated(false) }),
      ).toBe(UNBOUND);
    }),
  );
});

describe("linking", () => {
  it.effect("stores a digest and no claim", () =>
    run((world) =>
      Effect.gen(function* () {
        yield* link(world.ada.id, yield* issue(world));
        const now = DateTime.makeUnsafe(TEST_EPOCH);
        expect(Array.fromIterable(MutableHashMap.values(world.links))).toEqual([
          {
            id: expect.any(String),
            userId: world.ada.id,
            provider: "wallet:example",
            providerId: expect.stringMatching(/^[0-9a-f]{64}$/),
            accessToken: "",
            createdAt: now,
            updatedAt: now,
          },
        ]);
      }),
    ),
  );

  it.effect("is refused for a credential another account holds, and repeats for its own", () =>
    run((world) =>
      Effect.gen(function* () {
        const held = yield* issue(world);
        const first = yield* link(world.ada.id, held);
        expect(yield* failureOf(link(world.eve.id, held))).toBe(LINKED);
        expect(yield* link(world.ada.id, held)).toEqual(first);
      }),
    ),
  );

  it.effect("gives a credential presented twice at once to one account", () =>
    run((world) =>
      Effect.gen(function* () {
        const held = yield* issue(world);
        const outcomes = yield* Effect.all(
          [Effect.option(link(world.ada.id, held)), Effect.option(link(world.eve.id, held))],
          { concurrency: "unbounded" },
        );
        expect(Array.filter(outcomes, Option.isSome)).toHaveLength(1);
        expect(MutableHashMap.size(world.links)).toBe(1);
      }),
    ),
  );

  it.effect.each([[""], ["  "], [true]] as const)(
    "is refused when the claim naming the holder is %j",
    ([number]) =>
      run((world) =>
        Effect.gen(function* () {
          expect(yield* failureOf(link(world.ada.id, yield* issue(world, { number })))).toBe(
            "DigitalCredentialError:claims",
          );
        }),
      ),
  );

  it.effect("needs an account with a verified identifier", () =>
    run(
      (world) =>
        Effect.gen(function* () {
          expect(yield* failureOf(link(world.ada.id, yield* issue(world)))).toBe(
            "UnverifiedAccountError",
          );
        }),
      { verified: false },
    ),
  );

  it.effect("and unlinking need a recent session that is no impersonation", () =>
    run((world) =>
      Effect.gen(function* () {
        const wallets = yield* WalletSignInService;
        const sessions = yield* SessionService;
        const { session } = yield* sessions.createSession(world.ada.id);
        const made = yield* link(world.ada.id, yield* issue(world));
        const held = yield* issue(world, { number: "PID-9" });
        const as = (attributes: Types.Attributes, createdAt = session.createdAt) =>
          Effect.provideService(CurrentSession, {
            ...session,
            createdAt,
            attributes: { ...session.attributes, ...attributes },
          });
        const attempts = (provide: ReturnType<typeof as>) =>
          Effect.all(
            [
              failureOf(provide(link(world.ada.id, held))),
              failureOf(provide(wallets.unlink(world.ada.id, made.id))),
            ],
            { concurrency: 1 },
          );
        expect(yield* attempts(as({ impersonatedBy: "admin" }))).toEqual([
          "ImpersonationForbiddenError",
          "ImpersonationForbiddenError",
        ]);
        const old = DateTime.subtract(session.createdAt, { hours: 1 });
        expect(yield* attempts(as({ authenticatedAt: DateTime.toEpochMillis(old) }, old))).toEqual([
          "ReauthenticationRequiredError",
          "ReauthenticationRequiredError",
        ]);
      }),
    ),
  );

  it.effect("ends with unlink, by its owner alone", () =>
    run((world) =>
      Effect.gen(function* () {
        const wallets = yield* WalletSignInService;
        const held = yield* issue(world);
        const made = yield* link(world.ada.id, held);
        yield* wallets.unlink(world.eve.id, made.id);
        expect(yield* wallets.list(world.ada.id)).toEqual([made]);
        yield* wallets.unlink(world.ada.id, made.id);
        expect(yield* wallets.list(world.ada.id)).toEqual([]);
        expect(yield* failureOf(signIn(held))).toBe(UNBOUND);
      }),
    ),
  );
});

describe("a request", () => {
  it.effect("is refused when no credential of its policy could find an account", () =>
    run((world) =>
      Effect.gen(function* () {
        const wallets = yield* WalletSignInService;
        const refused = (request: string, purpose: "link" | "reauthenticate") =>
          failureOf(wallets.begin(request, { purpose, userId: world.ada.id }));
        expect(yield* refused("age", "reauthenticate")).toBe("DigitalCredentialError:request");
        expect(yield* refused("contact", "link")).toBe("DigitalCredentialError:request");
        expect(yield* refused("unknown", "link")).toBe("DigitalCredentialError:request");
      }),
    ),
  );
});

describe("what is kept", () => {
  it.effect("is told to onVerified, the claims marked retain alone", () =>
    Effect.gen(function* () {
      const seen: Array<DigitalCredentials.VerifiedWallet> = [];
      yield* run(
        (world) =>
          Effect.gen(function* () {
            const held = yield* issue(world);
            yield* link(world.ada.id, held);
            yield* signIn(held);
          }),
        { config: { onVerified: (wallet) => Effect.sync(() => void seen.push(wallet)) } },
      );
      expect(seen.map(({ purpose }) => purpose)).toEqual(["link", "sign-in"]);
      expect(seen[0]?.claims).toEqual([{ path: ["country"], value: "UT" }]);
    }),
  );
});

describe("step-up", () => {
  it.effect("records a linked credential as the session's last proof", () =>
    run((world) =>
      Effect.gen(function* () {
        const held = yield* issue(world);
        yield* link(world.ada.id, held);
        const { session } = yield* (yield* SessionService).createSession(world.ada.id);
        const [state, response] = yield* present(held, {
          purpose: "reauthenticate",
          userId: world.ada.id,
        });
        const reauthentication = yield* ReauthenticationService;
        yield* reauthentication.reauthenticate(session, {
          method: "digital-credential",
          state,
          response,
        });
        const stored = yield* (yield* SessionStore).get(session.id);
        expect(Option.getOrUndefined(stored)?.attributes).toMatchObject({
          [AUTHENTICATION_METHODS_ATTRIBUTE]: ["digital-credential"],
          authenticatedAt: TEST_EPOCH,
        });
      }),
    ),
  );

  it.effect("refuses a credential that is another account's, or no one's", () =>
    run((world) =>
      Effect.gen(function* () {
        const wallets = yield* WalletSignInService;
        const held = yield* issue(world);
        yield* link(world.eve.id, held);
        const userId = world.ada.id;
        const attempt = (credential: TestSdJwt) =>
          Effect.flatMap(present(credential, { purpose: "reauthenticate", userId }), (args) =>
            failureOf(wallets.check(userId, ...args)),
          );
        expect(yield* attempt(held)).toBe(UNBOUND);
        expect(yield* attempt(yield* issue(world, { number: "PID-3" }))).toBe(UNBOUND);
        expect(world.attempts).toEqual([
          { method: "digital-credential", userId },
          { method: "digital-credential", userId },
        ]);
      }),
    ),
  );
});
