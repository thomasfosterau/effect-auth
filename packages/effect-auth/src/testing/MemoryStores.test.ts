import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { RateLimitStore } from "../RateLimit.ts";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import * as TestClock from "effect/testing/TestClock";
import { AccountActivityStore } from "../AccountActivityStore.ts";
import { ApiKeyStore } from "../ApiKey.ts";
import { ClientCertificateStore } from "../ClientCertificateStore.ts";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { Hooks } from "../Hooks.ts";
import { IdentifierStore, memoryIdentifierStore } from "../Identifier.ts";
import { JwtService } from "../Jwt.ts";
import { MultiFactorService } from "../multifactor/MultiFactor.ts";
import { ChallengeStore } from "../multifactor/WebAuthn.ts";
import { OtpSecondFactorService } from "../multifactor/OtpSecondFactor.ts";
import { GoogleProvider, OAuthService } from "../oauth/index.ts";
import {
  mcpProviderPreset,
  memoryOidcPushedRequestStore,
  OidcProviderService,
  OidcPushedRequestStore,
} from "../OidcProvider.ts";
import { PasswordHasher } from "../password/Password.ts";
import { testCryptoLayer } from "./TestCrypto.ts";
import { SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { memorySsoSessionStore, SsoSessionStore } from "../SsoSession.ts";
import { TrustedDeviceService } from "../TrustedDevice.ts";
import type * as Types from "../Types.ts";
import { UserStore } from "../UserStore.ts";
import { UserServiceStore } from "../User.ts";
import { EmailOtpStore } from "../email/EmailOtp.ts";
import { memoryOidcSessionClientStore, OidcSessionClientStore } from "../OidcLogout.ts";
import { GoogleOneTapNonceStoreKV, purgeExpiredKV } from "../KeyValueStores.ts";
import { KeyValueStore } from "effect/persistence";
import { MagicLinkStore } from "../MagicLink.ts";
import { memoryOrganizationDomainStore, OrganizationDomainStore } from "../Organization.ts";
import { PhoneOtpStore } from "../PhoneOtp.ts";
import * as Testing from "./index.ts";
import { runPromiseHttp } from "../testing/HttpClient.ts";

const register = <E, R>(
  suite: Testing.ConformanceSuite<E, R>,
  layer: () => Layer.Layer<R>,
): void => {
  describe(`${suite.contract} conformance over the memory store`, () => {
    Array.forEach(suite.cases, (testCase) => {
      it(testCase.name, () =>
        expect(
          Effect.runPromise(testCase.run.pipe(Effect.provide(layer()))),
        ).resolves.toBeUndefined(),
      );
    });
  });
};

const table = Testing.memoryUserTable();
register(Testing.sessionStoreConformance(), () =>
  Layer.succeed(SessionStore, Testing.memorySessionStore()),
);
register(
  Testing.userStoreConformance({
    seedUser: (user: Types.User) =>
      Effect.sync(() => void MutableHashMap.set(table.users, user.id, user)),
  }),
  () => Layer.succeed(UserStore, Testing.memoryUserStore(table)),
);
register(
  Testing.userServiceStoreConformance({
    seedUser: (user: Types.User) =>
      Effect.sync(() => void MutableHashMap.set(table.users, user.id, user)),
  }),
  () => Layer.succeed(UserServiceStore, Testing.memoryUserServiceStore(table)),
);
register(
  Testing.accountActivityStoreConformance({
    seedUser: (user: Types.User) =>
      Effect.sync(() => void MutableHashMap.set(table.users, user.id, user)),
  }),
  () => Layer.succeed(AccountActivityStore, Testing.memoryAccountActivityStore(table)),
);
register(Testing.apiKeyStoreConformance(), () =>
  Layer.succeed(ApiKeyStore, Testing.memoryApiKeyStore()),
);
register(Testing.identifierStoreConformance(), () =>
  Layer.succeed(IdentifierStore, memoryIdentifierStore()),
);
register(Testing.organizationDomainStoreConformance(), () =>
  Layer.succeed(OrganizationDomainStore, memoryOrganizationDomainStore()),
);
register(Testing.pendingMultiFactorStoreConformance(), () => Testing.memoryStores);
register(Testing.challengeStoreConformance(), () => Testing.memoryStores);
register(Testing.challengeStoreConformance(), () =>
  Layer.succeed(ChallengeStore, Testing.memoryChallengeStore()),
);
// `memoryStores` serves `EmailOtpStore` from `EmailOtpStoreKV`.
register(Testing.emailOtpStoreConformance(), () => Testing.memoryStores);
register(Testing.phoneOtpStoreConformance(), () =>
  Layer.succeed(PhoneOtpStore, Testing.memoryPhoneOtpStore()),
);
// The per-user deletes. `memoryStores` serves the email-verification
// and password-reset stores from `layerKVSingleProcess`.
register(Testing.oauthAccountStoreConformance(), () => Testing.memoryStores);
register(Testing.credentialStoreConformance(), () => Testing.memoryStores);
register(Testing.multiFactorStoreConformance(), () => Testing.memoryStores);
register(Testing.trustedDeviceStoreConformance(), () => Testing.memoryStores);
register(Testing.clientCertificateStoreConformance(), () =>
  Layer.succeed(ClientCertificateStore, Testing.memoryClientCertificateStore()),
);
register(Testing.oidcTokenStoreConformance(), () => Testing.memoryStores);
register(Testing.oidcConsentStoreConformance(), () => Testing.memoryStores);
register(Testing.oidcPushedRequestStoreConformance(), () =>
  Layer.succeed(OidcPushedRequestStore, memoryOidcPushedRequestStore()),
);
register(Testing.oidcSessionClientStoreConformance(), () =>
  Layer.succeed(OidcSessionClientStore, memoryOidcSessionClientStore()),
);
register(Testing.ssoSessionStoreConformance(), () =>
  Layer.succeed(SsoSessionStore, memorySsoSessionStore()),
);
register(Testing.emailVerificationStoreConformance(), () => Testing.memoryStores);
register(Testing.passwordResetStoreConformance(), () => Testing.memoryStores);
register(Testing.accountManagementStoreConformance(), () => Testing.memoryStores);
// The single-use consumes; `memoryStores` serves `MagicLinkStore` from `layerKVSingleProcess`.
register(Testing.magicLinkStoreConformance(), () => Testing.memoryStores);
register(Testing.oidcCodeStoreConformance(), () => Testing.memoryStores);
register(Testing.otpSecondFactorStoreConformance(), () => Testing.memoryStores);
register(Testing.tokenBucketStoreConformance(), () =>
  Layer.succeed(RateLimitStore, Testing.memoryRateLimitStore()),
);
register(Testing.googleOneTapNonceStoreConformance(), () =>
  GoogleOneTapNonceStoreKV.pipe(Layer.provide(KeyValueStore.layerMemory)),
);

const sessionConfig: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: 24 * 60 * 60 * 1000, idlePeriod: 60 * 60 * 1000 },
};

const services = Layer.mergeAll(
  EmailPasswordService.layer(),
  MultiFactorService.layer({ issuer: "Test" }),
  OtpSecondFactorService.layer({ sendOtp: () => Effect.void }),
  TrustedDeviceService.layer({ secret: Redacted.make("trusted-device-secret-0123456789abcdef") }),
  OAuthService.layer({
    google: GoogleProvider({
      clientId: "client",
      clientSecret: Redacted.make("secret"),
      redirectUri: "https://app.test/callback/google",
    }),
  }),
  OidcProviderService.layer(
    mcpProviderPreset({
      issuer: "https://app.test/api/auth",
      loginPage: "https://app.test/login",
      consentPage: "https://app.test/consent",
      dynamicRegistration: {
        initialAccessToken: Redacted.make("initial-access-token"),
      },
    }),
  ),
).pipe(
  Layer.provideMerge(JwtService.layer({ issuer: "https://app.test" })),
  Layer.provideMerge(SessionService.layer(sessionConfig)),
  Layer.provideMerge(
    Layer.mergeAll(Testing.memoryStores, PasswordHasher.layer(), Hooks.Default, testCryptoLayer),
  ),
);

const key = (id: string) => ({
  id,
  algorithm: "ES256" as const,
  publicKey: { kty: "EC", crv: "P-256", x: "", y: "" } as const,
  privateKey: "",
  createdAt: DateTime.makeUnsafe(0),
});

describe("memoryStores", () => {
  it.effect("builds the service graphs the docs examples need, and they run", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runPromiseHttp(
          Effect.gen(function* () {
            const emailPassword = yield* EmailPasswordService;
            const signedUp = yield* emailPassword.signUp({
              email: "ada@example.com",
              password: "correct horse battery staple",
            });
            const signedIn = yield* emailPassword.signIn({
              email: "ada@example.com",
              password: "correct horse battery staple",
            });
            const jwt = yield* JwtService;
            const { token } = yield* jwt.sign(signedIn.user);
            const claims = yield* jwt.verify(token);
            const users = yield* UserStore;

            return { signedUp, signedIn, claims, stored: yield* users.get(signedUp.user.id) };
          }).pipe(Effect.provide(services)),
        ),
      );

      expect(result.signedIn.user.id).toBe(result.signedUp.user.id);
      expect(result.signedIn.session?.userId).toBe(result.signedUp.user.id);
      expect(result.claims["sub"]).toBe(result.signedUp.user.id);
      expect(Option.getOrUndefined(result.stored)?.id).toBe(result.signedUp.user.id);
    }),
  );

  it.effect("starts empty on every build", () =>
    Effect.gen(function* () {
      const count = SessionStore.use((store) =>
        DateTime.now.pipe(
          Effect.flatMap((now) =>
            store.create({
              id: "s",
              userId: "u",
              createdAt: now,
              lastActivityAt: now,
              expiresAt: now,
              attributes: {},
            }),
          ),
          Effect.flatMap(() => store.listByUserId("u")),
          Effect.map((sessions) => sessions.length),
        ),
      );
      expect(yield* count.pipe(Effect.provide(Testing.memoryStores))).toBe(1);
      expect(yield* count.pipe(Effect.provide(Testing.memoryStores))).toBe(1);
    }),
  );

  it.effect("shares one user table across the user-writing stores", () =>
    Effect.gen(function* () {
      const shared = Testing.memoryUserTable();
      const emailPassword = Testing.memoryEmailPasswordStore(shared);
      const oauthUsers = Testing.memoryOAuthUserStore(shared);
      const accounts = Testing.memoryOAuthAccountStore(shared);
      const result = yield* Effect.gen(function* () {
        const { user } = yield* emailPassword.createUser({ name: "Ada" });
        assert(accounts.hasPassword !== undefined, "the memory store implements hasPassword");
        assert(oauthUsers.updateUser !== undefined, "the memory store implements updateUser");
        const before = yield* accounts.hasPassword(user.id);
        yield* emailPassword.setPasswordHash(user.id, "hash");

        return {
          user,
          before,
          after: yield* accounts.hasPassword(user.id),
          viaOAuth: yield* oauthUsers.getUser(user.id),
          viaUserStore: yield* Testing.memoryUserStore(shared).get(user.id),
          renamed: yield* oauthUsers.updateUser(user.id, { name: "Ada L." }),

          cleared: yield* emailPassword
            .clearPasswordHash(user.id)
            .pipe(Effect.andThen(emailPassword.getPasswordHash(user.id))),
        };
      });
      expect(result.before).toBe(false);
      expect(result.after).toBe(true);
      expect(result.viaOAuth).toEqual(result.user);
      expect(result.viaUserStore).toEqual(Option.some(result.user));
      expect(result.renamed.name).toBe("Ada L.");
      expect(Option.isNone(result.cleared)).toBe(true);
    }),
  );

  it.effect("the JWT key store makes the newest key active and lists them all", () =>
    Effect.gen(function* () {
      const store = Testing.memoryJwtKeyStore();
      const result = yield* Effect.gen(function* () {
        const empty = yield* store.getActive;
        yield* store.create(key("old"));
        yield* store.create(key("new"));

        return { empty, active: yield* store.getActive, listed: yield* store.list };
      });
      expect(Option.isNone(result.empty)).toBe(true);
      expect(Option.getOrUndefined(result.active)?.id).toBe("new");
      expect(result.listed.map((pair) => pair.id)).toEqual(["old", "new"]);
    }),
  );

  it.effect("purgeExpiredKV runs against its token stores", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        yield* TestClock.setTime(10_000);
        const links = yield* MagicLinkStore;
        const otps = yield* EmailOtpStore;
        yield* links.create({
          token: "old",
          email: "a@example.com",
          createdAt: DateTime.makeUnsafe(0),
          expiresAt: DateTime.makeUnsafe(1),
        });
        yield* otps.upsert({
          email: "a@example.com",
          otpHash: "hash",
          purpose: "sign-in",
          attempts: 0,
          createdAt: DateTime.makeUnsafe(0),
          expiresAt: DateTime.makeUnsafe(20_000),
        });
        const purged = yield* purgeExpiredKV;

        return {
          purged,
          link: yield* links.get("old"),
          otp: yield* otps.get("a@example.com", "sign-in"),
        };
      }).pipe(Effect.provide(Layer.merge(Testing.memoryStores, TestClock.layer())));
      expect(result.purged.magicLinks).toBe(1);
      expect(Array.reduce(Record.values(result.purged), 0, (sum, value) => sum + value)).toBe(1);
      expect(Option.isNone(result.link)).toBe(true);
      expect(Option.getOrUndefined(result.otp)?.expiresAt).toEqual(DateTime.makeUnsafe(20_000));
    }),
  );
});
