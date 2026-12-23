import { memoryUserUpdates } from "../testing/MemoryStores.ts";
import { sha256Hex } from "../testing/Sha256.ts";
import { testRootSecretLayer } from "../testing/RootSecret.ts";
import {
  assert,
  describe,
  expect,
  vi,
  beforeEach,
  afterEach,
  onTestFinished,
} from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Order from "effect/Order";
import * as Path from "effect/Path";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Arr from "effect/Array";
import { RateLimiter as PersistenceRateLimiter } from "effect/persistence";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Schema from "effect/Schema";
import { Etag, FetchHttpClient, HttpPlatform, HttpRouter } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import { Base64Url } from "effect/encoding";
import { BEARER_TOKEN_HEADER, type AuthServices } from "./HttpServer.ts";
import * as HttpServer from "./HttpServer.ts";
import { MAX_IDENTIFIER_LENGTH, MAX_NAME_LENGTH } from "./HttpApiSchema.ts";
import * as HttpClient from "./HttpClient.ts";
import * as HttpSubpath from "./index.ts";
import * as Root from "../index.ts";
import { SessionStore } from "../SessionStore.ts";
import { UserStore } from "../UserStore.ts";
import { SessionService } from "../SessionService.ts";
import { type AuthLifecycleConfig, AuthLifecycleService } from "../AuthLifecycle.ts";
import {
  type EmailPasswordConfig,
  EmailPasswordService,
  EmailPasswordStore,
} from "../email/EmailPassword.ts";
import { PasswordHasher } from "../password/Password.ts";
import * as Password from "../password/Password.ts";
import {
  EmailVerificationStore,
  type EmailVerification,
  EmailVerificationService,
} from "../email/EmailVerification.ts";
import {
  PasswordResetStore,
  PasswordResetUserStore,
  type PasswordResetToken,
  PasswordResetService,
} from "../password/PasswordReset.ts";
import { UserServiceStore, UserService } from "../User.ts";
import { composePlugins, Hooks, makePlugin } from "../Hooks.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "../Identifier.ts";
import {
  MagicLinkStore,
  MagicLinkUserStore,
  type MagicLinkToken,
  MagicLinkService,
} from "../MagicLink.ts";
import {
  EmailOtpStore,
  EmailOtpUserStore,
  type EmailOtpPurpose,
  type EmailOtpRecord,
  EmailOtpService,
} from "../email/EmailOtp.ts";
import {
  PendingMultiFactorStore,
  MultiFactorGateLayer,
  MultiFactorStore,
  type PendingMultiFactor,
  type MultiFactorRecord,
  MultiFactorService,
} from "../multifactor/MultiFactor.ts";
import {
  AccountManagementStore,
  type AccountToken,
  AccountManagementService,
} from "../AccountManagement.ts";
import { ReauthenticationService } from "../ReauthenticationService.ts";
import { AnonymousUserStore, AnonymousService } from "../Anonymous.ts";
import {
  PhoneOtpStore,
  PhoneOtpUserStore,
  type PhoneOtpPurpose,
  type PhoneOtpRecord,
  PhoneOtpService,
} from "../PhoneOtp.ts";
import { UsernameService } from "../Username.ts";
import { DeviceAuthorizationStore, DeviceAuthorizationService } from "../DeviceAuthorization.ts";
import { generateHotp, generateTotp } from "../multifactor/Otp.ts";
import type * as Types from "../Types.ts";
import { ClientIP, type TrustedProxyConfig } from "../ClientIP.ts";
import {
  CaptchaError,
  PwnedPasswordError,
  ClientAddressConfigError,
  EmailVerificationError,
  RateLimiterConfigError,
  ServicesBuildPendingError,
  SessionConfigError,
  SignUpAttributesConfigError,
} from "../Errors.ts";
import { IPRateLimitPlugin } from "../plugins/IPRateLimit.ts";
import { rateLimiterPersistenceLayer } from "../RateLimitPersistence.ts";
import { NormalizeEmailPlugin } from "../plugins/NormalizeEmail.ts";
import { AuthApi } from "./HttpApi.ts";
import {
  RateLimiter,
  RateLimitStore,
  type RateLimitEntry,
  type TokenBucketState,
} from "../RateLimit.ts";
import { verifySequences, wrongCode } from "../testing/Passwordless.ts";
import { expectSpecJson } from "../testing/WireFormat.ts";
import { inlineDeliveryScheduler } from "../testing/Delivery.ts";
import { EmailSender } from "../Delivery.ts";
import {
  memoryMultiFactorStore,
  memoryOtpFailures,
  memoryRateLimitStore,
} from "../testing/MemoryStores.ts";
import { memoryDeviceAuthorizationStore, memorySessionStore } from "../testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { asSameOriginBrowser } from "../testing/SameOriginBrowser.ts";

const HOUR = 60 * 60 * 1000;
const SESSION_CONFIG: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: HOUR, idlePeriod: HOUR },
};
const PW = "password-123-strong";
const PW2 = "new-password-456";

// One shared (stateless) hasher; low scrypt cost keeps the suite fast while
// still exercising real hashing end to end.
const hasher = Password.pbkdf2Hasher({ iterations: 1000 });

interface Fixture {
  /** The base `AuthServices` layer (no optional features). */
  readonly services: Layer.Layer<AuthServices>;
  /** Base layer + magic link, email OTP, multi-factor (and the 2FA gate). */
  readonly featureServices: Layer.Layer<AuthServices>;
  /** `featureServices` with no `RateLimiter`, for the build check. */
  readonly featureServicesWithoutRateLimiter: Layer.Layer<AuthServices>;
  readonly sentVerificationTokens: string[];
  readonly sentResetTokens: string[];
  readonly sentMagicLinkTokens: string[];
  readonly sentOtps: Array<{ email: string; otp: string; purpose: EmailOtpPurpose }>;
  readonly sentChangeEmail: Array<{ newEmail: string; token: string }>;
  readonly sentEmailChangeNotices: Array<{ oldEmail: string; newEmail: string }>;
  readonly sentDeleteTokens: string[];
  readonly beforeDeleteCalls: string[];
  readonly sentPhoneOtps: Array<{ phoneNumber: string; otp: string; purpose: PhoneOtpPurpose }>;
  /** Register a verified `username` identifier for the username sign-in tests. */
  readonly registerUsername: (userId: string, username: string) => void;
  /** Register a verified `phone` identifier for the phone OTP tests. */
  readonly registerPhone: (userId: string, phoneNumber: string) => void;
  /**
   * Store `user` as given, holding `email` unverified, as a sign-up whose
   * verification never completed leaves it.
   */
  readonly seedUnverifiedEmailUser: (user: Types.User, email: string) => void;
  /** Mark the email identifier `email` verified, as following its verification link would. */
  readonly verifyAddress: (email: string) => void;
  /** Number of session-store `get` reads so far (for the cookie-cache tests). */
  readonly sessionStoreReads: () => number;
  /** The email-verification records stored so far. */
  readonly verificationRecords: () => ReadonlyArray<EmailVerification>;
  /** Whether a user row with this id exists. */
  readonly userExists: (userId: string) => boolean;
  /** Drop every stored password hash, as the first proof of an address does for its account. */
  readonly clearPasswords: () => void;
  /** Rewrite every stored session, as time or another flow would (a stale `createdAt`, an impersonation mark). */
  readonly editSessions: (edit: (session: Types.Session) => Types.Session) => void;
}

const phoneKey = (phone: string, purpose: PhoneOtpPurpose) => `${phone}:${purpose}`;

const otpKey = (email: string, purpose: EmailOtpPurpose) => `${purpose}:${email}`;

/**
 * A fully functional fixture: real service implementations over shared
 * in-memory stores. Outbound email is captured into arrays so tests can
 * complete token/OTP roundtrips.
 */
const makeFixture = (
  options: {
    /** The `Hooks` stack in `services`. Default `Hooks.Unthrottled`. */
    readonly hooks?: Layer.Layer<Hooks>;
    /** Build the device service with `allowMissingRateLimiter: true`. */
    readonly deviceAllowMissingRateLimiter?: boolean;
    /** Shared config for the magic-link, email OTP and phone OTP services. */
    readonly passwordless?: {
      readonly disableSignUp: boolean;
      readonly resendCooldown?: number;
    };
    /** The email and phone OTP services' `requesterBinding`. Default off. */
    readonly otpRequesterBinding?: boolean;
    /** The `EmailVerificationService` `resendCooldown`. Default the service's 60 s. */
    readonly verificationResendCooldown?: number;
    /** Replaces the `EmailVerificationService` send, which records the token by default. */
    readonly verificationSendEmail?: (
      to: string,
      token: string,
    ) => Effect.Effect<void, EmailVerificationError>;
    /** The `EmailPasswordService` config. Default `{}`. */
    readonly emailPassword?: EmailPasswordConfig;
    /** The `AuthLifecycleService` config. Default `{}`. */
    readonly lifecycle?: AuthLifecycleConfig;
    /**
     * Replace the `EmailPasswordStore`, given the fixture's own and a way to
     * create users and email identifiers in the fixture's shared state.
     */
    readonly emailPasswordStore?: (
      base: typeof EmailPasswordStore.Service,
      state: {
        readonly createUser: (input: { readonly name?: string }) => Types.User;
        readonly claimEmail: (userId: string, email: string) => void;
        readonly nextUserId: () => string;
      },
    ) => typeof EmailPasswordStore.Service;
  } = {},
): Fixture => {
  const passwordless =
    options.passwordless === undefined
      ? {}
      : {
          disableSignUp: options.passwordless.disableSignUp,
          ...(options.passwordless.resendCooldown !== undefined && {
            resendCooldown: options.passwordless.resendCooldown,
          }),
        };
  const codeBinding =
    options.otpRequesterBinding === undefined
      ? {}
      : { requesterBinding: options.otpRequesterBinding };
  // --- shared in-memory state -----------------------------------------------
  const usersById = MutableHashMap.empty<string, Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const passwordHashes = MutableHashMap.empty<string, string>();
  const sessions = MutableHashMap.empty<string, Types.Session>();
  const verifications = MutableHashMap.empty<string, EmailVerification>();
  const resets = MutableHashMap.empty<string, PasswordResetToken>();
  let userSeq = 0;
  let sessionStoreReads = 0;

  const sentVerificationTokens: string[] = [];
  const sentResetTokens: string[] = [];
  const sentMagicLinkTokens: string[] = [];
  const sentOtps: Array<{ email: string; otp: string; purpose: EmailOtpPurpose }> = [];
  const sentChangeEmail: Array<{ newEmail: string; token: string }> = [];
  const sentEmailChangeNotices: Array<{ oldEmail: string; newEmail: string }> = [];
  const sentDeleteTokens: string[] = [];
  const beforeDeleteCalls: string[] = [];
  const sentPhoneOtps: Array<{ phoneNumber: string; otp: string; purpose: PhoneOtpPurpose }> = [];

  // Users are surrogate-keyed: login handles (email/username/phone) live in
  // `identifierRecords` and are claimed by the services themselves.
  const createUser = (input: {
    readonly name?: string;
    readonly image?: string;
    readonly attributes?: Types.Attributes;
  }): Types.User => {
    const now = DateTime.nowUnsafe();
    const user: Types.User = {
      id: `user-${++userSeq}`,
      ...(input.name !== undefined && { name: input.name }),
      ...(input.image !== undefined && { image: input.image }),
      createdAt: now,
      updatedAt: now,
      attributes: input.attributes ?? {},
    };
    MutableHashMap.set(usersById, user.id, user);
    return user;
  };

  const getUserById = (userId: string) => Effect.sync(() => MutableHashMap.get(usersById, userId));

  // --- core stores -----------------------------------------------------------
  const sessionStore: typeof SessionStore.Service = {
    create: (session) =>
      Effect.sync(() => {
        MutableHashMap.set(sessions, session.id, session);
        return session;
      }),
    get: (sessionId) =>
      Effect.sync(() => {
        sessionStoreReads++;
        return MutableHashMap.get(sessions, sessionId);
      }),
    update: (session) =>
      Effect.sync(() => {
        MutableHashMap.set(sessions, session.id, session);
        return session;
      }),
    setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
      memorySessionStore(sessions).setAttributes(sessionId, update),
    touch: (sessionId: string, touch: SessionTouch) =>
      memorySessionStore(sessions).touch(sessionId, touch),
    delete: (sessionId) => Effect.sync(() => void MutableHashMap.remove(sessions, sessionId)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(sessions, (session, id) => {
          if (session.userId === userId) MutableHashMap.remove(sessions, id);
        });
      }),
    listByUserId: (userId) =>
      Effect.sync(() =>
        Arr.fromIterable(MutableHashMap.values(sessions)).filter(
          (session) => session.userId === userId,
        ),
      ),
  };

  const userStore: typeof UserStore.Service = {
    get: getUserById,
  };

  const baseEmailPasswordStore: typeof EmailPasswordStore.Service = {
    createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
    getPasswordHash: (userId) => Effect.sync(() => MutableHashMap.get(passwordHashes, userId)),
    clearPasswordHash: (userId: string) =>
      Effect.sync(() => void MutableHashMap.remove(passwordHashes, userId)),
    setPasswordHash: (userId, hash) =>
      Effect.sync(() => void MutableHashMap.set(passwordHashes, userId, hash)),
  };
  const emailPasswordStore =
    options.emailPasswordStore?.(baseEmailPasswordStore, {
      createUser,
      claimEmail: (userId, email) => {
        const identifier = makeIdentifier({
          userId,
          type: "email",
          value: email,
          verified: false,
          now: DateTime.nowUnsafe(),
        });
        MutableHashMap.set(identifierRecords, identifier.id, identifier);
      },
      nextUserId: () => `user-${++userSeq}`,
    }) ?? baseEmailPasswordStore;

  const userServiceStore: typeof UserServiceStore.Service = {
    get: getUserById,
    update: (user) =>
      Effect.sync(() => {
        MutableHashMap.set(usersById, user.id, user);
        return user;
      }),
    ...memoryUserUpdates(usersById),
    delete: (userId) => Effect.sync(() => void MutableHashMap.remove(usersById, userId)),
  };

  const emailVerificationStore: typeof EmailVerificationStore.Service = {
    create: (verification) =>
      Effect.sync(() => {
        MutableHashMap.set(verifications, verification.token, verification);
        return verification;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(verifications, token)),
    consume: (token) =>
      Effect.sync(() => {
        const found = Option.getOrNull(MutableHashMap.get(verifications, token));
        MutableHashMap.remove(verifications, token);
        return Option.fromNullishOr(found);
      }),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(verifications, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(verifications, (v, token) => {
          if (v.userId === userId) MutableHashMap.remove(verifications, token);
        });
      }),
    getLatestByUserId: (userId) =>
      Effect.sync(() => {
        let latest = Option.none<EmailVerification>();
        MutableHashMap.forEach(verifications, (v) => {
          if (
            v.userId === userId &&
            !Option.exists(latest, (held) => held.createdAt >= v.createdAt)
          ) {
            latest = Option.some(v);
          }
        });
        return latest;
      }),
  };

  const passwordResetStore: typeof PasswordResetStore.Service = {
    create: (reset) =>
      Effect.sync(() => {
        MutableHashMap.set(resets, reset.token, reset);
        return reset;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(resets, token)),
    consume: (token) =>
      Effect.sync(() => {
        const found = Option.getOrNull(MutableHashMap.get(resets, token));
        MutableHashMap.remove(resets, token);
        return Option.fromNullishOr(found);
      }),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(resets, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(resets, (reset, token) => {
          if (reset.userId === userId) MutableHashMap.remove(resets, token);
        });
      }),
  };

  const passwordResetUserStore: typeof PasswordResetUserStore.Service = {
    setPasswordHash: (userId, hash) =>
      Effect.sync(() => void MutableHashMap.set(passwordHashes, userId, hash)),
  };

  const storeLayer = Layer.mergeAll(
    Layer.succeed(SessionStore)(sessionStore),
    Layer.succeed(UserStore)(userStore),
    Layer.succeed(EmailPasswordStore)(emailPasswordStore),
    Layer.succeed(IdentifierStore)(memoryIdentifierStore(identifierRecords)),
    Layer.succeed(PasswordHasher)(hasher),
    Layer.succeed(EmailVerificationStore)(emailVerificationStore),
    Layer.succeed(PasswordResetStore)(passwordResetStore),
    Layer.succeed(PasswordResetUserStore)(passwordResetUserStore),
    Layer.succeed(UserServiceStore)(userServiceStore),
    // The per-recipient send caps.
    memoryRateLimitStoreLayer(),
    // The per-account buckets have their own cases; here they would refuse
    // the repeated attempts the IP-limit cases make.
    options.hooks ?? Hooks.Unthrottled,
    // Detached sends run in place, so a test reads them as the response returns.
    inlineDeliveryScheduler,
  );

  const sessionServiceLayer = SessionService.layer(SESSION_CONFIG).pipe(Layer.provide(storeLayer));

  // Stage 1: services needing only raw stores + Hooks + SessionService.
  const stage1 = Layer.mergeAll(
    storeLayer,
    sessionServiceLayer,
    UserService.layer().pipe(Layer.provide(storeLayer)),
    EmailVerificationService.layer({
      sendEmail:
        options.verificationSendEmail ??
        ((_to, token) => Effect.sync(() => void sentVerificationTokens.push(token))),
      ...(options.verificationResendCooldown !== undefined && {
        resendCooldown: options.verificationResendCooldown,
      }),
    }).pipe(Layer.provide(storeLayer)),
  );

  // Stage 2: services needing stage-1 services (e.g. SessionService).
  const emailPasswordServiceLayer = EmailPasswordService.layer(options.emailPassword).pipe(
    Layer.provide(stage1),
  );
  const passwordResetServiceLayer = PasswordResetService.layer({
    sendResetPassword: (_email, token) => Effect.sync(() => void sentResetTokens.push(token)),
  }).pipe(Layer.provide(stage1));
  const stage2 = Layer.mergeAll(stage1, emailPasswordServiceLayer, passwordResetServiceLayer);

  // Stage 3: AuthLifecycleService needs EmailPasswordService + others from stage 2.
  const authLifecycleServiceLayer = AuthLifecycleService.layer(options.lifecycle).pipe(
    Layer.provide(stage2),
  );

  // `baseServices` keeps every output of the stage layers — the optional
  // feature services below are built on top of it and read the raw stores
  // (`UserStore`, `UserServiceStore`, `EmailPasswordStore`) directly, so
  // narrowing to `AuthServices` first would leave those in their `RIn`.
  // `services` is the same layer, narrowed to what the HTTP server asks for.
  const baseServices = Layer.mergeAll(stage2, authLifecycleServiceLayer);
  const services: Layer.Layer<AuthServices> = baseServices;

  // --- optional feature stores -----------------------------------------------
  const magicLinks = MutableHashMap.empty<string, MagicLinkToken>();
  const magicLinkStore: typeof MagicLinkStore.Service = {
    create: (token) =>
      Effect.sync(() => {
        MutableHashMap.set(magicLinks, token.token, token);
        return token;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(magicLinks, token)),
    consume: (token) =>
      Effect.sync(() => {
        const found = Option.getOrNull(MutableHashMap.get(magicLinks, token));
        MutableHashMap.remove(magicLinks, token);
        return Option.fromNullishOr(found);
      }),
    getByEmail: (email) =>
      Effect.sync(() => {
        return Arr.findFirst(MutableHashMap.values(magicLinks), (link) => link.email === email);
      }),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(magicLinks, token)),
    deleteByEmail: (email) =>
      Effect.sync(() => {
        MutableHashMap.forEach(magicLinks, (link, key) => {
          if (link.email === email) MutableHashMap.remove(magicLinks, key);
        });
      }),
  };
  const magicLinkUserStore: typeof MagicLinkUserStore.Service = {
    createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
  };

  const emailOtps = MutableHashMap.empty<string, EmailOtpRecord>();
  const emailOtpStore: typeof EmailOtpStore.Service = {
    upsert: (record) =>
      Effect.sync(() => {
        MutableHashMap.set(emailOtps, otpKey(record.email, record.purpose), record);
        return record;
      }),
    get: (email, purpose) =>
      Effect.sync(() => MutableHashMap.get(emailOtps, otpKey(email, purpose))),
    delete: (email, purpose) =>
      Effect.sync(() => void MutableHashMap.remove(emailOtps, otpKey(email, purpose))),
    consume: (email, purpose) =>
      Effect.sync(() => {
        const found = MutableHashMap.get(emailOtps, otpKey(email, purpose));
        MutableHashMap.remove(emailOtps, otpKey(email, purpose));
        return found;
      }),
    incrementAttempts: (email, purpose) =>
      Effect.sync(() => {
        const record = Option.getOrUndefined(MutableHashMap.get(emailOtps, otpKey(email, purpose)));
        if (record === undefined) return Option.fromNullishOr(0);
        const updated = { ...record, attempts: record.attempts + 1 };
        MutableHashMap.set(emailOtps, otpKey(email, purpose), updated);
        return Option.fromNullishOr(updated.attempts);
      }),
    ...memoryOtpFailures<EmailOtpPurpose>(),
  };
  const emailOtpUserStore: typeof EmailOtpUserStore.Service = {
    createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
  };

  const multiFactorRecords = MutableHashMap.empty<string, MultiFactorRecord>();
  const multiFactorStore: typeof MultiFactorStore.Service =
    memoryMultiFactorStore(multiFactorRecords);

  const pendingMultiFactors = MutableHashMap.empty<string, PendingMultiFactor>();
  const pendingMultiFactorAttempts = MutableHashMap.empty<string, number>();
  const pendingMultiFactorStore: typeof PendingMultiFactorStore.Service = {
    create: (pending) =>
      Effect.sync(() => {
        MutableHashMap.set(pendingMultiFactors, pending.token, pending);
        return pending;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(pendingMultiFactors, token)),
    consume: (token) =>
      Effect.sync(() => {
        const found = Option.getOrNull(MutableHashMap.get(pendingMultiFactors, token));
        MutableHashMap.remove(pendingMultiFactors, token);
        return Option.fromNullishOr(found);
      }),
    recordFailedAttempt: (token) =>
      Effect.sync(() => {
        const attempts =
          Option.getOrElse(MutableHashMap.get(pendingMultiFactorAttempts, token), () => 0) + 1;
        MutableHashMap.set(pendingMultiFactorAttempts, token, attempts);
        return attempts;
      }),
    delete: (token) =>
      Effect.sync(() => {
        MutableHashMap.remove(pendingMultiFactors, token);
        MutableHashMap.remove(pendingMultiFactorAttempts, token);
      }),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(pendingMultiFactors, (pending, token) => {
          if (pending.userId !== userId) return;
          MutableHashMap.remove(pendingMultiFactors, token);
          MutableHashMap.remove(pendingMultiFactorAttempts, token);
        });
      }),
  };

  const accountTokens = MutableHashMap.empty<string, AccountToken>();
  const accountStore: typeof AccountManagementStore.Service = {
    create: (token) =>
      Effect.sync(() => {
        MutableHashMap.set(accountTokens, token.token, token);
        return token;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(accountTokens, token)),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(accountTokens, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(accountTokens, (rec, t) => {
          if (rec.userId === userId) MutableHashMap.remove(accountTokens, t);
        });
      }),
  };

  const phoneRecords = MutableHashMap.empty<string, PhoneOtpRecord>();
  const phoneOtpStore: typeof PhoneOtpStore.Service = {
    upsert: (record) =>
      Effect.sync(() => {
        MutableHashMap.set(phoneRecords, phoneKey(record.phoneNumber, record.purpose), record);
        return record;
      }),
    get: (phone, purpose) =>
      Effect.sync(() => MutableHashMap.get(phoneRecords, phoneKey(phone, purpose))),
    delete: (phone, purpose) =>
      Effect.sync(() => void MutableHashMap.remove(phoneRecords, phoneKey(phone, purpose))),
    consume: (phone, purpose) =>
      Effect.sync(() => {
        const found = MutableHashMap.get(phoneRecords, phoneKey(phone, purpose));
        MutableHashMap.remove(phoneRecords, phoneKey(phone, purpose));
        return found;
      }),
    incrementAttempts: (phone, purpose) =>
      Effect.sync(() => {
        const record = Option.getOrUndefined(
          MutableHashMap.get(phoneRecords, phoneKey(phone, purpose)),
        );
        if (!record) return Option.fromNullishOr(0);
        const updated = { ...record, attempts: record.attempts + 1 };
        MutableHashMap.set(phoneRecords, phoneKey(phone, purpose), updated);
        return Option.fromNullishOr(updated.attempts);
      }),
    ...memoryOtpFailures<PhoneOtpPurpose>(),
  };
  // The phone number itself is claimed as a verified `phone` identifier by the
  // service; the user store only creates the bare profile row.
  const phoneOtpUserStore: typeof PhoneOtpUserStore.Service = {
    createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
  };

  const deviceStore = memoryDeviceAuthorizationStore();

  // Username handles are `username` identifiers (created verified); the old
  // dedicated UsernameStore no longer exists.
  const registerUsername = (userId: string, username: string): void => {
    const identifier = makeIdentifier({
      userId,
      type: "username",
      value: username,
      verified: true,
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
  };

  const seedUnverifiedEmailUser = (user: Types.User, email: string): void => {
    MutableHashMap.set(usersById, user.id, user);
    const identifier = makeIdentifier({
      userId: user.id,
      type: "email",
      value: email,
      verified: false,
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
  };

  const verifyAddress = (email: string): void => {
    MutableHashMap.forEach(identifierRecords, (identifier, id) => {
      if (identifier.type === "email" && identifier.value === email) {
        MutableHashMap.set(identifierRecords, id, { ...identifier, verified: true });
      }
    });
  };

  const registerPhone = (userId: string, phoneNumber: string): void => {
    const identifier = makeIdentifier({
      userId,
      type: "phone",
      value: phoneNumber,
      verified: true,
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
  };

  const anonymousUserStore: typeof AnonymousUserStore.Service = {
    createAnonymousUser: Effect.sync(() => createUser({ attributes: { isAnonymous: true } })),
    deleteUser: (userId) => Effect.sync(() => void MutableHashMap.remove(usersById, userId)),
  };

  // Every optional-feature store, merged with the base services layer:
  // enough to satisfy any feature service's construction-time dependencies
  // (their own store(s) plus SessionService/IdentifierStore/PasswordHasher/
  // UserStore/Hooks already provided by `baseServices`).
  const featureBase = Layer.mergeAll(
    baseServices,
    testRootSecretLayer,
    Layer.succeed(AnonymousUserStore)(anonymousUserStore),
    Layer.succeed(DeviceAuthorizationStore)(deviceStore),
    Layer.succeed(PhoneOtpStore)(phoneOtpStore),
    Layer.succeed(PhoneOtpUserStore)(phoneOtpUserStore),
    Layer.succeed(AccountManagementStore)(accountStore),
    Layer.succeed(MagicLinkStore)(magicLinkStore),
    Layer.succeed(MagicLinkUserStore)(magicLinkUserStore),
    Layer.succeed(EmailOtpStore)(emailOtpStore),
    Layer.succeed(EmailOtpUserStore)(emailOtpUserStore),
    Layer.succeed(MultiFactorStore)(multiFactorStore),
    Layer.succeed(PendingMultiFactorStore)(pendingMultiFactorStore),
  );

  const multiFactorServiceLayer = MultiFactorService.layer({ issuer: "effect-auth-test" }).pipe(
    Layer.provide(featureBase),
  );

  const featureServicesWithoutRateLimiter: Layer.Layer<AuthServices> = Layer.mergeAll(
    featureBase,
    AnonymousService.layer().pipe(Layer.provide(featureBase)),
    UsernameService.layer().pipe(Layer.provide(featureBase)),
    DeviceAuthorizationService.layer({
      verificationUri: "https://example.com/device",
      clients: [{ id: "cli", name: "Example CLI", scopes: ["read"] }],
      // interval 0 so back-to-back polls in a single test don't hit slow_down.
      interval: 0,
      ...definedKeys({ allowMissingRateLimiter: options.deviceAllowMissingRateLimiter }),
    }).pipe(Layer.provide(featureBase)),
    PhoneOtpService.layer({
      ...passwordless,
      ...codeBinding,
      sendOtp: (phoneNumber, otp, purpose) =>
        Effect.sync(() => void sentPhoneOtps.push({ phoneNumber, otp, purpose })),
    }).pipe(Layer.provide(featureBase)),
    AccountManagementService.layer({
      sendChangeEmailVerification: ({ newEmail, token }) =>
        Effect.sync(() => void sentChangeEmail.push({ newEmail, token })),
      sendEmailChangeNotice: ({ oldEmail, newEmail }) =>
        Effect.sync(() => void sentEmailChangeNotices.push({ oldEmail, newEmail })),
      sendDeleteAccountVerification: ({ token }) =>
        Effect.sync(() => void sentDeleteTokens.push(token)),
      beforeDelete: (user) => Effect.sync(() => void beforeDeleteCalls.push(user.id)),
    }).pipe(Layer.provide(featureBase)),
    MagicLinkService.layer({
      ...passwordless,
      sendMagicLink: (_email, token) => Effect.sync(() => void sentMagicLinkTokens.push(token)),
    }).pipe(Layer.provide(featureBase)),
    EmailOtpService.layer({
      ...passwordless,
      ...codeBinding,
      sendVerificationOtp: (email, otp, purpose) =>
        Effect.sync(() => void sentOtps.push({ email, otp, purpose })),
    }).pipe(Layer.provide(featureBase)),
    multiFactorServiceLayer,
    ReauthenticationService.layer.pipe(
      Layer.provide(Layer.merge(featureBase, multiFactorServiceLayer)),
    ),
    // The gate makes password sign-in return `secondFactor` for enrolled users.
    MultiFactorGateLayer.pipe(Layer.provide(multiFactorServiceLayer)),
  );

  // The device user-code limit runs only with a RateLimiter, so the feature
  // set that includes device authorization carries one.
  const featureServices = Layer.merge(featureServicesWithoutRateLimiter, memoryRateLimiterLayer());

  return {
    services,
    featureServices,
    featureServicesWithoutRateLimiter,
    sentVerificationTokens,
    sentResetTokens,
    sentMagicLinkTokens,
    sentOtps,
    sentChangeEmail,
    sentEmailChangeNotices,
    sentDeleteTokens,
    beforeDeleteCalls,
    sentPhoneOtps,
    registerUsername,
    registerPhone,
    seedUnverifiedEmailUser,
    verifyAddress,
    sessionStoreReads: () => sessionStoreReads,
    verificationRecords: () => Arr.fromIterable(MutableHashMap.values(verifications)),
    userExists: (userId) => MutableHashMap.has(usersById, userId),
    clearPasswords: () => MutableHashMap.clear(passwordHashes),
    editSessions: (edit) =>
      MutableHashMap.forEach(sessions, (session, id) =>
        MutableHashMap.set(sessions, id, edit(session)),
      ),
  };
};

/** A `RateLimiter` over an in-memory store, for the limits that need one. */
const memoryRateLimiterLayer = (): Layer.Layer<RateLimiter> =>
  RateLimiter.layer().pipe(Layer.provide(memoryRateLimitStoreLayer()));

/** An in-memory `RateLimitStore`. */
const memoryRateLimitStoreLayer = (): Layer.Layer<RateLimitStore> => {
  const entries = MutableHashMap.empty<string, RateLimitEntry>();
  const store = {
    get: (key: string) => Effect.sync(() => MutableHashMap.get(entries, key)),
    set: (key: string, entry: RateLimitEntry, _ttl: number) =>
      Effect.sync(() => void MutableHashMap.set(entries, key, entry)),
    takeToken: memoryRateLimitStore().takeToken,
    increment: (key: string, ttl: number) =>
      // Starts a new window when there is none or it has expired, as the
      // RateLimitStore contract requires.
      Effect.flatMap(Clock.currentTimeMillis, (now) =>
        Effect.sync(() => {
          const entry = Option.getOrUndefined(MutableHashMap.get(entries, key));
          const next: RateLimitEntry =
            entry === undefined || now >= entry.resetAt
              ? { key, count: 1, resetAt: now + ttl * 1000 }
              : { ...entry, count: entry.count + 1 };
          MutableHashMap.set(entries, key, next);
          return next.count;
        }),
      ),
    delete: (key: string) => Effect.sync(() => void MutableHashMap.remove(entries, key)),
  };
  return Layer.succeed(RateLimitStore, store);
};

// --- request helpers ---------------------------------------------------------

type Handler = (request: Request) => Promise<Response>;

/** How {@link handlerFor} presents a request: as a same-origin page sends it, unless `false`. */
const presentedAs = (sameOriginBrowser?: boolean) =>
  sameOriginBrowser === false ? (handler: Handler) => handler : asSameOriginBrowser<[]>;

const handlerFor = (
  fixture: Fixture = makeFixture(),
  options?: {
    readonly features?: boolean;
    readonly prefix?: string;
    readonly trustedOrigins?: ReadonlyArray<string>;
    readonly cache?: {
      readonly secret: string;
      readonly maxAge?: number;
      readonly version?: string;
    };
    readonly multiSession?: { readonly maximumSessions?: number };
    readonly maxBodySize?: number;
    readonly secure?: boolean;
    readonly bearerMode?: boolean | "opt-in";
    readonly signOutClearSiteData?: HttpServer.AuthWebHandlerOptions["signOutClearSiteData"];
    readonly csrf?: HttpServer.CsrfOptions;
    readonly layer?: Layer.Layer<never>;
    /** Present every request as a same-origin page would (default); `false` sends it as written. */
    readonly sameOriginBrowser?: boolean;
  },
): Handler =>
  presentedAs(options?.sameOriginBrowser)(
    HttpServer.make({
      services: Layer.merge(
        options?.features ? fixture.featureServices : fixture.services,
        options?.layer ?? Layer.empty,
      ),
      // These suites exercise the endpoints, not the IP limit, which has suites
      // of its own below.
      ipRateLimit: false,
      ...(options?.multiSession !== undefined && { multiSession: options.multiSession }),
      cookie: {
        secure: options?.secure ?? false,
        ...(options?.cache !== undefined && {
          cache: {
            enabled: true,
            secret: Redacted.make(options.cache.secret),
            ...(options.cache.maxAge !== undefined && { maxAge: options.cache.maxAge }),
            ...(options.cache.version !== undefined && { version: options.cache.version }),
          },
        }),
        ...(options?.bearerMode !== undefined && { bearerMode: options.bearerMode }),
      },
      ...(options?.prefix !== undefined && { prefix: options.prefix }),
      ...(options?.trustedOrigins !== undefined && { trustedOrigins: options.trustedOrigins }),
      ...(options?.maxBodySize !== undefined && { maxBodySize: options.maxBodySize }),
      ...(options?.signOutClearSiteData !== undefined && {
        signOutClearSiteData: options.signOutClearSiteData,
      }),
      ...(options?.csrf !== undefined && { csrf: options.csrf }),
    }).handler,
  );

/** A JSON request body, as the wire carries it. */
const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
/** A JSON response body, parsed as the wire carried it. */
const parseJson = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Json));

/** A JSON response body, decoded against the shape the test reads from it. */
const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

/** A body's own fields, in the order the wire carried them. */
const JsonFields = Schema.Record(Schema.String, Schema.Json);

/** A JSON:API resource object, as the wire carries it. */
const WireResource = Schema.Struct({
  type: Schema.String,
  id: Schema.String,
  attributes: JsonFields,
  relationships: Schema.optional(
    Schema.Struct({
      user: Schema.optional(Schema.Struct({ data: Schema.Struct({ id: Schema.String }) })),
    }),
  ),
});
type WireResource = typeof WireResource.Type;

const SessionDocumentBody = Schema.Struct({
  data: WireResource,
  included: Schema.optional(Schema.Array(WireResource)),
});
const CollectionBody = Schema.Struct({ data: Schema.Array(WireResource) });

/** A resource object flattened to the `{ id, ...attributes }` view the tests read. */
const flatten = (resource: WireResource): Schema.Json => ({
  id: resource.id,
  ...(resource.relationships?.user !== undefined && {
    userId: resource.relationships.user.data.id,
  }),
  ...resource.attributes,
});

/**
 * The `GET /sessions/current?include=user` document as `{ session, user }`,
 * decoded against the shape the test reads from it.
 */
const sessionBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => {
  const document = Schema.decodeUnknownSync(SessionDocumentBody)(await response.json());
  const user = document.included?.find((resource) => resource.type === "users");
  return Schema.decodeSync(schema)({
    session: flatten(document.data),
    ...(user !== undefined && { user: flatten(user) }),
  });
};

/** A JSON:API collection document's resources, flattened as {@link flatten} does. */
const collectionBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => {
  const document = Schema.decodeUnknownSync(CollectionBody)(await response.json());
  return Schema.decodeSync(schema)(document.data.map(flatten));
};

/** A JSON:API data document's primary resource, flattened as {@link flatten} does. */
const resourceBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => {
  const document = Schema.decodeUnknownSync(SessionDocumentBody)(await response.json());
  return Schema.decodeSync(schema)(flatten(document.data));
};

/** The first error object's `detail` and `status` of a JSON:API error document. */
const ErrorDocumentBody = Schema.Struct({
  errors: Schema.Array(
    Schema.Struct({ status: Schema.String, detail: Schema.optional(Schema.String) }),
  ),
});

// The response bodies several tests read.
const UserIdBody = Schema.Struct({ user: Schema.Struct({ id: Schema.String }) });
const UserEmailBody = Schema.Struct({ user: Schema.Struct({ email: Schema.String }) });
const UserIdEmailBody = Schema.Struct({
  user: Schema.Struct({ id: Schema.String, email: Schema.optional(Schema.String) }),
});
const UserEmailVerifiedBody = Schema.Struct({
  user: Schema.Struct({ email: Schema.String, emailVerified: Schema.Boolean }),
});
const UserVerificationBody = Schema.Struct({
  user: Schema.Struct({ email: Schema.String, emailVerified: Schema.Boolean }),
  needsEmailVerification: Schema.Boolean,
});
const MessageBody = Schema.Struct({ message: Schema.String });
const IdListBody = Schema.Array(Schema.Struct({ id: Schema.String }));
const TotpEnrollmentBody = Schema.Struct({
  secret: Schema.String,
  backupCodes: Schema.Array(Schema.String),
});
const SecondFactorBody = Schema.Struct({
  secondFactor: Schema.optional(Schema.Struct({ token: Schema.String })),
});
/** A sign-up body, its user read field by field. */
const SignUpBody = Schema.Struct({
  user: Schema.Record(Schema.String, Schema.Json),
  needsEmailVerification: Schema.Json,
});

/** A promise that rejected; {@link promiseOrDie} dies with its `cause`. */
class PromiseRejection extends Schema.TaggedError<
  PromiseRejection,
  { readonly brand: unique symbol }
>()("PromiseRejection", {
  cause: Schema.Unknown,
}) {}

/**
 * Run a promise whose rejection is a defect, as `Effect.promise` does: the
 * defect is the rejection value itself.
 */
const promiseOrDie = <A>(evaluate: () => Promise<A>): Effect.Effect<A> =>
  Effect.tryPromise({ try: evaluate, catch: (cause) => new PromiseRejection({ cause }) }).pipe(
    Effect.catchTag("PromiseRejection", (rejection) => Effect.die(rejection.cause)),
  );

/** A test failure raised where a test needs an error value of its own. */
class TestFailure extends Schema.TaggedError<TestFailure, { readonly brand: unique symbol }>()(
  "TestFailure",
  {
    message: Schema.String,
  },
) {}

const jsonRequest = (
  path: string,
  body: Schema.Json,
  headers: Record<string, string> = {},
  method: string = "POST",
) =>
  new Request(`http://test${path}`, {
    method,
    headers: { "content-type": "application/json", ...headers },
    body: toJson(body),
  });

const getRequest = (path: string, headers: Record<string, string> = {}) =>
  new Request(`http://test${path}`, { headers });

const deleteRequest = (path: string, headers: Record<string, string> = {}) =>
  new Request(`http://test${path}`, { method: "DELETE", headers });

const firstValue = <A>(values: ReadonlyArray<A>): A =>
  Option.match(Arr.head(values), {
    onNone: () => assert.fail("expected at least one value"),
    onSome: (value) => value,
  });

const sessionIdFromSetCookie = (response: Response): string => {
  const setCookie = response.headers.get("set-cookie") ?? "";
  const match = /conduit_session=([^;]+)/.exec(setCookie);
  if (match === null) return assert.fail(`no session cookie in: ${setCookie}`);
  const sessionId = match[1];
  if (sessionId === undefined) return assert.fail(`no session id in: ${setCookie}`);
  return sessionId;
};

const asCookie = (sessionId: string) => ({ cookie: `conduit_session=${sessionId}` });

/** `GET` this for the session the request carries, with its user included. */
const CURRENT_SESSION = "/sessions/current?include=user";

/** A JSON:API request document body. */
const jsonApiRequest = (
  path: string,
  body: Schema.Json,
  headers: Record<string, string> = {},
  method: string = "PATCH",
) =>
  new Request(`http://test${path}`, {
    method,
    headers: { "content-type": "application/vnd.api+json", ...headers },
    body: toJson(body),
  });

/**
 * The flows `/sessions`, `/users` and the verification groups serve,
 * by name: each sign-in credential method, sign-up, and the sends and
 * redemptions that prove an address or a second factor.
 */
type AuthFlow =
  | "password"
  | "username"
  | "email-otp"
  | "phone-otp"
  | "anonymous"
  | "magic-link"
  | "google-one-tap"
  | "sign-up"
  | "send-magic-link"
  | "send-email-otp"
  | "send-phone-otp"
  | "send-verification"
  | "verify-email"
  | "request-reset"
  | "reset-password"
  | "verify-totp"
  | "verify-backup-code"
  | "change-password"
  | "change-email"
  | "confirm-email-change"
  | "delete-account"
  | "confirm-account-deletion"
  | "enable-mfa"
  | "confirm-mfa"
  | "disable-mfa"
  | "regenerate-backup-codes";

/** A JSON:API write request (`application/vnd.api+json`). */
const writeRequest = (
  method: string,
  path: string,
  body: Schema.Json,
  headers: Record<string, string> = {},
) =>
  new Request(`http://test${path}`, {
    method,
    headers: { "content-type": "application/vnd.api+json", ...headers },
    body: toJson(body),
  });

/** `POST /device-authorizations/lookups`: the request a device's user code names. */
const deviceLookupRequest = (userCode: string, headers: Record<string, string> = {}) =>
  writeRequest(
    "POST",
    "/device-authorizations/lookups",
    { data: { type: "device-authorization-lookups", attributes: { userCode } } },
    headers,
  );

/** `POST /device-authorizations/decisions`: approve or deny a device's user code. */
const deviceDecisionRequest = (
  userCode: string,
  decision: "approved" | "denied",
  headers: Record<string, string> = {},
) =>
  writeRequest(
    "POST",
    "/device-authorizations/decisions",
    { data: { type: "device-authorization-decisions", attributes: { userCode, decision } } },
    headers,
  );

/**
 * The JSON:API request for `flow` with the fields a caller supplies: a sign-in
 * is `POST /sessions` carrying them as its `credential` (`rememberMe` beside
 * it), sign-up `POST /users`, a send `POST /otp-challenges`, and so on.
 */
const authRequest = (
  flow: AuthFlow,
  fields: { readonly [key: string]: Schema.Json } = {},
  headers: Record<string, string> = {},
): Request => {
  const { rememberMe, token, ...rest } = fields;
  const id = P.isString(token) ? token : "";
  const signIn = (credential: { readonly [key: string]: Schema.Json }) =>
    writeRequest(
      "POST",
      "/sessions",
      {
        data: {
          type: "sessions",
          attributes: { credential, ...(rememberMe !== undefined && { rememberMe }) },
        },
      },
      headers,
    );
  const create = (path: string, type: string, attributes: Schema.Json) =>
    writeRequest("POST", path, { data: { type, attributes } }, headers);
  const verifySecondFactor = (method: "totp" | "backup-code") =>
    writeRequest(
      "POST",
      "/second-factor-challenges/verifications",
      {
        data: {
          type: "second-factor-verifications",
          attributes: { method, ...rest },
          relationships: {
            challenge: { data: { type: "second-factor-challenges", id } },
          },
        },
      },
      headers,
    );
  const requests: Record<AuthFlow, () => Request> = {
    password: () => signIn({ method: "password", ...rest }),
    username: () => signIn({ method: "username", ...rest }),
    "email-otp": () => signIn({ method: "email-otp", ...rest }),
    "phone-otp": () => signIn({ method: "phone-otp", ...rest }),
    anonymous: () => signIn({ method: "anonymous", ...rest }),
    "magic-link": () => signIn({ method: "magic-link", token: id }),
    "google-one-tap": () =>
      signIn({
        method: "google-one-tap",
        idToken: rest["credential"] ?? null,
        nonce: rest["nonce"] ?? null,
      }),
    "sign-up": () => create("/users", "users", rest),
    "send-magic-link": () =>
      create("/otp-challenges", "otp-challenges", { channel: "magic-link", ...rest }),
    "send-email-otp": () =>
      create("/otp-challenges", "otp-challenges", { channel: "email", ...rest }),
    "send-phone-otp": () =>
      create("/otp-challenges", "otp-challenges", { channel: "phone", ...rest }),
    "send-verification": () => create("/email-verifications", "email-verifications", rest),
    "verify-email": () =>
      create("/email-verifications/redemptions", "email-verification-redemptions", { token: id }),
    "request-reset": () => create("/password-resets", "password-resets", rest),
    "reset-password": () =>
      create("/password-resets/redemptions", "password-reset-redemptions", { token: id, ...rest }),
    "verify-totp": () => verifySecondFactor("totp"),
    "verify-backup-code": () => verifySecondFactor("backup-code"),
    "change-password": () =>
      writeRequest(
        "PATCH",
        "/users/me/password",
        { data: { type: "user-passwords", id: "me", attributes: rest } },
        headers,
      ),
    "change-email": () => create("/email-changes", "email-changes", rest),
    "confirm-email-change": () =>
      create("/email-changes/redemptions", "email-change-redemptions", { token: id }),
    "delete-account": () =>
      writeRequest("POST", "/account-deletions", { data: { type: "account-deletions" } }, headers),
    "confirm-account-deletion": () =>
      create("/account-deletions/redemptions", "account-deletion-redemptions", { token: id }),
    "enable-mfa": () => create("/multi-factor-enrollments", "multi-factor-enrollments", rest),
    "confirm-mfa": () =>
      writeRequest(
        "PATCH",
        "/multi-factor-enrollments/current",
        { data: { type: "multi-factor-enrollments", id: "current", attributes: rest } },
        headers,
      ),
    "disable-mfa": () =>
      writeRequest("DELETE", "/multi-factor-enrollments/current", { meta: rest }, headers),
    "regenerate-backup-codes": () => create("/backup-code-sets", "backup-code-sets", rest),
  };
  return requests[flow]();
};

/** A JSON:API document's `meta`, decoded against the shape the test reads. */
const metaBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> =>
  Schema.decodeUnknownSync(schema)(
    Schema.decodeUnknownSync(Schema.Struct({ meta: Schema.Unknown }))(await response.json()).meta,
  );

/** The `POST /users` (sign-up) document carrying `attributes`. */
const signUpDocument = (attributes: Schema.Json) => ({ data: { type: "users", attributes } });

/** The document a sign-in, sign-up or verification answers with. */
const SignInAnswer = Schema.Struct({
  data: Schema.optional(WireResource),
  included: Schema.optional(Schema.Array(WireResource)),
  meta: Schema.optional(Schema.Struct({ needsEmailVerification: Schema.Boolean })),
});

/**
 * A sign-in answer read as `{ user, needsEmailVerification, secondFactor }`:
 * the included user flattened as {@link flatten} does, the challenge a `202`
 * carries as `{ token, expiresAt }`. Decoded against the shape the test reads.
 */
const authBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => {
  const text = await response.text();
  const document = Schema.decodeUnknownSync(SignInAnswer)(text === "" ? {} : parseJson(text));
  const user = document.included?.find((resource) => resource.type === "users");
  const challenge = document.data?.type === "second-factor-challenges" ? document.data : undefined;
  return Schema.decodeSync(schema)({
    ...(user !== undefined && { user: flatten(user) }),
    needsEmailVerification: document.meta?.needsEmailVerification ?? false,
    ...(challenge !== undefined && {
      secondFactor: { token: challenge.id, ...challenge.attributes },
    }),
  });
};

/** Sign a user up and return their session id (from the cookie). */
const signUp = async (handler: Handler, email: string, password: string = PW): Promise<string> => {
  const res = await handler(authRequest("sign-up", { email, password }));
  expect(res.status).toBe(201);
  return sessionIdFromSetCookie(res);
};

/** Sign an existing user in and return their session id. */
const signIn = async (handler: Handler, email: string, password: string = PW): Promise<string> => {
  const res = await handler(authRequest("password", { email, password }));
  expect(res.status).toBe(201);
  return sessionIdFromSetCookie(res);
};

// As long as VICTIM, so bodies match in length.

const signUpAs = (handler: Handler, email: string) =>
  handler(
    authRequest("sign-up", {
      email,
      password: PW,
      name: "Probe",
      attributes: { plan: "free" },
    }),
  );

/**
 * Everything a caller can compare across two sign-up responses: the status,
 * every header (and `Set-Cookie` on its own) and the body, byte for byte.
 * Under `antiEnumeration` no session is issued, so both are a `202` that
 * names no user.
 */
const observeWithCookies = async (res: Response) => ({
  status: res.status,
  headers: [...res.headers.entries()],
  setCookie: res.headers.getSetCookie(),
  body: await res.text(),
});

// --- tests --------------------------------------------------------------------

describe("anti-enumeration sign-up over HTTP", () => {
  const VICTIM = "victim@example.com";
  const FRESH = "fresh1@example.com";

  // How sign-up finds VICTIM held by another user. The fixture's store holds
  // the owner back until the sign-up for VICTIM reaches `createUser`, after
  // its pre-check found the address free.
  type Arrange = NonNullable<Parameters<typeof makeFixture>[0]>["emailPasswordStore"];
  const takenAt: ReadonlyArray<{
    readonly name: string;
    readonly preCheck: boolean;
    readonly store?: Arrange;
  }> = [
    { name: "the pre-check", preCheck: true },
    {
      name: "the claim, lost to a concurrent sign-up",
      preCheck: false,
      store: (base, state) => ({
        ...base,
        createUser: (input) =>
          Effect.suspend(() => {
            if (input.identifier?.value === VICTIM) {
              state.claimEmail(state.createUser({}).id, VICTIM);
            }
            return base.createUser(input);
          }),
      }),
    },
    {
      name: "a store reporting created: false",
      preCheck: false,
      store: (base, state) => ({
        ...base,
        createUser: (input) =>
          input.identifier?.value === VICTIM
            ? Effect.sync(() => {
                const owner = state.createUser({});
                state.claimEmail(owner.id, VICTIM);
                return { user: owner, created: false };
              })
            : base.createUser(input),
      }),
    },
  ];
  // With verification on, the address's holder gets the existing-account
  // notice when one is configured, and nothing otherwise.
  const lifecycles = [
    { verification: false, notice: false },
    { verification: true, notice: true },
    { verification: true, notice: false },
  ];
  const cases = takenAt.flatMap((taken) =>
    lifecycles.map((lifecycle) => Object.assign({}, taken, lifecycle)),
  );

  it.each(cases)(
    "an address found taken by $name answers as a fresh one does (requireEmailVerification: $verification, notice: $notice)",
    async ({ preCheck, store, verification, notice }) => {
      const notices: string[] = [];
      const lifecycle: AuthLifecycleConfig = {
        ...(verification && { requireEmailVerification: true }),
        ...(notice && {
          sendExistingAccountNotice: (email: string) => Effect.sync(() => void notices.push(email)),
        }),
      };
      const fixture = makeFixture({
        emailPassword: { antiEnumeration: true },
        lifecycle,
        ...(store !== undefined && { emailPasswordStore: store }),
      });
      const handler = handlerFor(fixture);

      let fresh: Awaited<ReturnType<typeof observeWithCookies>>;
      if (preCheck) {
        // The first sign-up for VICTIM is the fresh one; the second finds it taken.
        fresh = await observeWithCookies(await signUpAs(handler, VICTIM));
      } else {
        fresh = await observeWithCookies(await signUpAs(handler, FRESH));
      }
      const taken = await observeWithCookies(await signUpAs(handler, VICTIM));

      expect(taken).toEqual(fresh);
      expect(fresh.status).toBe(202);
      expect(fresh.setCookie).toEqual([]);
      // No primary data: neither answer names a user, real or stand-in.
      expect(parseJson(fresh.body)).toEqual({
        meta: { needsEmailVerification: verification },
      });

      // Only the fresh sign-up gets a verification record and link, and it
      // names a real user; the stand-in gets neither, so VICTIM's holder is
      // never sent a link that can't verify.
      const records = fixture.verificationRecords();
      expect(records.map((record) => record.email)).toEqual(
        verification ? [preCheck ? VICTIM : FRESH] : [],
      );
      expect(records.every((record) => fixture.userExists(record.userId))).toBe(true);
      expect(fixture.sentVerificationTokens.map((token) => sha256Hex(token))).toEqual(
        records.map((record) => record.token),
      );
      expect(notices).toEqual(verification && notice ? [VICTIM] : []);
    },
  );
});

describe("sign-up for an address held unverified over HTTP", () => {
  const HELD = "held@example.com";
  const holder: Types.User = {
    id: "user-holder",
    name: "Holder Name",
    image: "https://example.com/holder.png",
    createdAt: DateTime.makeUnsafe("2020-01-01T00:00:00Z"),
    updatedAt: DateTime.makeUnsafe("2021-01-01T00:00:00Z"),
    attributes: { plan: "enterprise", secret: "holder-only" },
  };

  const lifecycles: ReadonlyArray<AuthLifecycleConfig> = [{}, { requireEmailVerification: true }];

  it.each(
    lifecycles.map((lifecycle) => ({
      lifecycle,
      verification: lifecycle.requireEmailVerification === true,
    })),
  )(
    "answers with only what the caller submitted (requireEmailVerification: $verification)",
    async ({ lifecycle, verification }) => {
      const fixture = makeFixture({ lifecycle });
      fixture.seedUnverifiedEmailUser(holder, HELD);
      const handler = handlerFor(fixture);

      const res = await handler(
        authRequest("sign-up", {
          email: " Held@Example.com ",
          password: PW,
          name: "Probe",
          attributes: { plan: "free" },
        }),
      );
      // No session, so a `202` that names no user.
      expect(res.status).toBe(202);
      expect(res.headers.getSetCookie()).toEqual([]);
      const text = await res.text();

      // Nothing the holder's record stores reaches the caller.
      Arr.forEach(
        [
          holder.id,
          holder.name,
          holder.image,
          "enterprise",
          "holder-only",
          String(DateTime.toEpochMillis(holder.createdAt)),
          String(DateTime.toEpochMillis(holder.updatedAt)),
        ],
        (value) => {
          expect(text).not.toContain(value);
        },
      );

      expect(parseJson(text)).toEqual({ meta: { needsEmailVerification: true } });

      // The verification is re-issued to the holder when sign-up sends one:
      // its token verifies the holder's address.
      expect(fixture.sentVerificationTokens).toHaveLength(verification ? 1 : 0);
      // At most one token, checked above: verifying each verifies the one sent.
      await Arr.reduce(
        fixture.sentVerificationTokens,
        Promise.resolve(),
        async (previous, token) => {
          await previous;
          const verify = await handler(authRequest("verify-email", { token }));
          expect(verify.status).toBe(201);
          const verified = await authBody(verify, SignUpBody);
          expect(verified.user["id"]).toBe(holder.id);
          expect(verified.user["emailVerified"]).toBe(true);
        },
      );
    },
  );

  it.effect("answers an address held verified with 409", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ lifecycle: { requireEmailVerification: true } });
      fixture.seedUnverifiedEmailUser(holder, HELD);
      const handler = handlerFor(fixture);
      // The holder verifies the address through the token a sign-up re-issued.
      yield* Effect.promise(() => handler(authRequest("sign-up", { email: HELD, password: PW })));
      const verify = yield* Effect.promise(() =>
        handler(authRequest("verify-email", { token: firstValue(fixture.sentVerificationTokens) })),
      );
      expect(verify.status).toBe(201);

      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: HELD, password: PW })),
      );
      expect(res.status).toBe(409);
      expect(yield* Effect.promise(() => res.text())).not.toContain(holder.id);
    }),
  );
});

describe("HTTP auth protocol", () => {
  it.effect("signs up, sets a session cookie, and returns the user", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );

      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
      const body = yield* Effect.promise(() => authBody(res, UserVerificationBody));
      expect(body.user.email).toBe("a@b.com");
      expect(body.user.emailVerified).toBe(false);
      expect(body.needsEmailVerification).toBe(false);
    }),
  );

  it.effect("resolves the current session from the cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(res.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(res, UserEmailBody));
      expect(body.user.email).toBe("a@b.com");
    }),
  );

  it.effect("resolves the current session from an Authorization header", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${sid}` })),
      );
      expect(res.status).toBe(200);
    }),
  );

  it.effect("returns 401 for /session without a session", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION)));
      expect(res.status).toBe(401);
    }),
  );

  it.effect("returns 401 for invalid sign-in credentials", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: "wrong-pw" })),
      );
      expect(res.status).toBe(401);
      const body = yield* Effect.promise(() => jsonBody(res, ErrorDocumentBody));
      expect(body.errors[0]?.status).toBe("401");
    }),
  );

  it.effect("signs in an existing user and returns a fresh cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("signs out, clears the cookie, and invalidates the session", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const out = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions/current", asCookie(sid))),
      );
      expect(out.status).toBe(204);
      expect(out.headers.get("set-cookie")).toContain("conduit_session=");

      const after = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      expect(after.status).toBe(401);
    }),
  );

  describe("Clear-Site-Data on sign-out", () => {
    it.effect("asks the browser to clear its cache, cookies and storage", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const out = yield* Effect.promise(() =>
          handler(deleteRequest("/sessions/current", asCookie(sid))),
        );
        expect(out.status).toBe(204);
        expect(out.headers.get("clear-site-data")).toBe('"cache", "cookies", "storage"');
      }),
    );

    it.effect("sends it when the caller names its own session by id", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const out = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid)}`, asCookie(sid))),
        );
        expect(out.status).toBe(204);
        expect(out.headers.get("clear-site-data")).toBe('"cache", "cookies", "storage"');
      }),
    );

    it.effect("never sends it when revoking another session", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
        const one = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
        );
        expect(one.status).toBe(204);
        expect(one.headers.get("clear-site-data")).toBeNull();
        const others = yield* Effect.promise(() =>
          handler(deleteRequest("/sessions", asCookie(sid1))),
        );
        expect(others.headers.get("clear-site-data")).toBeNull();
      }),
    );

    it.effect("sends only the configured directives, and none for false", () =>
      Effect.gen(function* () {
        const narrowed = handlerFor(makeFixture(), { signOutClearSiteData: ["cache"] });
        const sid = yield* Effect.promise(() => signUp(narrowed, "a@b.com"));
        const out = yield* Effect.promise(() =>
          narrowed(deleteRequest("/sessions/current", asCookie(sid))),
        );
        expect(out.headers.get("clear-site-data")).toBe('"cache"');

        const off = handlerFor(makeFixture(), { signOutClearSiteData: false });
        const sid2 = yield* Effect.promise(() => signUp(off, "a@b.com"));
        const none = yield* Effect.promise(() =>
          off(deleteRequest("/sessions/current", asCookie(sid2))),
        );
        expect(none.status).toBe(204);
        expect(none.headers.get("clear-site-data")).toBeNull();
      }),
    );

    it.effect("keeps the device's other accounts under multi-session", () =>
      Effect.gen(function* () {
        const multi = handlerFor(makeFixture(), { multiSession: { maximumSessions: 5 } });
        const sid = yield* Effect.promise(() => signUp(multi, "a@b.com"));
        const out = yield* Effect.promise(() =>
          multi(deleteRequest("/sessions/current", asCookie(sid))),
        );
        expect(out.headers.get("clear-site-data")).toBe('"cache", "storage"');

        const wildcard = handlerFor(makeFixture(), {
          multiSession: { maximumSessions: 5 },
          signOutClearSiteData: ["*"],
        });
        const sid2 = yield* Effect.promise(() => signUp(wildcard, "a@b.com"));
        const all = yield* Effect.promise(() =>
          wildcard(deleteRequest("/sessions/current", asCookie(sid2))),
        );
        expect(all.headers.get("clear-site-data")).toBe(
          '"cache", "storage", "executionContexts", "clientHints"',
        );
      }),
    );
  });

  describe("Referrer-Policy on link-token redemptions", () => {
    const redemptions: ReadonlyArray<readonly [string, () => Request]> = [
      ["magic-link sign-in", () => authRequest("magic-link", { token: "not-a-token" })],
      ["email verification", () => authRequest("verify-email", { token: "not-a-token" })],
      [
        "password reset",
        () => authRequest("reset-password", { token: "not-a-token", newPassword: PW }),
      ],
      ["email change", () => authRequest("confirm-email-change", { token: "not-a-token" })],
      ["account deletion", () => authRequest("confirm-account-deletion", { token: "not-a-token" })],
      [
        "invitation answer",
        () =>
          writeRequest("PATCH", "/invitations/not-an-id", {
            data: {
              type: "invitations",
              id: "not-an-id",
              attributes: { status: "accepted", token: "not-a-token" },
            },
          }),
      ],
    ];

    it.each(redemptions)("%s answers no-referrer, even when refused", async (_name, request) => {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = await handler(request());
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    });

    it.effect("leaves a password sign-in alone", () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        );
        expect(res.status).toBe(201);
        expect(res.headers.get("referrer-policy")).toBeNull();
      }),
    );
  });

  it.effect("routes under a mount prefix", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });
      const res = yield* Effect.promise(() =>
        handler(
          writeRequest(
            "POST",
            "/api/auth/users",
            signUpDocument({ email: "a@b.com", password: PW }),
          ),
        ),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("applies __Host- cookie prefix when secure is true", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { secure: true });
      // Use a full https URL so the CSRF origin check passes for the same-origin case.
      const res = yield* Effect.promise(() =>
        handler(
          new Request("https://example.com/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json" },
            body: toJson(signUpDocument({ email: "a@b.com", password: PW })),
          }),
        ),
      );
      expect(res.status).toBe(201);
      const setCookie = res.headers.get("set-cookie");
      expect(setCookie).toContain("__Host-conduit_session=");
      expect(setCookie).toContain("; Secure");
    }),
  );

  it.effect("does not apply __Host- prefix when secure is false", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { secure: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const setCookie = res.headers.get("set-cookie");
      expect(setCookie).toContain("conduit_session=");
      expect(setCookie).not.toContain("__Host-");
    }),
  );

  it.effect("works through the derived typed client (in-memory)", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const fetchImpl: typeof globalThis.fetch = (input, init) => handler(new Request(input, init));
      const ClientLayer = FetchHttpClient.layer.pipe(
        Layer.provide(Layer.succeed(FetchHttpClient.Fetch)(fetchImpl)),
      );

      const program = Effect.gen(function* () {
        const client = yield* HttpClient.client("http://test");
        return yield* client.users.create({
          payload: { data: { type: "users", attributes: { email: "c@d.com", password: PW } } },
        });
      }).pipe(Effect.provide(ClientLayer));

      const result = yield* program;
      // A `201`: the session, its user included.
      assert("included" in result, "sign-up issued a session");
      expect(result.included?.[0]?.attributes.email).toBe("c@d.com");
      expect(result.meta?.needsEmailVerification).toBe(false);
    }),
  );
});

describe("session management endpoints", () => {
  it.effect("lists the user's active sessions", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() => handler(getRequest("/sessions", asCookie(sid1))));
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("application/vnd.api+json");
      const body = yield* Effect.promise(() => collectionBody(res, IdListBody));
      expect(
        Arr.sort(
          body.map((s) => s.id),
          Order.String,
        ),
      ).toEqual(Arr.sort([sha256Hex(sid1), sha256Hex(sid2)], Order.String));
    }),
  );

  it.effect("requires authentication to list sessions", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(getRequest("/sessions")));
      expect(res.status).toBe(401);
    }),
  );

  it.effect("revokes a single session by id", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      // A session is revoked by the id the list reports (the token's hash).
      const res = yield* Effect.promise(() =>
        handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
      );
      expect(res.status).toBe(204);

      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);
    }),
  );

  it.effect("rejects revoking a session the user does not own", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const otherSid = yield* Effect.promise(() => signUp(handler, "other@b.com"));

      const res = yield* Effect.promise(() =>
        handler(deleteRequest(`/sessions/${sha256Hex(otherSid)}`, asCookie(sid1))),
      );
      expect(res.status).toBe(404);
      expect(
        (yield* Effect.promise(() => jsonBody(res, ErrorDocumentBody))).errors[0]?.status,
      ).toBe("404");
      // The other user's session is untouched.
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(otherSid)))))
          .status,
      ).toBe(200);
    }),
  );

  it.effect("revokes all other sessions but keeps the current one", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
      const sid3 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions?filter[current]=false", asCookie(sid1))),
      );
      expect(res.status).toBe(204);

      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid3))))).status,
      ).toBe(401);
    }),
  );
});

describe("identifier endpoints", () => {
  it.effect("lists the signed-in user's identifiers", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() => handler(getRequest("/identifiers", asCookie(sid))));
      expect(res.status).toBe(200);
      const list = yield* Effect.promise(() =>
        collectionBody(
          res,
          Schema.Array(
            Schema.Struct({
              id: Schema.String,
              kind: Schema.String,
              value: Schema.String,
              verified: Schema.Boolean,
              createdAt: Schema.Finite,
            }),
          ),
        ),
      );
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ kind: "email", value: "a@b.com", verified: false });
    }),
  );

  it.effect("requires authentication to list identifiers", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(getRequest("/identifiers")));
      expect(res.status).toBe(401);
    }),
  );

  it.effect("deletes an identifier but refuses foreign, unknown, and last ones", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(up.status).toBe(201);
      const userId = (yield* Effect.promise(() => authBody(up, UserIdBody))).user.id;
      const sid = sessionIdFromSetCookie(up);
      fixture.registerUsername(userId, "cooluser");
      const otherSid = yield* Effect.promise(() => signUp(handler, "other@b.com"));

      const listRes = yield* Effect.promise(() =>
        handler(getRequest("/identifiers", asCookie(sid))),
      );
      const list = yield* Effect.promise(() =>
        collectionBody(
          listRes,
          Schema.Array(Schema.Struct({ id: Schema.String, kind: Schema.String })),
        ),
      );
      expect(list).toHaveLength(2);
      const username = list.find((identifier) => identifier.kind === "username");
      const email = list.find((identifier) => identifier.kind === "email");
      assert(username !== undefined && email !== undefined, "both identifiers are listed");

      // Another user cannot delete an identifier they do not own.
      const foreign = yield* Effect.promise(() =>
        handler(deleteRequest(`/identifiers/${username.id}`, asCookie(otherSid))),
      );
      expect(foreign.status).toBe(404);

      // Unknown ids get the same 404 (anti-enumeration).
      const unknown = yield* Effect.promise(() =>
        handler(deleteRequest("/identifiers/nope", asCookie(sid))),
      );
      expect(unknown.status).toBe(404);

      // The owner deletes their username identifier.
      const deleted = yield* Effect.promise(() =>
        handler(deleteRequest(`/identifiers/${username.id}`, asCookie(sid))),
      );
      expect(deleted.status).toBe(204);
      const after = yield* Effect.promise(() => handler(getRequest("/identifiers", asCookie(sid))));
      const remaining = yield* Effect.promise(() => collectionBody(after, IdListBody));
      expect(remaining.map((identifier) => identifier.id)).toEqual([email.id]);

      // The account's only remaining identifier cannot be deleted.
      const last = yield* Effect.promise(() =>
        handler(deleteRequest(`/identifiers/${email.id}`, asCookie(sid))),
      );
      expect(last.status).toBe(403);
    }),
  );

  it("tells a removed address it was removed, through the EmailSender in context", async () => {
    const fixture = makeFixture();
    const sent: Array<{ readonly to: string; readonly purpose: string }> = [];
    const handler = asSameOriginBrowser(
      HttpServer.make({
        services: Layer.merge(
          fixture.services,
          Layer.succeed(EmailSender)({
            send: ({ to, purpose }) => Effect.sync(() => void sent.push({ to, purpose })),
          }),
        ),
        ipRateLimit: false,
        cookie: { secure: false },
      }).handler,
    );
    const up = await handler(authRequest("sign-up", { email: "a@b.com", password: PW }));
    const userId = (await authBody(up, UserIdBody)).user.id;
    const sid = sessionIdFromSetCookie(up);
    fixture.registerUsername(userId, "cooluser");
    const list = await collectionBody(
      await handler(getRequest("/identifiers", asCookie(sid))),
      Schema.Array(Schema.Struct({ id: Schema.String, kind: Schema.String })),
    );
    const email = list.find((identifier) => identifier.kind === "email");
    assert(email !== undefined, "the email is listed");
    sent.length = 0;

    const deleted = await handler(deleteRequest(`/identifiers/${email.id}`, asCookie(sid)));
    expect(deleted.status).toBe(204);
    expect(sent).toEqual([{ to: "a@b.com", purpose: "identifier-removed" }]);
  });

  it("never leaves an account with no identifier when its last two are removed at once", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture);
    const up = await handler(authRequest("sign-up", { email: "a@b.com", password: PW }));
    const userId = (await authBody(up, UserIdBody)).user.id;
    const sid = sessionIdFromSetCookie(up);
    fixture.registerUsername(userId, "cooluser");
    const ids = (
      await collectionBody(await handler(getRequest("/identifiers", asCookie(sid))), IdListBody)
    ).map((identifier) => identifier.id);
    expect(ids).toHaveLength(2);

    const statuses = await Promise.all(
      ids.map((id) => handler(deleteRequest(`/identifiers/${id}`, asCookie(sid)))),
    ).then((responses) => responses.map((response) => response.status).toSorted((a, b) => a - b));
    const left = await collectionBody(
      await handler(getRequest("/identifiers", asCookie(sid))),
      IdListBody,
    );
    expect(statuses).toEqual([204, 403]);
    expect(left).toHaveLength(1);
  });

  it.effect("requires authentication to delete an identifier", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() => handler(deleteRequest("/identifiers/some-id")));
      expect(res.status).toBe(401);
    }),
  );
});

describe("change-password and update-user", () => {
  it.effect("changes the password and honors revokeOtherSessions", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: PW, newPassword: PW2, revokeOtherSessions: true },
            asCookie(sid1),
          ),
        ),
      );
      expect(res.status).toBe(204);

      // The other session was revoked; the current one survives.
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);

      // The old password no longer works; the new one does.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW2 })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("revokes other sessions by default", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest("change-password", { currentPassword: PW, newPassword: PW2 }, asCookie(sid1)),
        ),
      );
      expect(res.status).toBe(204);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);
    }),
  );

  it.effect("keeps other sessions when revokeOtherSessions is false", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: PW, newPassword: PW2, revokeOtherSessions: false },
            asCookie(sid1),
          ),
        ),
      );
      expect(res.status).toBe(204);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(200);
    }),
  );

  it.effect("answers 400 when a beforeChangePassword plugin refuses the new password", () =>
    Effect.gen(function* () {
      const hooks = makePlugin({
        beforeChangePassword: () =>
          Effect.fail(
            new PwnedPasswordError({ message: "This password has appeared in a breach" }),
          ),
      }).pipe(Layer.provide(Hooks.Default));
      const handler = handlerFor(makeFixture({ hooks }));
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest("change-password", { currentPassword: PW, newPassword: PW2 }, asCookie(sid)),
        ),
      );
      expect(res.status).toBe(400);
      expect(yield* Effect.promise(() => res.text())).toContain("PWNED_PASSWORD");
      // Password unchanged.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("lets an account without a password set one on a fresh session", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
      fixture.clearPasswords();

      const res = yield* Effect.promise(() =>
        handler(authRequest("change-password", { newPassword: PW2 }, asCookie(sid1))),
      );
      expect(res.status).toBe(204);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW2 })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("answers 403 when the current password is omitted for an account that has one", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(authRequest("change-password", { newPassword: PW2 }, asCookie(sid))),
      );
      expect(res.status).toBe(403);
      expect(yield* Effect.promise(() => res.text())).toContain("REAUTHENTICATION_REQUIRED");
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("rejects a wrong current password with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: "not-the-password", newPassword: PW2 },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(400);
      // Password unchanged.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("updates the user's profile via PATCH /users/me", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/users/me",
            { data: { type: "users", id: "me", attributes: { name: "Ada Lovelace" } } },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(200);
      const body = yield* Effect.promise(() =>
        resourceBody(
          res,
          Schema.Struct({ name: Schema.optional(Schema.String), email: Schema.String }),
        ),
      );
      expect(body.name).toBe("Ada Lovelace");
      expect(body.email).toBe("a@b.com");

      // The update is visible on subsequent session reads.
      const session = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const read = yield* Effect.promise(() =>
        sessionBody(
          session,
          Schema.Struct({ user: Schema.Struct({ name: Schema.optional(Schema.String) }) }),
        ),
      );
      expect(read.user.name).toBe("Ada Lovelace");
    }),
  );

  it.effect(
    `refuses a name over ${MAX_NAME_LENGTH} characters with 400 and keeps the profile`,
    () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const patch = (name: string) =>
          handler(
            jsonApiRequest(
              "/users/me",
              { data: { type: "users", id: "me", attributes: { name } } },
              asCookie(sid),
            ),
          );

        expect((yield* Effect.promise(() => patch("n".repeat(MAX_NAME_LENGTH)))).status).toBe(200);
        expect((yield* Effect.promise(() => patch("x".repeat(MAX_NAME_LENGTH + 1)))).status).toBe(
          400,
        );
        const session = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, asCookie(sid))),
        );
        const read = yield* Effect.promise(() =>
          sessionBody(
            session,
            Schema.Struct({ user: Schema.Struct({ name: Schema.optional(Schema.String) }) }),
          ),
        );
        expect(read.user.name).toBe("n".repeat(MAX_NAME_LENGTH));
      }),
  );

  it.effect(`refuses a sign-up whose email is over ${MAX_IDENTIFIER_LENGTH} characters`, () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const email = `${"a".repeat(MAX_IDENTIFIER_LENGTH)}@b.com`;
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email, password: PW })),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("requires authentication for PATCH /users/me", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest("/users/me", {
            data: { type: "users", id: "me", attributes: { name: "x" } },
          }),
        ),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("answers 404 for another user's profile", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const otherUp = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "o@b.com", password: PW })),
      );
      const otherId = (yield* Effect.promise(() => authBody(otherUp, UserIdBody))).user.id;

      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            `/users/${otherId}`,
            { data: { type: "users", id: otherId, attributes: { name: "x" } } },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(404);
    }),
  );

  it.effect("refuses a write to the attributes bag", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/users/me",
            { data: { type: "users", id: "me", attributes: { attributes: { role: "admin" } } } },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(400);
      const session = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const read = yield* Effect.promise(() =>
        sessionBody(session, Schema.Struct({ user: Schema.Struct({ attributes: JsonFields }) })),
      );
      expect(read.user.attributes["role"]).toBeUndefined();
    }),
  );
});

describe("email verification roundtrip", () => {
  it.effect("sends a verification email and verifies the token", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentVerificationTokens).toHaveLength(1);

      const token = firstValue(fixture.sentVerificationTokens);
      const verify = yield* Effect.promise(() => handler(authRequest("verify-email", { token })));
      expect(verify.status).toBe(201);
      const body = yield* Effect.promise(() =>
        authBody(verify, Schema.Struct({ user: Schema.Struct({ emailVerified: Schema.Boolean }) })),
      );
      expect(body.user.emailVerified).toBe(true);
      // Auto sign-in after verification sets a session cookie.
      expect(verify.headers.get("set-cookie")).toContain("conduit_session=");

      // Tokens are single use.
      const replay = yield* Effect.promise(() => handler(authRequest("verify-email", { token })));
      expect(replay.status).toBe(400);
    }),
  );

  // The default 60 s resend cooldown holds the second send back, and the
  // answer stays the one an unknown address gets, so it names no account.
  it.effect("holds a resend back inside the cooldown with the same answer", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const first = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      const second = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      const unknown = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "no@one.com" })),
      );
      expect([first.status, second.status, unknown.status]).toEqual([202, 202, 202]);
      expect(yield* Effect.promise(() => second.text())).toBe(
        yield* Effect.promise(() => unknown.text()),
      );
      expect(fixture.sentVerificationTokens).toHaveLength(1);
      // The link sent first still verifies.
      const verify = yield* Effect.promise(() =>
        handler(authRequest("verify-email", { token: firstValue(fixture.sentVerificationTokens) })),
      );
      expect(verify.status).toBe(201);
    }),
  );

  // An unverified account's send is detached, so a vendor failure is the
  // scheduler's to report and the answer is the one any other address gets.
  it.effect("answers an unverified account alike when its send fails", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({
        verificationSendEmail: () =>
          Effect.fail(new EmailVerificationError({ message: "mail provider down" })),
      });
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const known = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      const unknown = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "no@one.com" })),
      );
      expect([known.status, unknown.status]).toEqual([202, 202]);
      expect(yield* Effect.promise(() => known.text())).toBe(
        yield* Effect.promise(() => unknown.text()),
      );
    }),
  );

  it.effect("acknowledges uniformly for unknown emails (anti-enumeration)", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);

      const res = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "no@one.com" })),
      );
      expect(res.status).toBe(202);
      expect(yield* Effect.promise(() => res.text())).toBe("");
      expect(fixture.sentVerificationTokens).toHaveLength(0);
    }),
  );
});

describe("password reset roundtrip", () => {
  it.effect("requests a reset, resets the password, and invalidates the token", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const request = yield* Effect.promise(() =>
        handler(authRequest("request-reset", { email: "a@b.com" })),
      );
      expect(request.status).toBe(202);
      expect(yield* Effect.promise(() => request.text())).toBe("");
      expect(fixture.sentResetTokens).toHaveLength(1);

      const token = firstValue(fixture.sentResetTokens);
      const reset = yield* Effect.promise(() =>
        handler(authRequest("reset-password", { token, newPassword: PW2 })),
      );
      expect(reset.status).toBe(204);

      // Old password fails, new password works.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW2 })),
        )).status,
      ).toBe(201);

      // Reset tokens are single use.
      const replay = yield* Effect.promise(() =>
        handler(authRequest("reset-password", { token, newPassword: "another-pw-789" })),
      );
      expect(replay.status).toBe(400);
    }),
  );

  it.effect("acknowledges uniformly for unknown emails (anti-enumeration)", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);

      const res = yield* Effect.promise(() =>
        handler(authRequest("request-reset", { email: "no@one.com" })),
      );
      expect(res.status).toBe(202);
      expect(yield* Effect.promise(() => res.text())).toBe("");
      expect(fixture.sentResetTokens).toHaveLength(0);
    }),
  );
});

describe("CSRF protection (trusted origins)", () => {
  it.effect("rejects state-changing requests from untrusted origins with 403", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        trustedOrigins: ["https://app.example.com"],
        sameOriginBrowser: false,
      });
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "a@b.com", password: PW },
            { origin: "https://evil.example" },
          ),
        ),
      );
      expect(res.status).toBe(403);
    }),
  );

  it.effect("allows same-origin, trusted-origin, and origin-less requests", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        trustedOrigins: ["https://app.example.com"],
        sameOriginBrowser: false,
      });

      // Same origin as the request URL.
      const same = yield* Effect.promise(() =>
        handler(
          authRequest("sign-up", { email: "s@b.com", password: PW }, { origin: "http://test" }),
        ),
      );
      expect(same.status).toBe(201);

      // Explicitly trusted cross-origin.
      const trusted = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "t@b.com", password: PW },
            { origin: "https://app.example.com" },
          ),
        ),
      );
      expect(trusted.status).toBe(201);

      // No Origin header (curl / server-to-server).
      const none = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "n@b.com", password: PW })),
      );
      expect(none.status).toBe(201);
    }),
  );

  it.effect("does not block safe methods on origin mismatch", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });
      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { origin: "https://evil.example" })),
      );
      // Passes CSRF (GET) and reaches the handler, which answers 401.
      expect(res.status).toBe(401);
    }),
  );

  it.effect("uses Referer as CSRF fallback when Origin is absent", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });

      // Referer with a matching origin → allowed.
      const sameReferer = yield* Effect.promise(() =>
        handler(
          new Request("http://test/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json", referer: "http://test/page" },
            body: toJson(signUpDocument({ email: "a@b.com", password: PW })),
          }),
        ),
      );
      expect(sameReferer.status).toBe(201);

      // Referer with a cross-origin → blocked.
      const crossReferer = yield* Effect.promise(() =>
        handler(
          new Request("http://test/users", {
            method: "POST",
            headers: {
              "content-type": "application/vnd.api+json",
              referer: "https://evil.example/page",
            },
            body: toJson(signUpDocument({ email: "b@b.com", password: PW })),
          }),
        ),
      );
      expect(crossReferer.status).toBe(403);
    }),
  );

  it("exempts only the cross-site protocol endpoints, in their exact spelling", async () => {
    const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });
    const evil = { origin: "https://evil.example" };
    const postFrom = (path: string) =>
      handler(new Request(`http://test${path}`, { method: "POST", headers: evil }));

    // The token endpoint, dynamic registration, the SAML ACS and SLO endpoints
    // and back-channel logout are posted to cross-site by design and carry their own proof: they reach the router
    // (here `404`, their modules are not configured), never `403`.
    await inSequence(
      [
        "/oauth2/token",
        "/oauth2/revoke",
        "/oauth2/introspect",
        "/oauth2/par",
        "/register",
        "/sso/saml/acs/acme",
        "/sso/saml/slo/acme",
        "/sso/oidc/backchannel-logout/acme",
      ],
      async (path) => {
        expect((await postFrom(path)).status).not.toBe(403);
      },
    );
    // Any other spelling, a neighbouring path or another method meets the gate.
    await inSequence(
      [
        "/OAuth2/Token",
        "/oauth2/token/",
        "/oauth2/revoke/",
        "/oauth2/introspect/",
        "/register/client-1",
        "/sso/saml/acs/acme/",
        "/sso/saml/acs",
        "/sso/saml/slo/acme/",
        "/sso/oidc/backchannel-logout",
        "/sso/callback",
        "/sso-authorizations",
      ],
      async (path) => {
        expect((await postFrom(path)).status).toBe(403);
      },
    );
    const put = await handler(
      new Request("http://test/register", { method: "PUT", headers: evil }),
    );
    expect(put.status).toBe(403);
  });

  it.effect("applies the CSRF check to POST /tokens (JWT issuance)", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });

      // Minting a JWT from a cross-origin Referer should be blocked.
      const res = yield* Effect.promise(() =>
        handler(
          new Request("http://test/tokens", {
            method: "POST",
            headers: { referer: "https://evil.example/page" },
          }),
        ),
      );
      // Blocked by CSRF (not 401 or 404 — those would mean CSRF was bypassed).
      expect(res.status).toBe(403);
    }),
  );
  it.effect("refuses a write that carries the session cookie and no origin signal", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { sameOriginBrowser: false });
      const up = yield* Effect.promise(() =>
        handler(
          authRequest("sign-up", { email: "a@b.com", password: PW }, { origin: "http://test" }),
        ),
      );
      const sid = sessionIdFromSetCookie(up);
      const change = (headers: Record<string, string>) =>
        handler(authRequest("change-password", { currentPassword: PW, newPassword: PW2 }, headers));

      // A server-side caller that forwards the cookie without the browser's headers.
      expect((yield* Effect.promise(() => change(asCookie(sid)))).status).toBe(403);
      // The browser's own request names where it came from.
      expect(
        (yield* Effect.promise(() => change({ ...asCookie(sid), "sec-fetch-site": "same-origin" })))
          .status,
      ).toBe(204);
      // A bearer caller sends no cookie, so it passes without one.
      const bearer = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: PW2, newPassword: PW },
            { authorization: `Bearer ${sid}` },
          ),
        ),
      );
      expect(bearer.status).not.toBe(403);
    }),
  );

  it.effect("decides by Sec-Fetch-Site before Origin", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        trustedOrigins: ["https://app.example.com"],
        sameOriginBrowser: false,
      });
      const signUpFrom = (email: string, headers: Record<string, string>) =>
        handler(authRequest("sign-up", { email, password: PW }, headers));

      // Cross-site and same-site pass only with a trusted Origin.
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("x@b.com", {
            "sec-fetch-site": "cross-site",
            origin: "https://evil.example",
          }),
        )).status,
      ).toBe(403);
      expect(
        (yield* Effect.promise(() => signUpFrom("y@b.com", { "sec-fetch-site": "cross-site" })))
          .status,
      ).toBe(403);
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("z@b.com", {
            "sec-fetch-site": "cross-site",
            origin: "https://app.example.com",
          }),
        )).status,
      ).toBe(201);
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("s@b.com", {
            "sec-fetch-site": "same-site",
            origin: "https://evil.example",
          }),
        )).status,
      ).toBe(403);
      // A navigation the user started is never a write the page asked for.
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("n@b.com", { "sec-fetch-site": "none", origin: "http://test" }),
        )).status,
      ).toBe(403);
      expect(
        (yield* Effect.promise(() => signUpFrom("u@b.com", { "sec-fetch-site": "sideways" })))
          .status,
      ).toBe(403);
      // Same-origin passes, whatever a Referer says.
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("o@b.com", {
            "sec-fetch-site": "same-origin",
            referer: "https://evil.example/page",
          }),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect(
    "in report mode, logs what Fetch Metadata would refuse and applies only the Origin check",
    () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const handler = handlerFor(makeFixture(), {
          sameOriginBrowser: false,
          csrf: { fetchMetadata: "report" },
          layer: Logger.layer([collector]),
        });
        const up = yield* Effect.promise(() =>
          handler(
            authRequest("sign-up", { email: "a@b.com", password: PW }, { origin: "http://test" }),
          ),
        );
        const sid = sessionIdFromSetCookie(up);
        expect(logs.some((log) => log.message.includes("CSRF"))).toBe(false);

        const change = yield* Effect.promise(() =>
          handler(
            authRequest(
              "change-password",
              { currentPassword: PW, newPassword: PW2 },
              asCookie(sid),
            ),
          ),
        );
        expect(change.status).toBe(204);
        expect(
          logs.some(
            (log) => log.level === "Warn" && log.message.includes("CSRF check (report mode)"),
          ),
        ).toBe(true);

        // What the Origin check refuses is still refused.
        const evil = yield* Effect.promise(() =>
          handler(
            authRequest(
              "sign-up",
              { email: "e@b.com", password: PW },
              { "sec-fetch-site": "cross-site", origin: "https://evil.example" },
            ),
          ),
        );
        expect(evil.status).toBe(403);
      }),
  );

  it("refuses the simple-request content types on a cookie-authenticated JSON:API route", async () => {
    const handler = handlerFor(makeFixture());
    const sid = await signUp(handler, "a@b.com");
    const body = toJson({
      data: {
        type: "user-passwords",
        id: "me",
        attributes: { currentPassword: PW, newPassword: PW2 },
      },
    });
    await inSequence(
      [
        "text/plain",
        "text/plain; application/json",
        "text/plain;charset=UTF-8",
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded; application/vnd.api+json",
        "multipart/form-data; boundary=x",
        "multipart/form-data; boundary=x; application/vnd.api+json",
      ],
      async (contentType) => {
        const res = await handler(
          new Request("http://test/users/me/password", {
            method: "PATCH",
            headers: { ...asCookie(sid), "content-type": contentType },
            body,
          }),
        );
        expect(res.status, contentType).toBe(415);
      },
    );
    // The password is unchanged.
    expect(
      (await handler(authRequest("password", { email: "a@b.com", password: PW }))).status,
    ).toBe(201);
  });
});

/** A body streamed in `chunkSize` pieces with no `Content-Length`, counting what was pulled. */
const streamedBody = (text: string, chunkSize: number) => {
  const bytes = new TextEncoder().encode(text);
  let offset = 0;
  const pulled = { bytes: 0 };
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.length) return controller.close();
      const chunk = bytes.slice(offset, offset + chunkSize);
      offset += chunk.length;
      pulled.bytes += chunk.length;
      controller.enqueue(chunk);
    },
  });
  return { stream, pulled };
};

// `duplex` is required for a streamed body but missing from the DOM lib's `RequestInit`.
const streamedRequest = (
  stream: ReadableStream<Uint8Array>,
  headers: Record<string, string>,
): Request => {
  const init: RequestInit & { readonly duplex: "half" } = {
    method: "POST",
    headers: { "content-type": "application/vnd.api+json", ...headers },
    body: stream,
    duplex: "half",
  };
  return new Request("http://test/users", init);
};

const streamedSignUp = (stream: ReadableStream<Uint8Array>) => streamedRequest(stream, {});

describe("request body size limit", () => {
  it.effect("rejects requests whose Content-Length exceeds maxBodySize with 413", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 100 });
      const res = yield* Effect.promise(() =>
        handler(
          new Request("http://test/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json", "content-length": "101" },
            body: toJson(signUpDocument({ email: "a@b.com", password: PW })),
          }),
        ),
      );
      expect(res.status).toBe(413);
      const body = yield* Effect.promise(() => jsonBody(res, MessageBody));
      expect(body.message).toBe("Payload too large");
    }),
  );

  it.effect("allows requests within the body size limit", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 65536 });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
    }),
  );

  it.effect(
    "counts a body without Content-Length and refuses it with 413 at the limit, creating no user",
    () =>
      Effect.gen(function* () {
        const handler = handlerFor(makeFixture(), { maxBodySize: 1024 });
        const document = toJson(
          signUpDocument({ email: "big@b.com", password: PW, name: "x".repeat(1_000_000) }),
        );
        const { stream, pulled } = streamedBody(document, 256);
        const res = yield* Effect.promise(() => handler(streamedSignUp(stream)));
        expect(res.status).toBe(413);
        expect((yield* Effect.promise(() => jsonBody(res, MessageBody))).message).toBe(
          "Payload too large",
        );
        // The read stopped at the limit rather than buffering the whole body.
        // The source runs chunks ahead of the reader before the cancellation
        // propagates, and how many depends on the Node version (Node 26 lets
        // one more 256-byte chunk through than Node 24), so allow that slack.
        expect(pulled.bytes).toBeLessThanOrEqual(1024 + 256 * 4);
        // No user was created: the address is still free.
        const signUpResponse = yield* Effect.promise(() =>
          handler(authRequest("sign-up", { email: "big@b.com", password: PW })),
        );
        expect(signUpResponse.status).toBe(201);
      }),
  );

  it.effect("refuses a body that streams past an understated Content-Length", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 200 });
      const { stream } = streamedBody("x".repeat(1000), 100);
      const res = yield* Effect.promise(() =>
        handler(streamedRequest(stream, { "content-length": "10" })),
      );
      expect(res.status).toBe(413);
    }),
  );

  it.effect("refuses JSON nested past any real document with 400, and other bodies never", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture());
      const deep = `${"[".repeat(9000)}${"]".repeat(9000)}`;
      const post = (path: string, contentType: string, body: string) =>
        Effect.promise(() =>
          handler(
            new Request(`http://test${path}`, {
              method: "POST",
              headers: { "content-type": contentType },
              body,
            }),
          ),
        );
      const attributes = `"attributes":{"email":"a@b.com","password":"${PW}","attributes":{"a":${deep}}}`;
      const document = `{"data":{"type":"users",${attributes}}}`;
      const refused = yield* post("/users", "application/vnd.api+json", document);
      expect(refused.status).toBe(400);
      expect(yield* Effect.promise(() => jsonBody(refused, MessageBody))).toEqual({
        message: "Bad Request",
      });
      const form = yield* post("/users", "application/x-www-form-urlencoded", `a=${deep}`);
      expect(form.status).toBe(415);
    }),
  );

  it.effect("serves a streamed body within the limit", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 65536 });
      const { stream } = streamedBody(
        toJson(signUpDocument({ email: "a@b.com", password: PW })),
        16,
      );
      const res = yield* Effect.promise(() => handler(streamedSignUp(stream)));
      expect(res.status).toBe(201);
    }),
  );
});

describe("mount prefix: 404 for out-of-prefix paths", () => {
  it.effect("returns 404 for paths outside the configured prefix", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(404);
      const body = yield* Effect.promise(() => jsonBody(res, MessageBody));
      expect(body.message).toBe("Not Found");
    }),
  );

  it.effect("returns 404 for completely unrelated paths when prefix is set", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });
      const res = yield* Effect.promise(() => handler(getRequest("/other-service/data")));
      expect(res.status).toBe(404);
    }),
  );

  it.effect("routes prefixed paths correctly and leaves non-prefixed as 404", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });

      // Correct prefixed path → 201.
      const prefixed = yield* Effect.promise(() =>
        handler(
          writeRequest(
            "POST",
            "/api/auth/users",
            signUpDocument({ email: "a@b.com", password: PW }),
          ),
        ),
      );
      expect(prefixed.status).toBe(201);

      // Same path without prefix → 404.
      const unprefixed = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "b@b.com", password: PW })),
      );
      expect(unprefixed.status).toBe(404);
    }),
  );
});

describe("optional features return 404 when not configured", () => {
  it.effect("answers 404 on feature endpoints with the base fixture", () =>
    Effect.gen(function* () {
      const handler = handlerFor(); // base services: no MagicLink/EmailOtp/MultiFactor layers
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const magicLink = yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "a@b.com" })),
      );
      expect(magicLink.status).toBe(404);
      expect(
        (yield* Effect.promise(() => jsonBody(magicLink, ErrorDocumentBody))).errors[0]?.status,
      ).toBe("404");

      const emailOtp = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "a@b.com", purpose: "sign-in" })),
      );
      expect(emailOtp.status).toBe(404);

      const verifyTotp = yield* Effect.promise(() =>
        handler(authRequest("verify-totp", { token: "x", code: "000000" })),
      );
      expect(verifyTotp.status).toBe(404);

      const enable = yield* Effect.promise(() =>
        handler(authRequest("enable-mfa", { password: PW }, asCookie(sid))),
      );
      expect(enable.status).toBe(404);
    }),
  );
});

describe("magic link", () => {
  it.effect("sends a link, verifies it into a session, and rejects replays", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "ml@example.com" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentMagicLinkTokens).toHaveLength(1);

      const token = firstValue(fixture.sentMagicLinkTokens);
      const verify = yield* Effect.promise(() => handler(authRequest("magic-link", { token })));
      expect(verify.status).toBe(201);
      const body = yield* Effect.promise(() => authBody(verify, UserVerificationBody));
      // A verified link proves email ownership: the user is auto-created verified.
      expect(body.user.email).toBe("ml@example.com");
      expect(body.user.emailVerified).toBe(true);
      expect(body.needsEmailVerification).toBe(false);

      const sid = sessionIdFromSetCookie(verify);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))))).status,
      ).toBe(200);

      // Tokens are single use.
      const replay = yield* Effect.promise(() => handler(authRequest("magic-link", { token })));
      expect(replay.status).toBe(400);
    }),
  );

  it("answers a reset's too-short password with the policy's code, and keeps the token", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    await signUp(handler, "reset-policy@example.com");
    await handler(authRequest("request-reset", { email: "reset-policy@example.com" }));
    const token = firstValue(fixture.sentResetTokens);
    const refused = await handler(authRequest("reset-password", { token, newPassword: "short" }));
    expect(refused.status).toBe(400);
    const error = (
      await jsonBody(
        refused,
        Schema.Struct({
          errors: Schema.Array(
            Schema.Struct({ meta: Schema.optional(Schema.Struct({ code: Schema.String })) }),
          ),
        }),
      )
    ).errors[0];
    expect(error?.meta?.code).toBe("PASSWORD_TOO_SHORT");
    const reset = await handler(authRequest("reset-password", { token, newPassword: PW }));
    expect(reset.status).toBe(204);
  });

  it("answers an enrolled user's link with a second-factor challenge and no session", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    await signUp(handler, "ml2fa@example.com");
    // A verified address, so the link is not its first proof (which clears the enrolment).
    await handler(authRequest("send-verification", { email: "ml2fa@example.com" }));
    const verified = await handler(
      authRequest("verify-email", { token: firstValue(fixture.sentVerificationTokens) }),
    );
    expect(verified.status).toBe(201);
    // The first proof cleared the sign-up's password: set it again by reset.
    await handler(authRequest("request-reset", { email: "ml2fa@example.com" }));
    const reset = await handler(
      authRequest("reset-password", {
        token: firstValue(fixture.sentResetTokens),
        newPassword: PW,
      }),
    );
    expect(reset.status).toBe(204);
    const sid = await signIn(handler, "ml2fa@example.com");
    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const enrollment = await metaBody(enable, TotpEnrollmentBody);
    const confirm = await handler(
      authRequest("confirm-mfa", { code: await previousTotpFor(enrollment.secret) }, asCookie(sid)),
    );
    expect(confirm.status).toBe(200);

    await handler(authRequest("send-magic-link", { email: "ml2fa@example.com" }));
    const gated = await handler(
      authRequest("magic-link", { token: firstValue(fixture.sentMagicLinkTokens) }),
    );

    expect(gated.status).toBe(202);
    expect(gated.headers.get("set-cookie")).toBeNull();
    expect(gated.headers.get("cache-control")).toBe("no-store");
    const body = await authBody(
      gated,
      Schema.Struct({ secondFactor: Schema.optional(Schema.Struct({ token: Schema.String })) }),
    );
    assert(body.secondFactor !== undefined, "the link is gated on the second factor");
    const redeemed = await handler(
      authRequest("verify-totp", {
        token: body.secondFactor.token,
        code: await totpFor(enrollment.secret),
      }),
    );
    expect(redeemed.status).toBe(201);
  });

  it.effect("rejects unknown tokens with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("magic-link", { token: "nope" })),
      );
      expect(res.status).toBe(400);
    }),
  );
});

describe("POST /otp-challenges hands its captchaToken to beforeSendCode", () => {
  /** Hooks whose send gate admits only the captcha token `"ok"`, as a captcha would. */
  const captchaHooks = makePlugin({
    beforeSendCode: (attempt) =>
      attempt.captchaToken === "ok"
        ? Effect.succeed(attempt)
        : Effect.fail(new CaptchaError({ message: "Captcha verification failed" })),
  }).pipe(Layer.provide(Hooks.Default));

  it.each([
    { flow: "send-magic-link", fields: { email: "cap@example.com" } },
    { flow: "send-email-otp", fields: { email: "cap@example.com", purpose: "sign-in" } },
    { flow: "send-phone-otp", fields: { phoneNumber: "+15550100", purpose: "sign-in" } },
  ] as const)("$flow answers 400 without a token and 202 with one", async ({ flow, fields }) => {
    const fixture = makeFixture({ hooks: captchaHooks });
    const handler = handlerFor(fixture, { features: true });
    const sent = () =>
      fixture.sentMagicLinkTokens.length + fixture.sentOtps.length + fixture.sentPhoneOtps.length;

    expect((await handler(authRequest(flow, fields))).status).toBe(400);
    expect((await handler(authRequest(flow, { ...fields, captchaToken: "bad" }))).status).toBe(400);
    expect(sent()).toBe(0);
    expect((await handler(authRequest(flow, { ...fields, captchaToken: "ok" }))).status).toBe(202);
    expect(sent()).toBe(1);
  });

  it.effect(
    "POST /password-resets answers 400 without a token and 202 with one, for any address",
    () =>
      Effect.gen(function* () {
        const fixture = makeFixture({ hooks: captchaHooks });
        const handler = handlerFor(fixture);
        yield* Effect.promise(() => signUp(handler, "cap@example.com"));

        const refused = yield* Effect.promise(() =>
          Promise.all(
            ["cap@example.com", "nobody@example.com"].flatMap((email) => [
              handler(authRequest("request-reset", { email })),
              handler(authRequest("request-reset", { email, captchaToken: "bad" })),
            ]),
          ),
        );
        expect(refused.map((res) => res.status)).toEqual([400, 400, 400, 400]);
        expect(fixture.sentResetTokens).toHaveLength(0);
        expect(
          (yield* Effect.promise(() =>
            handler(authRequest("request-reset", { email: "cap@example.com", captchaToken: "ok" })),
          )).status,
        ).toBe(202);
        expect(fixture.sentResetTokens).toHaveLength(1);
      }),
  );
});

describe("email OTP", () => {
  it.effect("sends a sign-in OTP and signs the user in with it", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "otp@example.com", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentOtps).toHaveLength(1);
      expect(firstValue(fixture.sentOtps).purpose).toBe("sign-in");

      const otp = firstValue(fixture.sentOtps).otp;
      const res = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "otp@example.com", otp })),
      );
      expect(res.status).toBe(201);
      const body = yield* Effect.promise(() => authBody(res, UserEmailVerifiedBody));
      expect(body.user.email).toBe("otp@example.com");
      expect(body.user.emailVerified).toBe(true);

      const sid = sessionIdFromSetCookie(res);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))))).status,
      ).toBe(200);
    }),
  );

  it.effect("binds a sign-in code to the browser that asked for it under requesterBinding", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ otpRequesterBinding: true });
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "bound@example.com", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      const setCookie = send.headers.get("set-cookie") ?? "";
      expect(setCookie).toMatch(/^conduit_session_otp_email=[^;]+;/);
      expect(setCookie).toContain("HttpOnly");
      expect(send.headers.get("cache-control")).toContain("no-store");
      const attempt = setCookie.split(";")[0] ?? "";

      const otp = firstValue(fixture.sentOtps).otp;
      const elsewhere = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "bound@example.com", otp })),
      );
      expect(elsewhere.status).toBe(400);
      const here = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "bound@example.com", otp }, { cookie: attempt })),
      );
      expect(here.status).toBe(201);
    }),
  );

  it.effect("sets no attempt cookie without requesterBinding", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const send = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "plain@example.com", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      expect(send.headers.get("set-cookie")).toBeNull();
    }),
  );

  it.effect("rejects wrong OTP attempts with 400", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "otp@example.com", purpose: "sign-in" })),
      );
      const otp = firstValue(fixture.sentOtps).otp;
      const wrong = otp === "000000" ? "111111" : "000000";

      const res = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "otp@example.com", otp: wrong })),
      );
      expect(res.status).toBe(400);

      // The correct code still works after a single failed attempt.
      const ok = yield* Effect.promise(() =>
        handler(authRequest("email-otp", { email: "otp@example.com", otp })),
      );
      expect(ok.status).toBe(201);
    }),
  );
});

const totpFor = (secret: string) => Effect.runPromise(generateTotp(secret));
// The previous time step's code (within the default ±1 window). Confirming
// enrollment with it leaves the current step's code unused, so the replay
// guard doesn't reject the later challenge redemption.
const previousTotpFor = (secret: string) =>
  Effect.runPromise(
    generateHotp(secret, Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000 / 30) - 1),
  );

describe("multi-factor", () => {
  it("enables, confirms, gates sign-in, and redeems a TOTP challenge", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "2fa@example.com");
    fixture.verifyAddress("2fa@example.com");

    // Wrong password cannot enable.
    const denied = await handler(
      authRequest("enable-mfa", { password: "wrong-password" }, asCookie(sid)),
    );
    expect(denied.status).toBe(400);

    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    expect(enable.status).toBe(201);
    const enrollment = await metaBody(
      enable,
      Schema.Struct({
        secret: Schema.String,
        totpUri: Schema.String,
        backupCodes: Schema.Array(Schema.String),
      }),
    );
    expect(enrollment.totpUri).toMatch(/^otpauth:\/\/totp\//);
    expect(enrollment.backupCodes).toHaveLength(10);

    // Until confirmed, sign-in is not gated.
    const ungated = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    expect(ungated.headers.get("set-cookie")).toContain("conduit_session=");

    const confirm = await handler(
      authRequest("confirm-mfa", { code: await previousTotpFor(enrollment.secret) }, asCookie(sid)),
    );
    expect(confirm.status).toBe(200);

    // Sign-in now returns a second-factor challenge and NO session cookie.
    const gated = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    // `202`: the challenge to redeem, and no user until it is redeemed.
    expect(gated.status).toBe(202);
    expect(gated.headers.get("set-cookie")).toBeNull();
    // The challenge's id redeems the second factor.
    expect(gated.headers.get("cache-control")).toBe("no-store");
    const gatedBody = await authBody(
      gated,
      Schema.Struct({
        user: Schema.optional(Schema.Unknown),
        secondFactor: Schema.optional(
          Schema.Struct({ token: Schema.String, expiresAt: Schema.Finite }),
        ),
      }),
    );
    expect(gatedBody.user).toBeUndefined();
    assert(gatedBody.secondFactor !== undefined, "sign-in is gated on the second factor");

    // Wrong TOTP code -> 401 (the challenge remains redeemable).
    const code = await totpFor(enrollment.secret);
    const badCode = code === "000000" ? "111111" : "000000";
    const rejected = await handler(
      authRequest("verify-totp", {
        token: gatedBody.secondFactor.token,
        code: badCode,
      }),
    );
    expect(rejected.status).toBe(401);

    // Correct TOTP code redeems the challenge into a session.
    const verified = await handler(
      authRequest("verify-totp", { token: gatedBody.secondFactor.token, code }),
    );
    expect(verified.status).toBe(201);
    const verifiedBody = await authBody(verified, UserEmailBody);
    expect(verifiedBody.user.email).toBe("2fa@example.com");
    const newSid = sessionIdFromSetCookie(verified);
    expect((await handler(getRequest(CURRENT_SESSION, asCookie(newSid)))).status).toBe(200);

    // The pending token was consumed (one-time use).
    const replay = await handler(
      authRequest("verify-totp", { token: gatedBody.secondFactor.token, code }),
    );
    expect(replay.status).toBe(401);
  });

  it("redeems backup codes exactly once", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "2fa@example.com");
    fixture.verifyAddress("2fa@example.com");

    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const enrollment = await metaBody(enable, TotpEnrollmentBody);
    await handler(
      authRequest("confirm-mfa", { code: await totpFor(enrollment.secret) }, asCookie(sid)),
    );

    const challengeToken = async (): Promise<string> => {
      const res = await handler(
        authRequest("password", { email: "2fa@example.com", password: PW }),
      );
      const body = await authBody(res, SecondFactorBody);
      assert(body.secondFactor !== undefined, "sign-in is gated on the second factor");
      return body.secondFactor.token;
    };

    const backupCode = firstValue(enrollment.backupCodes);
    const first = await handler(
      authRequest("verify-backup-code", {
        token: await challengeToken(),
        code: backupCode,
      }),
    );
    expect(first.status).toBe(201);
    expect(first.headers.get("set-cookie")).toContain("conduit_session=");

    // The same backup code cannot be used again.
    const second = await handler(
      authRequest("verify-backup-code", {
        token: await challengeToken(),
        code: backupCode,
      }),
    );
    expect(second.status).toBe(401);
  });

  it("regenerates backup codes and disables multi-factor with the password", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "2fa@example.com");
    fixture.verifyAddress("2fa@example.com");

    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const enrollment = await metaBody(enable, TotpEnrollmentBody);
    await handler(
      authRequest("confirm-mfa", { code: await totpFor(enrollment.secret) }, asCookie(sid)),
    );

    const regen = await handler(
      authRequest("regenerate-backup-codes", { password: PW }, asCookie(sid)),
    );
    expect(regen.status).toBe(201);
    const regenBody = await metaBody(
      regen,
      Schema.Struct({ backupCodes: Schema.Array(Schema.String) }),
    );
    expect(regenBody.backupCodes).toHaveLength(10);
    expect(regenBody.backupCodes).not.toEqual(enrollment.backupCodes);

    // Old backup codes were invalidated by regeneration.
    const gated = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    const gatedBody = await authBody(gated, SecondFactorBody);
    assert(gatedBody.secondFactor !== undefined, "sign-in is gated on the second factor");
    const staleCode = await handler(
      authRequest("verify-backup-code", {
        token: gatedBody.secondFactor.token,
        code: firstValue(enrollment.backupCodes),
      }),
    );
    expect(staleCode.status).toBe(401);

    // Disable requires the password; afterwards sign-in is no longer gated.
    const disableDenied = await handler(
      authRequest("disable-mfa", { password: "wrong-password" }, asCookie(sid)),
    );
    expect(disableDenied.status).toBe(400);

    const disable = await handler(authRequest("disable-mfa", { password: PW }, asCookie(sid)));
    expect(disable.status).toBe(204);

    const after = await handler(
      authRequest("password", { email: "2fa@example.com", password: PW }),
    );
    expect(after.status).toBe(201);
    expect(after.headers.get("set-cookie")).toContain("conduit_session=");
  });
});

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
/** RFC 8628 §3.1 / §3.4 requests are form-encoded. */
const formRequest = (path: string, params: Record<string, string>) =>
  new Request(`http://test${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });
const OAuthErrorBody = Schema.Struct({ error: Schema.String });
const CodeBody = Schema.Struct({ device_code: Schema.String, user_code: Schema.String });
const TokenBody = Schema.Struct({
  access_token: Schema.String,
  token_type: Schema.String,
  expires_in: Schema.Finite,
  scope: Schema.String,
});
const begin = async (handler: Handler, params: Record<string, string> = { client_id: "cli" }) =>
  jsonBody(await handler(formRequest("/device/code", params)), CodeBody);
const poll = (handler: Handler, deviceCode: string, clientId = "cli") =>
  handler(
    formRequest("/device/token", {
      grant_type: DEVICE_GRANT,
      device_code: deviceCode,
      client_id: clientId,
    }),
  );
const oauthError = async (res: Response) => {
  expect(res.status).toBe(400);
  return (await jsonBody(res, OAuthErrorBody)).error;
};

/** Push every stored session's sign-in past the five-minute window. */
const ageSessions = (fixture: Fixture) =>
  fixture.editSessions((session) => ({
    ...session,
    createdAt: DateTime.subtract(session.createdAt, { minutes: 10 }),
  }));
const reauthenticate = (proof: Schema.Json, headers: Record<string, string>) =>
  writeRequest(
    "POST",
    "/reauthentications",
    { data: { type: "reauthentications", attributes: { proof } } },
    headers,
  );

describe("HTTP device authorization (RFC 8628)", () => {
  it("runs the full device flow: code -> approve -> token", async () => {
    const handler = handlerFor(makeFixture(), { features: true });

    const codeRes = await handler(formRequest("/device/code", { client_id: "cli" }));
    expect(codeRes.status).toBe(200);
    const code = await jsonBody(codeRes, CodeBody);

    // Polling before approval yields authorization_pending (400).
    expect(await oauthError(await poll(handler, code.device_code))).toBe("authorization_pending");

    // Approve from an authenticated verification page.
    const sid = await signUp(handler, "device-user@example.com");
    const approve = await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)));
    expect(approve.status).toBe(200);

    // Now the device gets a token response, and no cookie.
    const token = await poll(handler, code.device_code);
    expect(token.status).toBe(200);
    expect(token.headers.get("set-cookie")).toBeNull();
    const body = await jsonBody(token, TokenBody);
    expect(body.token_type).toBe("Bearer");
    expect(body.expires_in).toBeGreaterThan(0);
    // The access token is a session token, presented as a bearer.
    const current = await handler(
      getRequest(CURRENT_SESSION, { authorization: `Bearer ${body.access_token}` }),
    );
    expect(current.status).toBe(200);
  });

  it.effect("accepts JSON requests too", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const codeRes = yield* Effect.promise(() =>
        handler(jsonRequest("/device/code", { client_id: "cli" })),
      );
      expect(codeRes.status).toBe(200);
      const code = yield* Effect.promise(() => jsonBody(codeRes, CodeBody));
      const pending = yield* Effect.promise(() =>
        handler(
          jsonRequest("/device/token", {
            grant_type: DEVICE_GRANT,
            device_code: code.device_code,
            client_id: "cli",
          }),
        ),
      );
      expect(yield* Effect.promise(() => oauthError(pending))).toBe("authorization_pending");
    }),
  );

  it.effect("speaks RFC 8628's wire format, never a JSON:API document", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });

      const codeRes = yield* Effect.promise(() =>
        handler(formRequest("/device/code", { client_id: "cli" })),
      );
      const code = yield* Effect.promise(() =>
        expectSpecJson(codeRes, "application/json", [
          "device_code",
          "user_code",
          "verification_uri",
          "verification_uri_complete",
          "expires_in",
          "interval",
        ]),
      );
      const deviceCode = yield* Schema.decodeUnknownEffect(Schema.String)(code["device_code"]);
      const userCode = yield* Schema.decodeUnknownEffect(Schema.String)(code["user_code"]);
      const verificationUri = yield* Schema.decodeUnknownEffect(Schema.String)(
        code["verification_uri"],
      );
      expect(code["verification_uri_complete"]).toBe(
        `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
      );

      // The poll's refusal is an RFC 6749 §5.2 error object.
      const pending = yield* Effect.promise(() => poll(handler, deviceCode));
      expect(pending.status).toBe(400);
      const refusal = yield* Effect.promise(() =>
        expectSpecJson(pending, "application/json", ["error"]),
      );
      expect(refusal["error"]).toBe("authorization_pending");

      const sid = yield* Effect.promise(() => signUp(handler, "device-wire@example.com"));
      expect(
        (yield* Effect.promise(() =>
          handler(deviceDecisionRequest(userCode, "approved", asCookie(sid))),
        )).status,
      ).toBe(200);
      const token = yield* Effect.promise(() => poll(handler, deviceCode));
      expect(token.status).toBe(200);
      yield* Effect.promise(() =>
        expectSpecJson(token, "application/json", [
          "access_token",
          "token_type",
          "expires_in",
          "scope",
        ]),
      );
    }),
  );

  it("refuses a malformed poll with the RFC's error codes", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const code = await begin(handler);
    const token = (params: Record<string, string>) =>
      handler(formRequest("/device/token", params)).then(oauthError);

    expect(await token({ device_code: code.device_code, client_id: "cli" })).toBe(
      "invalid_request",
    );
    expect(
      await token({
        grant_type: "authorization_code",
        device_code: code.device_code,
        client_id: "cli",
      }),
    ).toBe("unsupported_grant_type");
    expect(await token({ grant_type: DEVICE_GRANT, client_id: "cli" })).toBe("invalid_request");
    expect(await token({ grant_type: DEVICE_GRANT, device_code: code.device_code })).toBe(
      "invalid_request",
    );
    // A code issued to another client is not this client's grant.
    expect(await oauthError(await poll(handler, code.device_code, "other"))).toBe("invalid_grant");
    // A body that does not decode is invalid_request too, not a schema error.
    const nonString = await handler(
      jsonRequest("/device/token", { grant_type: DEVICE_GRANT, device_code: 1, client_id: "cli" }),
    );
    expect(await oauthError(nonString)).toBe("invalid_request");
    // An unknown code has expired, as far as the device can tell.
    expect(await oauthError(await poll(handler, "not-a-code"))).toBe("expired_token");
  });

  describe("step-up: re-authentication before signing out other sessions", () => {
    it.effect("refuses a stale session until it proves the password again", () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
        ageSessions(fixture);

        const stale = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
        );
        expect(stale.status).toBe(403);
        expect(yield* Effect.promise(() => stale.text())).toContain("REAUTHENTICATION_REQUIRED");
        const others = yield* Effect.promise(() =>
          handler(deleteRequest("/sessions?filter[current]=false", asCookie(sid1))),
        );
        expect(others.status).toBe(403);
        // Nothing was revoked.
        expect(
          (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2)))))
            .status,
        ).toBe(200);

        const wrong = yield* Effect.promise(() =>
          handler(
            reauthenticate({ method: "password", password: "not-the-password" }, asCookie(sid1)),
          ),
        );
        expect(wrong.status).toBe(400);
        expect(
          (yield* Effect.promise(() =>
            handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
          )).status,
        ).toBe(403);

        const proved = yield* Effect.promise(() =>
          handler(reauthenticate({ method: "password", password: PW }, asCookie(sid1))),
        );
        expect(proved.status).toBe(204);
        const revoked = yield* Effect.promise(() =>
          handler(deleteRequest(`/sessions/${sha256Hex(sid2)}`, asCookie(sid1))),
        );
        expect(revoked.status).toBe(204);
        expect(
          (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2)))))
            .status,
        ).toBe(401);
      }),
    );

    it.effect("proves only the session that re-authenticated", () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
        ageSessions(fixture);
        expect(
          (yield* Effect.promise(() =>
            handler(reauthenticate({ method: "password", password: PW }, asCookie(sid1))),
          )).status,
        ).toBe(204);
        // The other session is still stale.
        expect(
          (yield* Effect.promise(() =>
            handler(deleteRequest("/sessions?filter[current]=false", asCookie(sid2))),
          )).status,
        ).toBe(403);
      }),
    );

    it.effect("needs a session, and answers 404 when the service is not configured", () =>
      Effect.gen(function* () {
        const featured = handlerFor(makeFixture(), { features: true });
        expect(
          (yield* Effect.promise(() =>
            featured(reauthenticate({ method: "password", password: PW }, {})),
          )).status,
        ).toBe(401);

        const plain = handlerFor();
        const sid = yield* Effect.promise(() => signUp(plain, "a@b.com"));
        expect(
          (yield* Effect.promise(() =>
            plain(reauthenticate({ method: "password", password: PW }, asCookie(sid))),
          )).status,
        ).toBe(404);
      }),
    );

    it.effect("refuses an impersonation, which never proves the account holder", () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        fixture.editSessions((session) => ({
          ...session,
          attributes: { ...session.attributes, impersonatedBy: "admin-1" },
        }));
        const res = yield* Effect.promise(() =>
          handler(reauthenticate({ method: "password", password: PW }, asCookie(sid))),
        );
        expect(res.status).toBe(403);
      }),
    );
  });

  it("a device session is no fresh sign-in: a stale passwordless account stays locked", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "stale-device@example.com");
    fixture.clearPasswords();
    // Past the default `reauthenticationMaxAge` (5 minutes).
    fixture.editSessions((session) => ({
      ...session,
      createdAt: DateTime.subtract(session.createdAt, { minutes: 10 }),
    }));
    const setPassword = (headers: Record<string, string>) =>
      handler(authRequest("change-password", { newPassword: "brand-new-password-1" }, headers));
    expect((await setPassword(asCookie(sid))).status).toBe(403);

    const code = await begin(handler);
    expect(
      (await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)))).status,
    ).toBe(200);
    const token = (await jsonBody(await poll(handler, code.device_code), TokenBody)).access_token;
    const bearer = { authorization: `Bearer ${token}` };

    // The minted session reads itself, and nothing that changes the account.
    expect((await handler(getRequest(CURRENT_SESSION, bearer))).status).toBe(200);
    const refused = await setPassword(bearer);
    expect(refused.status).toBe(403);
    expect((await jsonBody(refused, ErrorDocumentBody)).errors[0]?.detail).toBe(
      "This operation requires an interactive session",
    );
    const changeEmail = await handler(
      authRequest("change-email", { newEmail: "attacker@example.com" }, bearer),
    );
    expect(changeEmail.status).toBe(403);
    expect(fixture.sentChangeEmail).toEqual([]);
  });

  it("refuses an approval from a device's own session, so a grant cannot widen itself", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const sid = await signUp(handler, "self-approve@example.com");
    const first = await begin(handler, { client_id: "cli", scope: "read" });
    await handler(deviceDecisionRequest(first.user_code, "approved", asCookie(sid)));
    const token = (await jsonBody(await poll(handler, first.device_code), TokenBody)).access_token;
    const bearer = { authorization: `Bearer ${token}` };

    const second = await begin(handler, { client_id: "cli", scope: "read" });
    expect((await handler(deviceLookupRequest(second.user_code, bearer))).status).toBe(403);
    expect(
      (await handler(deviceDecisionRequest(second.user_code, "approved", bearer))).status,
    ).toBe(403);
    expect(await oauthError(await poll(handler, second.device_code))).toBe("authorization_pending");
  });

  it("refuses an approval from an impersonation session", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "impersonated-device@example.com");
    fixture.editSessions((session) => ({
      ...session,
      attributes: {
        ...session.attributes,
        impersonatedBy: "admin-1",
        impersonationExpiresAt: DateTime.toEpochMillis(
          DateTime.add(DateTime.nowUnsafe(), { minutes: 1 }),
        ),
      },
    }));
    const code = await begin(handler);
    const refused = await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)));
    expect(refused.status).toBe(403);
    expect(await oauthError(await poll(handler, code.device_code))).toBe("authorization_pending");
  });

  it.effect("requires authentication to approve a code", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const code = yield* Effect.promise(() => begin(handler));
      const res = yield* Effect.promise(() =>
        handler(deviceDecisionRequest(code.user_code, "approved")),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("requires a session to deny or look up a code", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const code = yield* Effect.promise(() => begin(handler));
      expect(
        (yield* Effect.promise(() => handler(deviceDecisionRequest(code.user_code, "denied"))))
          .status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(deviceLookupRequest(code.user_code)))).status,
      ).toBe(401);
    }),
  );

  it("denies a code as the signed-in user, and the device's poll learns it", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const code = await begin(handler);
    const sid = await signUp(handler, "device-deny@example.com");
    const denied = await handler(deviceDecisionRequest(code.user_code, "denied", asCookie(sid)));
    expect(denied.status).toBe(200);
    // A decided code cannot be decided again, nor turned into an approval.
    expect(
      (await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)))).status,
    ).toBe(400);
    // An unknown code is refused.
    expect(
      (await handler(deviceDecisionRequest("ZZZZ-ZZZZ", "denied", asCookie(sid)))).status,
    ).toBe(400);
    expect(await oauthError(await poll(handler, code.device_code))).toBe("access_denied");
    // The code travels in the body: the old command routes are gone.
    expect((await handler(jsonRequest("/device/deny", { userCode: code.user_code }))).status).toBe(
      404,
    );
  });

  it.effect("refuses an unregistered client or scope, and a request without a client", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const code = (params: Record<string, string>) =>
        handler(formRequest("/device/code", params)).then(oauthError);
      expect(yield* Effect.promise(() => code({ client_id: "intruder" }))).toBe("invalid_client");
      expect(yield* Effect.promise(() => code({ client_id: "cli", scope: "read admin" }))).toBe(
        "invalid_scope",
      );
      expect(yield* Effect.promise(() => code({}))).toBe("invalid_request");
    }),
  );

  it("shows the client and scopes before approval, and records them on the session", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const code = await begin(handler, { client_id: "cli", scope: "read" });
    const sid = await signUp(handler, "device-consent@example.com");
    const Shown = Schema.Struct({
      data: Schema.Struct({
        type: Schema.Literal("device-authorizations"),
        id: Schema.String,
        attributes: Schema.Struct({
          clientId: Schema.String,
          clientName: Schema.String,
          scopes: Schema.Array(Schema.String),
          status: Schema.String,
        }),
      }),
    });
    const lookup = await handler(deviceLookupRequest(code.user_code, asCookie(sid)));
    expect(lookup.status).toBe(200);
    const shown = await jsonBody(lookup, Shown);
    expect(shown.data.attributes).toEqual({
      clientId: "cli",
      clientName: "Example CLI",
      scopes: ["read"],
      status: "pending",
    });
    // The resource is named by the device code's digest, never the code.
    expect(shown.data.id).not.toBe(code.device_code);

    const approve = await handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid)));
    expect((await jsonBody(approve, Shown)).data.attributes.status).toBe("approved");

    const token = await jsonBody(await poll(handler, code.device_code), TokenBody);
    expect(token.scope).toBe("read");
    const current = await handler(
      getRequest("/sessions/current", { authorization: `Bearer ${token.access_token}` }),
    );
    const session = await jsonBody(
      current,
      Schema.Struct({
        data: Schema.Struct({
          attributes: Schema.Struct({ attributes: Schema.Record(Schema.String, Schema.Json) }),
        }),
      }),
    );
    expect(session.data.attributes.attributes["deviceGrant"]).toEqual({
      clientId: "cli",
      scopes: ["read"],
    });
  });

  it.effect("returns 404 when device authorization is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(formRequest("/device/code", { client_id: "cli" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

describe("HTTP username sign-in", () => {
  it.effect("signs in with a username + password", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      // Create the account (email/password) and register a username for it.
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u@example.com", password: PW })),
      );
      const user = (yield* Effect.promise(() => authBody(up, UserIdBody))).user;
      fixture.registerUsername(user.id, "cooluser");

      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "cooluser", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("returns 401 for a wrong password or unknown username", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u2@example.com", password: PW })),
      );
      const user = (yield* Effect.promise(() => authBody(up, UserIdBody))).user;
      fixture.registerUsername(user.id, "someone");

      const wrong = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "someone", password: "nope" })),
      );
      expect(wrong.status).toBe(401);
      const unknown = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "ghost", password: PW })),
      );
      expect(unknown.status).toBe(401);
    }),
  );

  it.effect("returns 404 when username sign-in is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "x", password: PW })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

describe("HTTP phone OTP", () => {
  it.effect("sends an OTP and signs in a new phone user end to end", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-phone-otp", { phoneNumber: "+15551234567", purpose: "sign-in" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentPhoneOtps).toHaveLength(1);
      const [sent] = fixture.sentPhoneOtps;
      assert(sent !== undefined);
      const otp = sent.otp;

      const signInResponse = yield* Effect.promise(() =>
        handler(authRequest("phone-otp", { phoneNumber: "+15551234567", otp })),
      );
      expect(signInResponse.status).toBe(201);
      const sid = sessionIdFromSetCookie(signInResponse);

      const sess = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(sess.status).toBe(200);

      // The phone number was claimed as a verified `phone` identifier.
      const identifiers = yield* Effect.promise(() =>
        handler(getRequest("/identifiers", asCookie(sid))),
      );
      expect(identifiers.status).toBe(200);
      const list = yield* Effect.promise(() =>
        collectionBody(
          identifiers,
          Schema.Array(
            Schema.Struct({ kind: Schema.String, value: Schema.String, verified: Schema.Boolean }),
          ),
        ),
      );
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ kind: "phone", value: "+15551234567", verified: true });
    }),
  );

  it.effect("rejects a wrong OTP with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      yield* Effect.promise(() =>
        handler(authRequest("send-phone-otp", { phoneNumber: "+15550000000", purpose: "sign-in" })),
      );
      const res = yield* Effect.promise(() =>
        handler(authRequest("phone-otp", { phoneNumber: "+15550000000", otp: "000000" })),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("returns 404 when phone OTP is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("send-phone-otp", { phoneNumber: "+15551234567", purpose: "sign-in" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

// Where a passwordless send hides whether the address has an account, a
// repeat request within the resend cooldown must answer an unknown address
// exactly as it answers a known one: the same status, body and headers.
describe("passwordless send within the resend cooldown", () => {
  /** Everything a caller can observe of a response. */

  const cases = [
    {
      flow: "magic link sign-in",
      disableSignUp: true,
      path: "send-magic-link",
      payload: (email: string, _phone: string) => ({ email }),
    },
    {
      flow: "email OTP sign-in",
      disableSignUp: true,
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "sign-in" }),
    },
    {
      flow: "email OTP forget-password",
      disableSignUp: false,
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "forget-password" }),
    },
    {
      flow: "phone OTP sign-in",
      disableSignUp: true,
      path: "send-phone-otp",
      payload: (_email: string, phoneNumber: string) => ({ phoneNumber, purpose: "sign-in" }),
    },
  ] as const;

  it.each(cases)(
    "answers a known and an unknown address alike: $flow (disableSignUp: $disableSignUp)",
    async ({ disableSignUp, path, payload }) => {
      const fixture = makeFixture({ passwordless: { disableSignUp, resendCooldown: 60_000 } });
      const handler = handlerFor(fixture, { features: true });

      const up = await handler(
        authRequest("sign-up", { email: "member@example.com", password: PW }),
      );
      expect(up.status).toBe(201);
      const user = (await authBody(up, UserIdBody)).user;
      fixture.registerPhone(user.id, "+15557770001");
      const sentBefore =
        fixture.sentMagicLinkTokens.length + fixture.sentOtps.length + fixture.sentPhoneOtps.length;

      const twice = async (email: string, phoneNumber: string) => [
        await observe(await handler(authRequest(path, payload(email, phoneNumber)))),
        await observe(await handler(authRequest(path, payload(email, phoneNumber)))),
      ];
      const known = await twice("member@example.com", "+15557770001");
      const unknown = await twice("missing@example.com", "+15557770002");

      expect(unknown).toEqual(known);
      expect(known.map((response) => response.status)).toEqual([202, 429]);
      // Only the account holder was sent anything.
      expect(
        fixture.sentMagicLinkTokens.length + fixture.sentOtps.length + fixture.sentPhoneOtps.length,
      ).toBe(sentBefore + 1);
    },
  );
});

// Every unauthenticated send is capped per recipient and purpose (5 an
// hour by default), across clients, and the cap answers an unknown address
// exactly as it answers a known one: the same status, body and headers.
describe("send past the per-recipient cap", () => {
  /** Everything a caller can observe of a response. */

  const cases = [
    {
      flow: "magic link sign-in",
      path: "send-magic-link",
      payload: (email: string, _phone: string) => ({ email }),
      capped: 429,
    },
    {
      flow: "email OTP sign-in",
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "sign-in" }),
      capped: 429,
    },
    {
      flow: "email OTP forget-password",
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "forget-password" }),
      capped: 429,
    },
    {
      flow: "phone OTP sign-in",
      path: "send-phone-otp",
      payload: (_email: string, phoneNumber: string) => ({ phoneNumber, purpose: "sign-in" }),
      capped: 429,
    },
    {
      flow: "password reset",
      path: "request-reset",
      payload: (email: string, _phone: string) => ({ email }),
      capped: 429,
    },
    {
      // The resend answers every address alike, so a capped one does too.
      flow: "email verification resend",
      path: "send-verification",
      payload: (email: string, _phone: string) => ({ email }),
      capped: 202,
    },
  ] as const;

  it.each(cases)(
    "refuses the 6th send alike for a known and an unknown address: $flow",
    async ({ path, payload, capped }) => {
      const fixture = makeFixture({
        passwordless: { disableSignUp: true, resendCooldown: 0 },
        verificationResendCooldown: 0,
      });
      const handler = handlerFor(fixture, { features: true });

      const up = await handler(
        authRequest("sign-up", { email: "member@example.com", password: PW }),
      );
      expect(up.status).toBe(201);
      const user = (await authBody(up, UserIdBody)).user;
      fixture.registerPhone(user.id, "+15557770001");
      const sent = () =>
        fixture.sentMagicLinkTokens.length +
        fixture.sentOtps.length +
        fixture.sentPhoneOtps.length +
        fixture.sentResetTokens.length +
        fixture.sentVerificationTokens.length;
      const sentBefore = sent();

      const six = async (
        email: string,
        phoneNumber: string,
        left = 6,
      ): Promise<Array<Awaited<ReturnType<typeof observe>>>> =>
        left === 0
          ? []
          : [
              await observe(await handler(authRequest(path, payload(email, phoneNumber)))),
              ...(await six(email, phoneNumber, left - 1)),
            ];
      const known = await six("member@example.com", "+15557770001");
      const unknown = await six("missing@example.com", "+15557770002");

      expect(unknown).toEqual(known);
      expect(known.map((response) => response.status)).toEqual([202, 202, 202, 202, 202, capped]);
      // Only the account holder was sent anything, five times.
      expect(sent()).toBe(sentBefore + 5);
    },
  );
});

/** Everything a caller can observe of a response. */
const observe = async (response: Response) => ({
  status: response.status,
  headers: Array.from(response.headers.entries()),
  body: await response.text(),
});

/** The message of a JSON:API error document: its first error's `detail`. */
const messageOf = (response: { readonly body: string }) =>
  Schema.decodeUnknownSync(ErrorDocumentBody)(parseJson(response.body)).errors[0]?.detail;

/** A fixture with one account, holding `member@example.com` and `+15557770001`. */
const setUp = async (disableSignUp: boolean) => {
  const fixture = makeFixture({ passwordless: { disableSignUp } });
  const handler = handlerFor(fixture, { features: true });
  const up = await handler(authRequest("sign-up", { email: "member@example.com", password: PW }));
  expect(up.status).toBe(201);
  const user = (await authBody(up, UserIdBody)).user;
  fixture.registerPhone(user.id, "+15557770001");
  return { fixture, handler };
};

// Where a passwordless send hides whether the address has an account,
// the verify endpoint must answer an address that holds an outstanding code
// exactly as it answers one that holds a marker record or nothing at all:
// through wrong codes, the attempt limit and expiry.
describe("passwordless verify where send hides the account", () => {
  const expiresIn = 5 * 60 * 1000;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const flows = [
    {
      flow: "email OTP sign-in",
      send: "send-email-otp",
      verify: "email-otp",
      sendPayload: (email: string, _phone: string) => ({ email, purpose: "sign-in" }),
      verifyPayload: (email: string, _phone: string) => ({ email, otp: wrongCode }),
    },
    {
      flow: "phone OTP sign-in",
      send: "send-phone-otp",
      verify: "phone-otp",
      sendPayload: (_email: string, phoneNumber: string) => ({ phoneNumber, purpose: "sign-in" }),
      verifyPayload: (_email: string, phoneNumber: string) => ({ phoneNumber, otp: wrongCode }),
    },
  ] as const;

  /** Run `sequence` for one address, requesting a code first when `send` is set. */
  const run = async (
    handler: Handler,
    { send, verify, sendPayload, verifyPayload }: (typeof flows)[number],
    sequence: (typeof verifySequences)[number],
    address: { readonly email: string; readonly phone: string; readonly send: boolean },
  ) => {
    const steps: Array<Awaited<ReturnType<typeof observe>>> = [];
    if (address.send) {
      steps.push(
        await observe(await handler(authRequest(send, sendPayload(address.email, address.phone)))),
      );
    }
    if (sequence === "expired code") {
      vi.setSystemTime(DateTime.toEpochMillis(DateTime.nowUnsafe()) + expiresIn + 1);
    }
    const tries = sequence === "wrong codes" ? 4 : 2;
    await Arr.reduce(Arr.range(1, tries), Promise.resolve(), async (previous) => {
      await previous;
      steps.push(
        await observe(
          await handler(authRequest(verify, verifyPayload(address.email, address.phone))),
        ),
      );
    });
    return steps;
  };

  it.each(
    flows.flatMap((flow) =>
      verifySequences.map((sequence) => Object.assign({}, flow, { sequence })),
    ),
  )(
    "answers $sequence alike for every address: $flow (disableSignUp: true)",
    async ({ sequence, ...flow }) => {
      const { fixture, handler } = await setUp(true);

      const known = await run(handler, flow, sequence, {
        email: "member@example.com",
        phone: "+15557770001",
        send: true,
      });
      const unknown = await run(handler, flow, sequence, {
        email: "missing@example.com",
        phone: "+15557770002",
        send: true,
      });
      const unrequested = await run(handler, flow, sequence, {
        email: "absent@example.com",
        phone: "+15557770003",
        send: false,
      });

      expect(unknown).toEqual(known);
      expect(unrequested).toEqual(known.slice(1));
      expect(known[0]?.status).toBe(202);
      expect(known.slice(1).map((response) => [response.status, messageOf(response)])).toEqual(
        known.slice(1).map(() => [400, "Invalid or expired OTP"]),
      );
      // Only the account holder was sent a code.
      expect(fixture.sentOtps.length + fixture.sentPhoneOtps.length).toBe(1);
    },
  );

  it.each(flows)(
    "keeps the expiry and attempt-limit answers where sign-up is enabled: $flow",
    async (flow) => {
      const { handler } = await setUp(false);
      const member = { email: "member@example.com", phone: "+15557770001", send: true };

      const wrong = await run(handler, flow, "wrong codes", member);
      const expired = await run(handler, flow, "expired code", member);

      expect(wrong.slice(1).map(messageOf)).toEqual([
        "Invalid or expired OTP",
        "Invalid or expired OTP",
        "Too many attempts",
        "Invalid or expired OTP",
      ]);
      expect(expired.slice(1).map(messageOf)).toEqual([
        "OTP has expired",
        "Invalid or expired OTP",
      ]);
    },
  );
});

describe("HTTP anonymous sign-in", () => {
  it.effect("creates a guest user + session and returns 404 when unconfigured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = yield* Effect.promise(() => handler(authRequest("anonymous")));
      expect(res.status).toBe(201);
      const sid = sessionIdFromSetCookie(res);

      const sess = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(sess.status).toBe(200);
      const body = yield* Effect.promise(() =>
        sessionBody(
          sess,
          Schema.Struct({
            user: Schema.Struct({
              email: Schema.optional(Schema.String),
              attributes: Schema.Record(Schema.String, Schema.Json),
            }),
          }),
        ),
      );
      // Guest users have no login handle, so no derived email fields.
      expect(body.user.email).toBeUndefined();
      expect(body.user.attributes["isAnonymous"]).toBe(true);
    }),
  );

  it.effect("returns 404 when anonymous sign-in is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() => handler(authRequest("anonymous")));
      expect(res.status).toBe(404);
    }),
  );
});

describe("HTTP account management (change email / delete user)", () => {
  it.effect("changes a user's email end to end", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));

      const reqRes = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-email",
            { newEmail: "alice2@example.com", currentPassword: PW },
            asCookie(sid),
          ),
        ),
      );
      expect(reqRes.status).toBe(202);
      expect(fixture.sentEmailChangeNotices).toEqual([
        { oldEmail: "alice@example.com", newEmail: "alice2@example.com" },
      ]);
      expect(fixture.sentChangeEmail).toHaveLength(1);
      const [sent] = fixture.sentChangeEmail;
      assert(sent !== undefined);
      const token = sent.token;

      // The link alone confirms nothing: not signed out, and not as another account.
      expect(
        (yield* Effect.promise(() => handler(authRequest("confirm-email-change", { token }))))
          .status,
      ).toBe(401);
      const holder = yield* Effect.promise(() => signUp(handler, "holder@example.com"));
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("confirm-email-change", { token }, asCookie(holder))),
        )).status,
      ).toBe(400);

      const confRes = yield* Effect.promise(() =>
        handler(authRequest("confirm-email-change", { token }, asCookie(sid))),
      );
      expect(confRes.status).toBe(204);

      // Email change revoked the old session; sign in with the new address.
      const newSid = yield* Effect.promise(() => signIn(handler, "alice2@example.com"));
      const sess = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(newSid))),
      );
      expect(sess.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sess, UserEmailVerifiedBody));
      expect(body.user.email).toBe("alice2@example.com");
      expect(body.user.emailVerified).toBe(true);
    }),
  );

  it.effect("answers { status: true } without sending when the target email is taken", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      yield* Effect.promise(() => signUp(handler, "bob@example.com"));
      const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-email",
            { newEmail: "bob@example.com", currentPassword: PW },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(202);
      expect(fixture.sentChangeEmail).toHaveLength(0);
    }),
  );

  it.effect(
    "refuses an email change without the current password (403) or with a wrong one (400)",
    () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));

        const missing = yield* Effect.promise(() =>
          handler(authRequest("change-email", { newEmail: "alice2@example.com" }, asCookie(sid))),
        );
        expect(missing.status).toBe(403);
        expect(yield* Effect.promise(() => missing.text())).toContain("REAUTHENTICATION_REQUIRED");

        const wrong = yield* Effect.promise(() =>
          handler(
            authRequest(
              "change-email",
              { newEmail: "alice2@example.com", currentPassword: "not-the-password" },
              asCookie(sid),
            ),
          ),
        );
        expect(wrong.status).toBe(400);

        expect(fixture.sentEmailChangeNotices).toEqual([]);
        expect(fixture.sentChangeEmail).toEqual([]);
      }),
  );

  it.effect("requires authentication for change-email/request", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("change-email", { newEmail: "x@example.com" })),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("rejects an invalid change-email confirm token with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const sid = yield* Effect.promise(() => signUp(handler, "alice@example.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("confirm-email-change", { token: "nope" }, asCookie(sid))),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("deletes the account end to end (cleanup callback + session revocation)", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      const sid = yield* Effect.promise(() => signUp(handler, "carol@example.com"));

      const reqRes = yield* Effect.promise(() =>
        handler(authRequest("delete-account", {}, asCookie(sid))),
      );
      expect(reqRes.status).toBe(202);
      expect(fixture.sentDeleteTokens).toHaveLength(1);
      const [token] = fixture.sentDeleteTokens;
      assert(token !== undefined);

      const confRes = yield* Effect.promise(() =>
        handler(authRequest("confirm-account-deletion", { token })),
      );
      expect(confRes.status).toBe(204);
      expect(fixture.beforeDeleteCalls).toHaveLength(1);

      // Sessions were invalidated and the user is gone.
      const sess = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(sess.status).toBe(401);
    }),
  );

  it.effect("returns 404 when account management is not configured", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: false });
      const res = yield* Effect.promise(() =>
        handler(authRequest("confirm-email-change", { token: "whatever" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

const dataCookieFromSetCookie = (response: Response): Option.Option<string> =>
  Option.fromUndefinedOr(
    /conduit_session_data=([^;]+)/.exec(response.headers.get("set-cookie") ?? "")?.[1],
  );

const bothCookies = (sid: string, data: string) => ({
  cookie: `conduit_session=${sid}; conduit_session_data=${data}`,
});

describe("HTTP session cookie cache", () => {
  const SECRET = "cache-secret-cache-secret-1234567";

  it.effect("serves /session from the cache cookie, avoiding a store read", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { cache: { secret: SECRET } });
      const sid = yield* Effect.promise(() => signUp(handler, "cache@example.com"));

      // First /session: cache miss -> store read + issues the data cookie. The
      // store-served response carries the derived email fields.
      const before = fixture.sessionStoreReads();
      const first = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      expect(first.status).toBe(200);
      const firstBody = yield* Effect.promise(() => sessionBody(first, UserIdEmailBody));
      expect(firstBody.user.email).toBe("cache@example.com");
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the store-served response issues the data cookie");
      const data = dataCookie.value;
      const afterFirst = fixture.sessionStoreReads();
      expect(afterFirst).toBeGreaterThan(before);

      // Second /session with the data cookie: cache hit -> no store read. The
      // cache-served response skips the identifier lookup, so the derived
      // email fields are omitted.
      const second = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(sid, data))),
      );
      expect(second.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(second, UserIdEmailBody));
      expect(body.user.id).toBe(firstBody.user.id);
      expect(body.user.email).toBeUndefined();
      expect(fixture.sessionStoreReads()).toBe(afterFirst);
    }),
  );

  it.effect("falls back to store validation when the signature is tampered", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { cache: { secret: SECRET } });
      const sid = yield* Effect.promise(() => signUp(handler, "tamper@example.com"));
      const first = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the first /session issues the data cookie");
      const data = dataCookie.value;

      const before = fixture.sessionStoreReads();
      const tampered = data.slice(0, -1) + (data.endsWith("A") ? "B" : "A");
      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(sid, tampered))),
      );
      expect(res.status).toBe(200);
      expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
    }),
  );

  it.effect("falls back to store validation once the cache window has elapsed", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      // maxAge 0 -> the cache cookie is already expired on the next request.
      const handler = handlerFor(fixture, { cache: { secret: SECRET, maxAge: 0 } });
      const sid = yield* Effect.promise(() => signUp(handler, "expire@example.com"));
      const first = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the first /session issues the data cookie");
      const data = dataCookie.value;

      const before = fixture.sessionStoreReads();
      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(sid, data))),
      );
      expect(res.status).toBe(200);
      expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
    }),
  );

  it.effect(
    "never caches a user holding a server-only attribute, so each request reads the store",
    () =>
      Effect.gen(function* () {
        // Every user this store creates holds `role`, the default server-only attribute.
        const fixture = makeFixture({
          emailPasswordStore: (base) => ({
            ...base,
            createUser: (input) => base.createUser({ ...input, attributes: { role: "admin" } }),
          }),
        });
        const handler = handlerFor(fixture, { cache: { secret: SECRET } });
        const sid = yield* Effect.promise(() => signUp(handler, "admin@example.com"));

        const first = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, asCookie(sid))),
        );
        expect(first.status).toBe(200);
        const body = yield* Effect.promise(() =>
          sessionBody(
            first,
            Schema.Struct({
              user: Schema.Struct({ attributes: Schema.Record(Schema.String, Schema.Unknown) }),
            }),
          ),
        );
        expect(body.user.attributes["role"]).toBe("admin");
        expect(dataCookieFromSetCookie(first)).toEqual(Option.none());

        const before = fixture.sessionStoreReads();
        yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
        expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
      }),
  );

  it.effect("rejects every outstanding cache cookie when the epoch changes", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const v1 = handlerFor(fixture, { cache: { secret: SECRET, version: "v1" } });
      const sid = yield* Effect.promise(() => signUp(v1, "epoch@example.com"));
      const first = yield* Effect.promise(() => v1(getRequest(CURRENT_SESSION, asCookie(sid))));
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the first /session issues the data cookie");
      const data = dataCookie.value;

      const v2 = handlerFor(fixture, { cache: { secret: SECRET, version: "v2" } });
      const before = fixture.sessionStoreReads();
      const res = yield* Effect.promise(() =>
        v2(getRequest(CURRENT_SESSION, bothCookies(sid, data))),
      );
      expect(res.status).toBe(200);
      expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
    }),
  );

  it.effect("clears both the session and cache cookies on sign-out", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { cache: { secret: SECRET } });
      const sid = yield* Effect.promise(() => signUp(handler, "out@example.com"));
      yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid)))); // seed the data cookie

      const out = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions/current", asCookie(sid))),
      );
      expect(out.status).toBe(204);
      const setCookie = out.headers.get("set-cookie") ?? "";
      expect(setCookie).toContain("conduit_session=");
      expect(setCookie).toContain("conduit_session_data=");
    }),
  );
});

const setCookieValue = (res: Response, name: string): Option.Option<string> =>
  Arr.findFirst(res.headers.getSetCookie(), (c) =>
    Option.fromNullishOr(new RegExp(`^${name}=([^;]*)`).exec(c)?.[1]),
  );

const requireSetCookie = (res: Response, name: string): string => {
  const value = setCookieValue(res, name);
  assert(Option.isSome(value), `the response sets ${name}`);
  return value.value;
};

/** The `Cache-Control` a response carries, `null` without one. */
const cacheControl = (res: Response) => res.headers.get("cache-control");

describe("every response carrying Set-Cookie is no-store", () => {
  it.effect("a sign-up and a sign-in that set the session cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "ns@test.com", password: PW })),
      );
      expect(up.headers.getSetCookie().length).toBeGreaterThan(0);
      expect(cacheControl(up)).toBe("no-store");

      const signedIn = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "ns@test.com", password: PW })),
      );
      expect(signedIn.headers.getSetCookie().length).toBeGreaterThan(0);
      expect(cacheControl(signedIn)).toBe("no-store");
    }),
  );

  it.effect("a sign-out that clears the cookies", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        cache: { secret: "cache-secret-cache-secret-1234567" },
      });
      const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
      const out = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions/current", asCookie(sid))),
      );
      expect(out.status).toBe(204);
      expect(out.headers.getSetCookie().length).toBeGreaterThan(0);
      expect(cacheControl(out)).toBe("no-store");
    }),
  );

  it.effect("a GET /sessions/current that refreshes the cache cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        cache: { secret: "cache-secret-cache-secret-1234567" },
      });
      const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
      const res = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(res.status).toBe(200);
      assert(Option.isSome(dataCookieFromSetCookie(res)), "issues the data cookie");
      expect(cacheControl(res)).toBe("no-store");
    }),
  );

  it.effect("a device token response is no-store, a malformed poll included", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const issued = yield* Effect.promise(() =>
        handler(jsonRequest("/device/code", { client_id: "cli" })),
      );
      // The device code is the secret the device polls with.
      expect(cacheControl(issued)).toBe("no-store");
      const code = yield* Effect.promise(() =>
        jsonBody(issued, Schema.Struct({ device_code: Schema.String, user_code: Schema.String })),
      );
      // A malformed poll's 400 is no-store too.
      const malformed = yield* Effect.promise(() => handler(jsonRequest("/device/token", {})));
      expect(malformed.status).toBe(400);
      expect(cacheControl(malformed)).toBe("no-store");
      const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
      yield* Effect.promise(() =>
        handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid))),
      );
      const token = yield* Effect.promise(() =>
        handler(
          jsonRequest("/device/token", {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: code.device_code,
            client_id: "cli",
          }),
        ),
      );
      expect(token.status).toBe(200);
      expect(cacheControl(token)).toBe("no-store");
    }),
  );

  it.effect(
    "credential bodies without a cookie: the current session over bearer, the MFA secret",
    () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
        fixture.verifyAddress("ns@test.com");

        const current = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${sid}` })),
        );
        expect(current.status).toBe(200);
        expect(current.headers.getSetCookie()).toStrictEqual([]);
        expect(cacheControl(current)).toBe("no-store");

        const enable = yield* Effect.promise(() =>
          handler(authRequest("enable-mfa", { password: PW }, asCookie(sid))),
        );
        expect(enable.status).toBe(201);
        expect(cacheControl(enable)).toBe("no-store");

        const codes = yield* Effect.promise(() =>
          handler(authRequest("regenerate-backup-codes", { password: PW }, asCookie(sid))),
        );
        expect(cacheControl(codes)).toBe("no-store");
      }),
  );

  it.each(["/sessions", "/identifiers", "/device-sessions"])(
    "an authenticated read of %s is no-store, though it sets no cookie",
    async (path) => {
      const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 5 } });
      const sid = await signUp(handler, "ns@test.com");
      const res = await handler(getRequest(path, asCookie(sid)));
      expect(res.status).toBe(200);
      expect(res.headers.getSetCookie()).toStrictEqual([]);
      expect(cacheControl(res)).toBe("no-store");
    },
  );

  it.effect("leaves a response with neither a cookie nor a credential alone", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "ns@test.com" })),
      );
      expect(res.status).toBe(404);
      expect(cacheControl(res)).toBeNull();
    }),
  );
});

describe("HTTP multi-session", () => {
  it.effect("accumulates sessions, lists, switches active, and revokes", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 5 } });

      // Sign in account A.
      const a = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@example.com", password: PW })),
      );
      const sidA = requireSetCookie(a, "conduit_session");
      const multiA = requireSetCookie(a, "conduit_session_multi");
      expect(multiA).toBe(sidA);

      // Sign in account B, carrying account A's device list.
      const b = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "b@example.com", password: PW },
            { cookie: `conduit_session_multi=${multiA}` },
          ),
        ),
      );
      const sidB = requireSetCookie(b, "conduit_session");
      const multiB = requireSetCookie(b, "conduit_session_multi");
      expect(Arr.sort(multiB.split("."), Order.String)).toEqual(
        Arr.sort([sidA, sidB], Order.String),
      );

      const deviceCookie = `conduit_session=${sidB}; conduit_session_multi=${multiB}`;

      // List returns both accounts, by their stored ids (never the tokens), B active.
      const list = yield* Effect.promise(() =>
        handler(getRequest("/device-sessions", { cookie: deviceCookie })),
      );
      expect(list.status).toBe(200);
      expect(list.headers.get("content-type")).toContain("application/vnd.api+json");
      const listed = yield* Effect.promise(() =>
        jsonBody(
          list.clone(),
          Schema.Struct({
            data: Schema.Array(
              Schema.Struct({
                type: Schema.Literal("device-sessions"),
                id: Schema.String,
                attributes: Schema.Struct({ active: Schema.Boolean }),
              }),
            ),
            included: Schema.Array(
              Schema.Struct({ attributes: Schema.Struct({ email: Schema.String }) }),
            ),
          }),
        ),
      );
      expect(
        Arr.sort(
          listed.data.map((s) => s.id),
          Order.String,
        ),
      ).toEqual(Arr.sort([sha256Hex(sidA), sha256Hex(sidB)], Order.String));
      expect(listed.data.find((s) => s.attributes.active)?.id).toBe(sha256Hex(sidB));
      expect(
        Arr.sort(
          listed.included.map((u) => u.attributes.email),
          Order.String,
        ),
      ).toEqual(["a@example.com", "b@example.com"]);
      const listedText = yield* Effect.promise(() => list.text());
      expect(listedText).not.toContain(sidA);
      expect(listedText).not.toContain(sidB);

      // Set active -> A: primary cookie swaps to A.
      const setActive = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/device-sessions/active",
            { data: { type: "device-sessions", id: sha256Hex(sidA) } },
            { cookie: deviceCookie },
          ),
        ),
      );
      expect(setActive.status).toBe(204);
      expect(setCookieValue(setActive, "conduit_session")).toEqual(Option.some(sidA));

      // A session the device does not hold cannot be switched to or revoked.
      const foreign = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/device-sessions/active",
            { data: { type: "device-sessions", id: sha256Hex("not-on-this-device") } },
            { cookie: deviceCookie },
          ),
        ),
      );
      expect(foreign.status).toBe(400);
      expect(
        (yield* Effect.promise(() =>
          handler(deleteRequest("/device-sessions/unknown", { cookie: deviceCookie })),
        )).status,
      ).toBe(404);

      // Revoke B (the session this request carries): it drops from the list and
      // the session cookie is cleared; A remains valid.
      const revoke = yield* Effect.promise(() =>
        handler(deleteRequest(`/device-sessions/${sha256Hex(sidB)}`, { cookie: deviceCookie })),
      );
      expect(revoke.status).toBe(204);
      const newMulti = requireSetCookie(revoke, "conduit_session_multi");
      expect(newMulti.split(".").filter(Boolean)).toEqual([sidA]);
      expect(setCookieValue(revoke, "conduit_session")).toEqual(Option.some(""));
      // B's session is now invalid, A still works.
      expect(
        (yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { cookie: `conduit_session=${sidB}` })),
        )).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { cookie: `conduit_session=${sidA}` })),
        )).status,
      ).toBe(200);
    }),
  );

  it("caps the device list at maximumSessions", async () => {
    const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 2 } });
    let multi = "";
    let last = "";
    await Arr.reduce(
      ["1@e.com", "2@e.com", "3@e.com"],
      Promise.resolve(),
      async (previous, email) => {
        await previous;
        const res = await handler(
          authRequest(
            "sign-up",
            { email, password: PW },
            { cookie: `conduit_session_multi=${multi}` },
          ),
        );
        multi = requireSetCookie(res, "conduit_session_multi");
        last = requireSetCookie(res, "conduit_session");
      },
    );
    const ids = multi.split(".").filter(Boolean);
    expect(ids).toHaveLength(2);
    expect(ids).toContain(last); // newest retained
  });

  it.effect("reads at most maximumSessions ids from a forged device list", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 2 } });
      const sidA = requireSetCookie(
        yield* Effect.promise(() =>
          handler(authRequest("sign-up", { email: "a@example.com", password: PW })),
        ),
        "conduit_session",
      );
      const sidB = requireSetCookie(
        yield* Effect.promise(() =>
          handler(authRequest("sign-up", { email: "b@example.com", password: PW })),
        ),
        "conduit_session",
      );
      // A's id first, then a thousand junk ids, then B's: only the newest two
      // (a junk id and B's) are read, so A is never validated.
      const forged = [sidA, ...Arr.makeBy(1000, (i) => `junk${i}`), sidB].join(".");
      const list = yield* Effect.promise(() =>
        handler(
          getRequest("/device-sessions", {
            cookie: `conduit_session=${sidB}; conduit_session_multi=${forged}`,
          }),
        ),
      );
      expect(list.status).toBe(200);
      const listed = yield* Effect.promise(() =>
        jsonBody(list, Schema.Struct({ data: Schema.Array(Schema.Struct({ id: Schema.String })) })),
      );
      expect(listed.data.map((s) => s.id)).toEqual([sha256Hex(sidB)]);
    }),
  );

  it.effect("returns 404 for multi-session endpoints when not enabled", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture());
      const res = yield* Effect.promise(() => handler(getRequest("/device-sessions")));
      expect(res.status).toBe(404);
    }),
  );
});

// Parse the Set-Cookie header for a named cookie and return its directives.
/** A `Set-Cookie` line's attributes by lower-cased name; a bare flag is `true`. */
interface CookieDirectives {
  [directive: string]: string | true;
}

const parseCookieDirectives = (res: Response, name: string): CookieDirectives => {
  const found = Arr.findFirst(
    Arr.map(res.headers.getSetCookie(), (header) => header.split(/;\s*/)),
    ([pair]) => pair !== undefined && pair.startsWith(`${name}=`),
  );
  const out: CookieDirectives = {};
  if (Option.isNone(found)) return out;
  const [, ...directives] = found.value;
  Arr.forEach(directives, (d) => {
    const eq = d.indexOf("=");
    if (eq === -1) out[d.toLowerCase()] = true;
    else out[d.slice(0, eq).toLowerCase()] = d.slice(eq + 1);
  });
  return out;
};

describe("rememberMe cookie behaviour", () => {
  it.effect("sign-in without rememberMe emits a persistent cookie with Expires", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );

  it.effect("sign-in with rememberMe:true emits a persistent cookie with Expires", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: PW, rememberMe: true })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );

  it.effect(
    "sign-in with rememberMe:false emits a browser-session cookie (no Expires, no Max-Age)",
    () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW, rememberMe: false })),
        );
        expect(res.status).toBe(201);
        const directives = parseCookieDirectives(res, "conduit_session");
        expect(directives["expires"]).toBeUndefined();
        expect(directives["max-age"]).toBeUndefined();
      }),
  );

  it.effect("sign-up always emits a persistent cookie regardless of rememberMe", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "b@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );

  it.effect("username sign-in with rememberMe:false emits a browser-session cookie", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u@b.com", password: PW })),
      );
      expect(up.status).toBe(201);
      const userId = (yield* Effect.promise(() => authBody(up, UserIdBody))).user.id;
      fixture.registerUsername(userId, "testuser");

      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "testuser", password: PW, rememberMe: false })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeUndefined();
      expect(directives["max-age"]).toBeUndefined();
    }),
  );

  it.effect("username sign-in with rememberMe:true emits a persistent cookie", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u2@b.com", password: PW })),
      );
      expect(up.status).toBe(201);
      const userId = (yield* Effect.promise(() => authBody(up, UserIdBody))).user.id;
      fixture.registerUsername(userId, "testuser2");

      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "testuser2", password: PW, rememberMe: true })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );
});

// ---------------------------------------------------------------------------
// Bearer mode
// ---------------------------------------------------------------------------

describe("bearer mode", () => {
  it.effect("opt-in: sign-in without x-use-bearer does NOT emit set-auth-token", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "bearer@test.com", password: PW })),
      );
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "bearer@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBeNull();
      // Cookie still set in opt-in mode when x-use-bearer absent
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("opt-in: sign-in with x-use-bearer: 1 emits set-auth-token header", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "bearer@test.com", password: PW })),
      );
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "password",
            { email: "bearer@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(res.status).toBe(201);
      const token = res.headers.get(BEARER_TOKEN_HEADER);
      expect(P.isString(token)).toBe(true);
      expect(token?.length).toBeGreaterThan(0);
    }),
  );

  it.effect("opt-in: token from set-auth-token can be used as Authorization: Bearer", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "bearer@test.com", password: PW })),
      );
      const signInRes = yield* Effect.promise(() =>
        handler(
          authRequest(
            "password",
            { email: "bearer@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(signInRes.status).toBe(201);
      const rawToken = signInRes.headers.get(BEARER_TOKEN_HEADER);
      assert(rawToken !== null, "opt-in sign-in sets the bearer token header");

      const sessionRes = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${rawToken}` })),
      );
      expect(sessionRes.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sessionRes, UserEmailBody));
      expect(body.user.email).toBe("bearer@test.com");
    }),
  );

  it.effect("opt-in: sign-up with x-use-bearer: 1 also emits set-auth-token", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "bearer2@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(res.status).toBe(201);
      const token = res.headers.get(BEARER_TOKEN_HEADER);
      expect(P.isString(token)).toBe(true);
      expect(token?.length).toBeGreaterThan(0);
    }),
  );

  it.effect("always mode: every session-issuing response carries set-auth-token", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: true });

      const signUpRes = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "always@test.com", password: PW })),
      );
      expect(signUpRes.status).toBe(201);
      const signUpToken = signUpRes.headers.get(BEARER_TOKEN_HEADER);
      expect(P.isString(signUpToken)).toBe(true);
      expect(signUpToken?.length).toBeGreaterThan(0);

      // Token from sign-up is usable as a bearer token
      const sessionRes = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${signUpToken}` })),
      );
      expect(sessionRes.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sessionRes, UserEmailBody));
      expect(body.user.email).toBe("always@test.com");
    }),
  );

  it.effect("always mode: set-auth-token is present without x-use-bearer header", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "always2@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      // No x-use-bearer sent — header still present in "always" mode
      expect(res.headers.get(BEARER_TOKEN_HEADER)).not.toBeNull();
    }),
  );

  it.effect("bearerMode false (default): no set-auth-token header even with x-use-bearer", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture());
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "nobear@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBeNull();
    }),
  );

  it.effect("opt-in: magic-link verify with x-use-bearer emits set-auth-token", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true, bearerMode: "opt-in" });

      // Register user
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "ml@test.com", password: PW })),
      );
      // Send magic link
      yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "ml@test.com" })),
      );
      const token = fixture.sentMagicLinkTokens.at(-1);
      assert(token !== undefined);

      // Verify with x-use-bearer
      const verifyRes = yield* Effect.promise(() =>
        handler(authRequest("magic-link", { token }, { "x-use-bearer": "1" })),
      );
      expect(verifyRes.status).toBe(201);
      const bearerToken = verifyRes.headers.get(BEARER_TOKEN_HEADER);
      expect(P.isString(bearerToken)).toBe(true);
      expect(bearerToken?.length).toBeGreaterThan(0);

      // Use the bearer token to fetch session
      const sessionRes = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${bearerToken}` })),
      );
      expect(sessionRes.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sessionRes, UserEmailBody));
      expect(body.user.email).toBe("ml@test.com");
    }),
  );
});

/** A sign-in for an unknown account carrying only `X-Forwarded-For`. */
const forwardedAttempt = (handler: Handler, xForwardedFor: string) =>
  handler(
    authRequest(
      "password",
      { email: "nobody@example.com", password: PW },
      { "x-forwarded-for": xForwardedFor },
    ),
  );

// ---------------------------------------------------------------------------
// The session token never reaches a response body
// ---------------------------------------------------------------------------

/**
 * Read a session-issuing response: the raw token its `Set-Cookie` carries, the
 * serialized body, and the primary resource's id. The body is searched as
 * text, so a token anywhere in it (an id, an attribute, `meta`, `included`)
 * is caught.
 */
const issuedResponse = async (res: Response) => {
  const token = sessionIdFromSetCookie(res);
  const text = await res.text();
  const id = Schema.decodeUnknownSync(
    Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
  )(parseJson(text)).data.id;
  return { token, text, id };
};

/** No trace of `token` in `text`; the session is named by its digest. */
const expectNoToken = (issued: { token: string; text: string; id: string }) => {
  expect(issued.token.length).toBeGreaterThan(0);
  expect(issued.text).not.toContain(issued.token);
  expect(issued.id).toBe(sha256Hex(issued.token));
};

describe("the session token never reaches a response body", () => {
  it.effect("cookie mode: a sign-up answers the session by its digest only", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "leak@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBeNull();
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it.effect("cookie mode: a password sign-in answers the session by its digest only", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "leak@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it.effect("GET /sessions/current, its id route and the list name the session by its digest", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const token = yield* Effect.promise(() => signUp(handler, "leak@test.com"));

      const current = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(token))),
      );
      expect(current.status).toBe(200);
      const text = yield* Effect.promise(() => current.text());
      expect(text).not.toContain(token);
      const read = yield* Schema.decodeUnknownEffect(SessionDocumentBody)(parseJson(text));
      expect(read.data.id).toBe(sha256Hex(token));

      // The digest is the session's one id: the list, `GET /sessions/:id` and
      // `DELETE /sessions/:id` all take it.
      const list = yield* Effect.promise(() => handler(getRequest("/sessions", asCookie(token))));
      const listText = yield* Effect.promise(() => list.text());
      expect(listText).not.toContain(token);
      expect(
        (yield* Schema.decodeUnknownEffect(CollectionBody)(parseJson(listText))).data[0]?.id,
      ).toBe(read.data.id);
      const byId = yield* Effect.promise(() =>
        handler(getRequest(`/sessions/${read.data.id}`, asCookie(token))),
      );
      expect(byId.status).toBe(200);
      expect(yield* Effect.promise(() => byId.text())).not.toContain(token);

      const signOut = yield* Effect.promise(() =>
        handler(deleteRequest(`/sessions/${read.data.id}`, asCookie(token))),
      );
      expect(signOut.status).toBe(204);
      expect(signOut.headers.get("set-cookie")).toMatch(/conduit_session=;/);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(token))))).status,
      ).toBe(401);
    }),
  );

  it.effect("the digest in a body is not a credential", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const token = yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      const digest = sha256Hex(token);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(digest)))))
          .status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${digest}` })),
        )).status,
      ).toBe(401);
    }),
  );

  it.effect("an email-verification redemption that signs in answers the digest only", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ lifecycle: { requireEmailVerification: true } });
      const handler = handlerFor(fixture);
      const signedUp = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "leak@test.com", password: PW })),
      );
      expect(signedUp.status).toBe(202);
      const verificationToken = fixture.sentVerificationTokens.at(-1);
      assert(verificationToken !== undefined, "sign-up sent a verification");

      const res = yield* Effect.promise(() =>
        handler(authRequest("verify-email", { token: verificationToken })),
      );
      expect(res.status).toBe(201);
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it.effect("a magic-link sign-in answers the digest only", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "leak@test.com" })),
      );
      const link = fixture.sentMagicLinkTokens.at(-1);
      assert(link !== undefined, "a magic link was sent");

      const res = yield* Effect.promise(() => handler(authRequest("magic-link", { token: link })));
      expect(res.status).toBe(201);
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it("a second-factor redemption answers the digest only", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "leak@test.com");
    fixture.verifyAddress("leak@test.com");
    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const { secret } = await metaBody(enable, Schema.Struct({ secret: Schema.String }));
    const confirm = await handler(
      authRequest("confirm-mfa", { code: await previousTotpFor(secret) }, asCookie(sid)),
    );
    expect(confirm.status).toBe(200);
    const gated = await handler(authRequest("password", { email: "leak@test.com", password: PW }));
    expect(gated.status).toBe(202);
    const { secondFactor } = await authBody(
      gated,
      Schema.Struct({ secondFactor: Schema.Struct({ token: Schema.String }) }),
    );

    const res = await handler(
      authRequest("verify-totp", { token: secondFactor.token, code: await totpFor(secret) }),
    );
    expect(res.status).toBe(201);
    expectNoToken(await issuedResponse(res));
  });

  it.effect("a cache-served session read carries no token, and the cache cookie holds none", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        cache: { secret: "cache-secret-cache-secret-1234567" },
      });
      const token = yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      const miss = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(token))),
      );
      expect(miss.status).toBe(200);
      expect(yield* Effect.promise(() => miss.text())).not.toContain(token);
      const dataCookie = dataCookieFromSetCookie(miss);
      assert(Option.isSome(dataCookie), "a store read issues the cache cookie");
      const data = dataCookie.value;
      // The signed (unencrypted) payload is base64url JSON: no token in it.
      const [, payload = ""] = data.split(".");
      const decoded = Base64Url.decodeString(payload);
      assert(Result.isSuccess(decoded), "the cache payload is base64url");
      expect(decoded.success).not.toContain(token);

      const hit = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(token, data))),
      );
      expect(hit.status).toBe(200);
      const hitText = yield* Effect.promise(() => hit.text());
      expect(hitText).not.toContain(token);
      expect(
        (yield* Schema.decodeUnknownEffect(SessionDocumentBody)(parseJson(hitText))).data.id,
      ).toBe(sha256Hex(token));
    }),
  );

  it.effect(
    "bearer mode: the token is in the set-auth-token header only, and it is the credential",
    () =>
      Effect.gen(function* () {
        const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
        const res = yield* Effect.promise(() =>
          handler(
            authRequest(
              "sign-up",
              { email: "leak@test.com", password: PW },
              { "x-use-bearer": "1" },
            ),
          ),
        );
        expect(res.status).toBe(201);
        const issued = yield* Effect.promise(() => issuedResponse(res));
        expectNoToken(issued);
        // The header carries the same token the cookie does, and nothing else does.
        expect(res.headers.get(BEARER_TOKEN_HEADER)).toBe(issued.token);

        const current = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${issued.token}` })),
        );
        expect(current.status).toBe(200);
        const text = yield* Effect.promise(() => current.text());
        expect(text).not.toContain(issued.token);
        expect(
          (yield* Schema.decodeUnknownEffect(SessionDocumentBody)(parseJson(text))).data.id,
        ).toBe(issued.id);
      }),
  );

  it.effect("bearer mode always: the header is set, the body still names the digest", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "leak@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const issued = yield* Effect.promise(() => issuedResponse(res));
      expectNoToken(issued);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBe(issued.token);
    }),
  );

  it.effect("multi-session: the device list names each account by its digest", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { multiSession: {} });
      const first = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "one@test.com", password: PW })),
      );
      const firstToken = sessionIdFromSetCookie(first);
      const list = /conduit_session_multi=([^;]+)/.exec(first.headers.get("set-cookie") ?? "")?.[1];
      assert(list !== undefined, "sign-up writes the device list");
      const res = yield* Effect.promise(() =>
        handler(
          getRequest("/device-sessions", {
            cookie: `conduit_session=${firstToken}; conduit_session_multi=${list}`,
          }),
        ),
      );
      expect(res.status).toBe(200);
      const text = yield* Effect.promise(() => res.text());
      expect(text).not.toContain(firstToken);
      const listed = (yield* Schema.decodeUnknownEffect(CollectionBody)(parseJson(text))).data;
      expect(listed.map((resource) => resource.id)).toEqual([sha256Hex(firstToken)]);
      expect(listed[0]?.attributes["active"]).toBe(true);
    }),
  );
});

/** A rate-limit store call that fails as a down store does. */
const limiterDown = () =>
  Effect.fail(new Root.Errors.AuthError({ message: "rate-limit store down" }));

// A sign-in for an unknown account: the limiter runs before the handler, so
// the response status only shows whether the attempt was refused.
const attempt = (handler: Handler, cfConnectingIp: string, xForwardedFor: string) =>
  handler(
    authRequest(
      "password",
      { email: "nobody@example.com", password: PW },
      {
        "cf-connecting-ip": cfConnectingIp,
        "x-forwarded-for": xForwardedFor,
      },
    ),
  );

describe("client IP at the HTTP boundary", () => {
  // One sign-in attempt per window per resolved client address.
  const signInOncePerHour = {
    rules: [{ path: "/sessions", methods: ["POST"], maxRequests: 1, window: HOUR }],
  };

  // Builds the limited handler and returns every limiter key it touched, so a
  // test can see which bucket (if any) a request was counted under.
  const limitedHandler = (
    options: {
      readonly trustedProxy?: TrustedProxyConfig;
      readonly ipRateLimit?: HttpServer.HttpIPRateLimitConfig;
      /** Fail every rate-limit store call, as a down store does. */
      readonly storeDown?: boolean;
      /** A layer merged into the services, such as a log collector. */
      readonly layer?: Layer.Layer<never>;
    } = {},
  ) => {
    const entries = MutableHashMap.empty<string, RateLimitEntry>();
    const keys = MutableHashSet.empty<string>();
    const workingStore = {
      get: (key: string) =>
        Effect.sync(() => {
          MutableHashSet.add(keys, key);
          return MutableHashMap.get(entries, key);
        }),
      set: (key: string, entry: RateLimitEntry, _ttl: number) =>
        Effect.sync(() => {
          MutableHashSet.add(keys, key);
          MutableHashMap.set(entries, key, entry);
        }),
      takeToken: memoryRateLimitStore().takeToken,
      increment: (key: string, ttl: number) =>
        // Starts a new window when there is none or it has expired, as the
        // RateLimitStore contract requires.
        Effect.flatMap(Clock.currentTimeMillis, (now) =>
          Effect.sync(() => {
            MutableHashSet.add(keys, key);
            const entry = Option.getOrUndefined(MutableHashMap.get(entries, key));
            const next: RateLimitEntry =
              entry === undefined || now >= entry.resetAt
                ? { key, count: 1, resetAt: now + ttl * 1000 }
                : { ...entry, count: entry.count + 1 };
            MutableHashMap.set(entries, key, next);
            return next.count;
          }),
        ),
      delete: (key: string) => Effect.sync(() => void MutableHashMap.remove(entries, key)),
    };
    const store: typeof RateLimitStore.Service =
      options.storeDown === true
        ? {
            get: limiterDown,
            set: limiterDown,
            increment: limiterDown,
            delete: limiterDown,
            takeToken: limiterDown,
          }
        : workingStore;
    const limiter = RateLimiter.layer().pipe(Layer.provide(Layer.succeed(RateLimitStore, store)));
    const services = Layer.mergeAll(makeFixture().services, limiter, options.layer ?? Layer.empty);
    const handler = HttpServer.make({
      services,
      cookie: { secure: false },
      ipRateLimit: options.ipRateLimit ?? signInOncePerHour,
      ...definedKeys({ trustedProxy: options.trustedProxy }),
    }).handler;
    return { handler, keys };
  };

  it.effect(
    "keys the limit on CF-Connecting-IP and ignores X-Forwarded-For under ClientIP.cloudflare",
    () =>
      Effect.gen(function* () {
        const { handler } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1", "6.6.6.6"))).status,
        ).not.toBe(429);
        // A different visitor behind the same edge has a bucket of their own.
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.2", "7.7.7.7"))).status,
        ).not.toBe(429);
        // The same visitor, with a different forged X-Forwarded-For, is still limited.
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1", "8.8.8.8"))).status,
        ).toBe(429);
      }),
  );

  // A Web Request has no socket address, so the header's last entry is the one
  // the trusted proxy wrote.
  describe("under hopCount: 1 with no socket address", () => {
    it.effect("keys an honest client on the address its proxy appended", () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: { hopCount: 1 } });

        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"))).status,
        ).not.toBe(429);
        expect(Arr.fromIterable(keys).some((key) => key.endsWith("203.0.113.9"))).toBe(true);
        expect((yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"))).status).toBe(
          429,
        );
      }),
    );

    it("limits a client that prepends a fresh value to every attempt", async () => {
      const { handler } = limitedHandler({ trustedProxy: { hopCount: 1 } });

      expect((await forwardedAttempt(handler, "10.9.9.0, 203.0.113.9")).status).not.toBe(429);
      const statuses = await Arr.reduce(
        Arr.range(1, 12),
        Promise.resolve<ReadonlyArray<number>>([]),
        async (previous, i) => [
          ...(await previous),
          (await forwardedAttempt(handler, `10.9.9.${i}, 203.0.113.9`)).status,
        ],
      );
      expect(statuses.every((status) => status === 429)).toBe(true);
    });

    it.effect("never keys the limit on a prepended non-address", () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: { hopCount: 1 } });

        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "garbage, 203.0.113.9"))).status,
        ).not.toBe(429);
        expect(Arr.fromIterable(keys).some((key) => key.includes("garbage"))).toBe(false);
        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "other, 203.0.113.9"))).status,
        ).toBe(429);
      }),
    );

    it.effect("refuses a request whose selected entry is not an address, without a bucket", () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: { hopCount: 1 } });

        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9, garbage"))).status,
        ).toBe(429);
        expect(Arr.fromIterable(keys)).toEqual([]);
      }),
    );
  });

  // A limiter-store outage, or one an attacker can induce, never removes the
  // limit silently.
  describe("when the rate-limit store errors", () => {
    it.effect("refuses the request with a logged 500 by default", () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const { handler } = limitedHandler({
          trustedProxy: { hopCount: 1 },
          storeDown: true,
          layer: Logger.layer([collector]),
        });

        const res = yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"));
        expect(res.status).toBe(500);
        expect(
          logs.some(
            (log) => log.level === "Error" && log.message.includes("rate-limit store error"),
          ),
        ).toBe(true);
      }),
    );

    it.effect("serves the request unlimited, logged, under onStoreError: fail-open", () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const { handler } = limitedHandler({
          trustedProxy: { hopCount: 1 },
          storeDown: true,
          ipRateLimit: { ...signInOncePerHour, onStoreError: "fail-open" },
          layer: Logger.layer([collector]),
        });

        // The unknown account's refusal, not the limiter's: twice over the limit of one.
        const first = yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"));
        const second = yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"));
        expect([first.status, second.status]).not.toContain(500);
        expect([first.status, second.status]).not.toContain(429);
        expect(logs.some((log) => log.level === "Warn" && log.message.includes("fail-open"))).toBe(
          true,
        );
      }),
    );
  });

  it.effect("counts a pattern rule in one bucket across every path it matches", () =>
    Effect.gen(function* () {
      // Were the bucket keyed on the path, a path that varies (an id in it)
      // would earn a fresh bucket on every request.
      const { handler, keys } = limitedHandler({
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {
          rules: [
            { path: /^\/(sessions|users)$/, methods: ["POST"], maxRequests: 1, window: HOUR },
          ],
        },
      });
      const from = { "cf-connecting-ip": "203.0.113.30" };

      const signInResponse = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW }, from)),
      );
      expect(signInResponse.status).not.toBe(429);
      const signUpResponse = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW }, from)),
      );
      expect(signUpResponse.status).toBe(429);
      expect(Arr.fromIterable(keys).filter((key) => key.includes("203.0.113.30"))).toHaveLength(1);
    }),
  );

  it.effect("sends Retry-After in whole seconds, rounded up, with a matching body field", () =>
    Effect.gen(function* () {
      const { handler } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

      expect(
        (yield* Effect.promise(() => attempt(handler, "203.0.113.9", "6.6.6.6"))).status,
      ).not.toBe(429);
      const refused = yield* Effect.promise(() => attempt(handler, "203.0.113.9", "6.6.6.6"));
      expect(refused.status).toBe(429);
      const header = Number(refused.headers.get("retry-after"));
      expect(Number.isInteger(header)).toBe(true);
      // The window is an hour; under a second of it has passed.
      expect(header).toBe(HOUR / 1000);
      expect(yield* Effect.promise(() => refused.json())).toMatchObject({ retryAfter: header });
    }),
  );

  it("fails the build when ipRateLimit has no trustedProxy and no opt-out", () => {
    // A Web Request has no socket address, so the limiter would have nothing to key on.
    expect(() => limitedHandler()).toThrow(HttpServer.ClientAddressConfigError);
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses to start with hopCount %s, which can resolve no address",
    async (hopCount) => {
      expect(() => limitedHandler({ trustedProxy: { hopCount } })).toThrow(
        /trustedProxy\.hopCount must be a non-negative integer/,
      );
      await expect(
        HttpServer.makeAsync({ services: limiter(), trustedProxy: { hopCount } }),
      ).rejects.toBeInstanceOf(HttpServer.ClientAddressConfigError);
    },
  );

  it("builds with hopCount 0 and 2", () => {
    expect(() => limitedHandler({ trustedProxy: { hopCount: 0 } })).not.toThrow();
    expect(() => limitedHandler({ trustedProxy: { hopCount: 2 } })).not.toThrow();
  });

  it("builds with a trustedProxy", () => {
    expect(() => limitedHandler({ trustedProxy: ClientIP.cloudflare })).not.toThrow();
  });

  it("refuses an address-less request to a limited endpoint, counts nothing, and leaves other endpoints alone", async () => {
    // Behind Cloudflare, a request without CF-Connecting-IP has no address.
    const { handler, keys } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

    // Two address-less sign-ins: both refused, neither counted under a shared bucket.
    await Arr.reduce(Arr.range(1, 2), Promise.resolve(), async (previous) => {
      await previous;
      const res = await handler(
        authRequest("password", { email: "nobody@example.com", password: PW }),
      );
      expect(res.status).toBe(429);
      expect(await res.json()).toEqual({
        message: expect.stringContaining("Client address unavailable"),
      });
    });
    expect(Arr.fromIterable(keys)).toEqual([]);

    // An endpoint with no rule is not limited, so it needs no address.
    const session = await handler(getRequest(CURRENT_SESSION));
    expect(session.status).not.toBe(429);
  });

  it.effect(
    "refuses a request whose forwarded address is unusable and no socket, without a shared bucket",
    () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

        // A malformed header, a comma-separated list, and no header at all resolve
        // no address, so each is refused rather than sharing one bucket.
        expect((yield* Effect.promise(() => attempt(handler, "not-an-ip", "6.6.6.6"))).status).toBe(
          429,
        );
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1, 198.51.100.7", "6.6.6.6")))
            .status,
        ).toBe(429);
        const bare = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        );
        expect(bare.status).toBe(429);
        expect(Arr.fromIterable(keys)).toEqual([]);

        // A valid address is still keyed on its own: the refusals used no bucket.
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1", "6.6.6.6"))).status,
        ).not.toBe(429);
        expect(MutableHashSet.size(keys)).toBeGreaterThan(0);
        Arr.forEach(keys, (key) => {
          expect(key.endsWith("203.0.113.1")).toBe(true);
        });
      }),
  );
});

/** Run `step` over `items` one after another, as a limiter counts requests. */
const inSequence = <A>(items: ReadonlyArray<A>, step: (item: A) => Promise<void>): Promise<void> =>
  Arr.reduce(items, Promise.resolve(), async (previous, item) => {
    await previous;
    await step(item);
  });

/** A bodiless request from the visitor `ip`, behind Cloudflare. */
const fromAddress = (method: string, path: string, ip: string, headers = {}): Request =>
  new Request(`http://test${path}`, {
    method,
    headers: { "cf-connecting-ip": ip, ...headers },
  });

/**
 * Every endpoint the default IP rules limit, with a concrete path and
 * the number of requests the default rule allows from one address.
 */
const LIMITED_ENDPOINTS: ReadonlyArray<readonly [method: string, path: string, max: number]> = [
  ["POST", "/sessions", 10],
  ["POST", "/users", 5],
  ["POST", "/otp-challenges", 5],
  ["POST", "/password-resets", 5],
  ["POST", "/email-verifications", 5],
  ["POST", "/password-resets/redemptions", 10],
  ["POST", "/email-verifications/redemptions", 10],
  ["POST", "/email-changes/redemptions", 10],
  ["POST", "/account-deletions/redemptions", 10],
  ["POST", "/second-factor-challenges/verifications", 10],
  ["PATCH", "/users/me/password", 10],
  ["POST", "/multi-factor-enrollments", 10],
  ["PATCH", "/multi-factor-enrollments/current", 10],
  ["DELETE", "/multi-factor-enrollments/current", 10],
  ["POST", "/backup-code-sets", 10],
  ["POST", "/email-changes", 10],
  ["POST", "/reauthentications", 10],
  ["POST", "/google-one-tap-nonces", 20],
  ["POST", "/passkey-sign-ins", 20],
  ["POST", "/fedcm-sign-ins", 20],
  ["GET", "/fedcm/accounts", 120],
  ["GET", "/fedcm/client-metadata", 120],
  ["POST", "/fedcm/assertion", 120],
  ["POST", "/fedcm/disconnect", 120],
  ["POST", "/digital-credential-requests", 20],
  ["POST", "/device/code", 10],
  ["POST", "/device/token", 300],
  ["POST", "/device-authorizations/lookups", 20],
  ["POST", "/device-authorizations/decisions", 20],
  ["POST", "/sso-authorizations", 20],
  ["POST", "/sso/callback", 20],
  ["POST", "/sso/saml/acs/acme", 20],
  ["GET", "/sso/saml/slo/acme", 60],
  ["POST", "/sso/saml/slo/acme", 60],
  ["POST", "/sso/oidc/backchannel-logout/acme", 600],
  ["POST", "/oauth2/token", 60],
  ["POST", "/oauth2/revoke", 60],
  ["POST", "/oauth2/par", 60],
  ["POST", "/register", 10],
  ["GET", "/register/client-1", 20],
  ["GET", "/oauth2/authorize", 120],
  ["POST", "/oauth2/authorize", 120],
  ["GET", "/oauth2/end-session", 60],
  ["POST", "/oauth2/end-session", 60],
  ["POST", "/oauth2/end-session/confirm", 60],
  ["GET", "/oauth2/userinfo", 60],
  ["POST", "/oauth2/userinfo", 60],
  ["GET", "/api-keys/current", 300],
  ["GET", "/scim/v2/Users", 600],
  ["POST", "/ssf/events", 600],
];

/**
 * The spellings of `path` the router serves as `path`: a trailing
 * slash, other letter cases, a duplicated slash, and a percent-encoded letter.
 */
const pathVariants = (path: string): ReadonlyArray<string> => {
  const first = path.charAt(1);
  const rest = path.slice(2);
  const encoded = `%${first.charCodeAt(0).toString(16)}`;
  return [
    `${path}/`,
    `/${first.toUpperCase()}${rest}`,
    path.toUpperCase(),
    `/${path}`,
    `/${encoded}${rest}`,
    `/${first.toUpperCase()}${rest}/`.replace("/", "//"),
  ];
};

/** The fixture's services with an in-memory `RateLimiter`. */
const limiter = (): Layer.Layer<AuthServices> =>
  Layer.merge(makeFixture().services, memoryRateLimiterLayer());

/** A handler with the IP limit on and an in-memory `RateLimiter`, behind Cloudflare. */
const ipLimitedHandler = (ipRateLimit?: HttpServer.HttpIPRateLimitConfig): Handler =>
  HttpServer.make({
    services: limiter(),
    cookie: { secure: false },
    trustedProxy: ClientIP.cloudflare,
    ...(ipRateLimit !== undefined && { ipRateLimit }),
  }).handler;

const signInOnce = (ipv6PrefixLength?: number) =>
  ipLimitedHandler({
    rules: [{ path: "/sessions", methods: ["POST"], maxRequests: 1, window: HOUR }],
    ...(ipv6PrefixLength !== undefined && { ipv6PrefixLength }),
  });

describe("the IP limit groups IPv6 clients by prefix", () => {
  it.effect("counts every address of one /64 in one bucket by default", () =>
    Effect.gen(function* () {
      const handler = signInOnce();
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::1"))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::d"))))
          .status,
      ).toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:2::1"))))
          .status,
      ).not.toBe(429);
    }),
  );

  it.effect("keys each address on its own with ipv6PrefixLength: 128", () =>
    Effect.gen(function* () {
      const handler = signInOnce(128);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::1"))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::d"))))
          .status,
      ).not.toBe(429);
    }),
  );

  it("refuses to start with an ipv6PrefixLength outside 1 to 128", () => {
    expect(() => signInOnce(0)).toThrow(RateLimiterConfigError);
    expect(() => signInOnce(129)).toThrow(RateLimiterConfigError);
  });
});

const ruleWith = (window: Duration.Input, blockDuration?: Duration.Input) => () =>
  ipLimitedHandler({
    rules: [
      {
        path: "/sessions",
        methods: ["POST"],
        maxRequests: 1,
        window,
        ...(blockDuration !== undefined && { blockDuration }),
      },
    ],
  });

describe("an IP limit rule's durations", () => {
  it("refuses to start with a window or block that is not finite and positive", () => {
    expect(ruleWith(Number.NaN)).toThrow(RateLimiterConfigError);
    expect(ruleWith(0)).toThrow(RateLimiterConfigError);
    expect(ruleWith(-1)).toThrow(RateLimiterConfigError);
    expect(ruleWith("Infinity")).toThrow(RateLimiterConfigError);
    expect(ruleWith("1 hour", Number.NaN)).toThrow(RateLimiterConfigError);
  });

  it.effect("reads a duration string as the same window as its milliseconds", () =>
    Effect.gen(function* () {
      const handler = ruleWith("1 hour")();
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "203.0.113.7"))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "203.0.113.7"))))
          .status,
      ).toBe(429);
    }),
  );
});

describe("the IP limit holds for every spelling of a limited path", () => {
  // The default rules, each allowing one request, so every case is two requests.
  const oncePerRule = {
    rules: HttpServer.defaultEndpointRules.map((rule) => ({ ...rule, maxRequests: 1 })),
  };

  it("refuses each path variant once the limit is spent, on every limited endpoint", async () => {
    const handler = ipLimitedHandler(oncePerRule);
    const cases = LIMITED_ENDPOINTS.flatMap(([method, path], e) =>
      pathVariants(path).map((variant, v) => ({ method, variant, ip: `198.18.${e}.${v}` })),
    );
    const outcomes: Array<string> = [];
    await inSequence(cases, async ({ method, variant, ip }) => {
      const first = await handler(fromAddress(method, variant, ip));
      const second = await handler(fromAddress(method, variant, ip));
      outcomes.push(`${method} ${variant}: ${first.status === 429} ${second.status}`);
    });
    expect(outcomes).toEqual(cases.map(({ method, variant }) => `${method} ${variant}: false 429`));
  });

  it("counts every variant in the endpoint's own bucket", async () => {
    // The limit spent on the canonical path refuses every other spelling.
    const handler = ipLimitedHandler(oncePerRule);
    const outcomes: Array<string> = [];
    await inSequence(
      LIMITED_ENDPOINTS.map((endpoint, e) => ({ endpoint, ip: `198.19.0.${e}` })),
      async ({ endpoint: [method, path], ip }) => {
        expect((await handler(fromAddress(method, path, ip))).status).not.toBe(429);
        await inSequence(pathVariants(path), async (variant) => {
          const res = await handler(fromAddress(method, variant, ip));
          outcomes.push(`${method} ${variant}: ${res.status}`);
        });
      },
    );
    expect(outcomes).toEqual(
      LIMITED_ENDPOINTS.flatMap(([method, path]) =>
        pathVariants(path).map((variant) => `${method} ${variant}: 429`),
      ),
    );
  });

  it("refuses the 11th sign-in under the default rules, however the path is spelled", async () => {
    // The issue's reproduction: twelve attempts, each spelling, one address.
    const handler = ipLimitedHandler();
    const spellings = [
      "/sessions/",
      "/Sessions",
      "/SESSIONS",
      "//sessions",
      "/%73essions",
      "/sessions?x=1",
    ];
    await inSequence(
      spellings.map((path, index) => ({ path, ip: `198.51.100.${index + 1}` })),
      async ({ path, ip }) => {
        const signInRequest = authRequest(
          "password",
          { email: "nobody@example.com", password: PW },
          { "cf-connecting-ip": ip },
        );
        const statuses: Array<number> = [];
        await inSequence(Arr.range(1, 12), async () => {
          const res = await handler(new Request(`http://test${path}`, signInRequest.clone()));
          statuses.push(res.status);
        });
        expect(statuses.slice(0, 10).includes(429)).toBe(false);
        expect(statuses.slice(10)).toEqual([429, 429]);
      },
    );
  });

  it.effect("matches a rule by the endpoint's path template, not the request path", () =>
    Effect.gen(function* () {
      // `/sso/saml/acs/{providerId}` names every provider's ACS endpoint, so one
      // bucket counts them all, whatever the provider id or its spelling.
      const handler = ipLimitedHandler({
        rules: [
          { path: "/sso/saml/acs/{providerId}", methods: ["POST"], maxRequests: 1, window: HOUR },
        ],
      });
      const ip = "198.51.100.77";
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sso/saml/acs/acme", ip))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sso/saml/acs/other", ip))))
          .status,
      ).toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/SSO/saml//ACS/acme/", ip))))
          .status,
      ).toBe(429);
      // The router's `:providerId` form names the same endpoint.
      const routerForm = ipLimitedHandler({
        rules: [
          { path: "/sso/saml/acs/:providerId", methods: ["POST"], maxRequests: 1, window: HOUR },
        ],
      });
      expect(
        (yield* Effect.promise(() => routerForm(fromAddress("POST", "/sso/saml/acs/acme", ip))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => routerForm(fromAddress("POST", "/sso/saml/acs/b", ip))))
          .status,
      ).toBe(429);
    }),
  );

  it("holds the origin gate for every spelling of the JWT endpoint, and mints nothing on a read", async () => {
    // `GET /token` minted a JWT behind an exact-path Origin check; minting is
    // now `POST /tokens`, under the Origin check every write passes.
    const handler = handlerFor(makeFixture());
    const evil = { origin: "https://evil.example" };
    await inSequence(["/tokens", ...pathVariants("/tokens")], async (path) => {
      const res = await handler(
        new Request(`http://test${path}`, { method: "POST", headers: evil }),
      );
      expect(res.status).toBe(403);
    });
    await inSequence(["/token", ...pathVariants("/token")], async (path) => {
      const res = await handler(new Request(`http://test${path}`, { headers: evil }));
      expect(res.status).toBe(404);
    });
  });
});

const readSession = (ip: string): Request => fromAddress("GET", "/sessions/current", ip);

// An anonymous read of the session answers `401`.
const refusalsHandler = (rateLimiter: Layer.Layer<RateLimiter>) =>
  HttpServer.make({
    services: Layer.merge(makeFixture().services, rateLimiter),
    trustedProxy: ClientIP.cloudflare,
    ipRateLimit: {
      rules: [
        {
          path: "/sessions/{id}",
          maxRequests: 2,
          window: "1 minute",
          blockDuration: "1 hour",
          counts: "refusals",
        },
      ],
    },
  }).handler;

const statusesOf = async (handler: Handler, requests: ReadonlyArray<Request>) => {
  const statuses: Array<number> = [];
  await inSequence(requests, async (request) => {
    statuses.push((await handler(request)).status);
  });
  return statuses;
};

describe("an IP limit rule that counts refusals", () => {
  const persistence = rateLimiterPersistenceLayer.pipe(
    Layer.provide(PersistenceRateLimiter.layer),
    Layer.provide(PersistenceRateLimiter.layerStoreMemory),
  );

  it.each([
    ["the core", memoryRateLimiterLayer()],
    ["a persistence", persistence],
  ])("blocks an address after its refusals, over %s limiter", async (_name, rateLimiter) => {
    const handler = refusalsHandler(rateLimiter);
    const guesses = Arr.makeBy(3, () => readSession("203.0.113.50"));
    expect(await statusesOf(handler, guesses)).toEqual([401, 401, 429]);
    const blocked = await handler(readSession("203.0.113.50"));
    // The hour's block, not what is left of the minute's window.
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(60);
    expect(await statusesOf(handler, [readSession("203.0.113.51")])).toEqual([401]);
  });

  it("serves a request with no client address, uncounted", async () => {
    const handler = refusalsHandler(memoryRateLimiterLayer());
    const guesses = Arr.makeBy(3, () => new Request("http://test/sessions/current"));
    expect(await statusesOf(handler, guesses)).toEqual([401, 401, 401]);
  });
});

describe("Http.make refuses to start without the IP limit's dependencies", () => {
  it("throws ClientAddressConfigError when given neither a client address source nor ipRateLimit: false", () => {
    expect(() => HttpServer.make({ services: limiter() })).toThrow(ClientAddressConfigError);
    expect(() => HttpServer.make({ services: limiter() })).toThrow(/ipRateLimit: false/);
  });

  it("throws SessionConfigError for sessionDpop with no OidcJwtReplayStore", () => {
    const services = makeFixture().services;
    expect(() => HttpServer.make({ services, ipRateLimit: false, sessionDpop: true })).toThrow(
      SessionConfigError,
    );
    expect(() =>
      HttpServer.make({ services, ipRateLimit: false, sessionDpop: false }),
    ).not.toThrow();
  });

  it("throws SessionConfigError naming what deviceBoundSessions lacks, and on a bad lifetime", () => {
    const services = makeFixture().services;
    expect(() =>
      HttpServer.make({ services, ipRateLimit: false, deviceBoundSessions: true }),
    ).toThrow(/OidcJwtReplayStore/);
    expect(() =>
      HttpServer.make({
        services,
        ipRateLimit: false,
        deviceBoundSessions: { boundCookieMaxAge: 0 },
      }),
    ).toThrow(SessionConfigError);
  });

  it("throws RateLimiterConfigError when given no RateLimiter and no ipRateLimit: false", () => {
    const services = makeFixture().services;
    expect(() => HttpServer.make({ services, trustedProxy: ClientIP.cloudflare })).toThrow(
      RateLimiterConfigError,
    );
  });

  it.effect("rejects makeAsync with the same errors", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        expect(HttpServer.makeAsync({ services: limiter() })).rejects.toBeInstanceOf(
          ClientAddressConfigError,
        ),
      );
      yield* Effect.promise(() =>
        expect(
          HttpServer.makeAsync({
            services: makeFixture().services,
            trustedProxy: ClientIP.cloudflare,
          }),
        ).rejects.toBeInstanceOf(RateLimiterConfigError),
      );
    }),
  );

  it("applies the default rules when ipRateLimit is omitted", async () => {
    const { handler } = HttpServer.make({ services: limiter(), trustedProxy: ClientIP.cloudflare });
    const statuses: Array<number> = [];
    await inSequence(Arr.range(1, 11), async () => {
      const res = await handler(
        authRequest(
          "password",
          { email: "nobody@example.com", password: PW },
          {
            "cf-connecting-ip": "203.0.113.40",
          },
        ),
      );
      statuses.push(res.status);
    });
    expect(statuses.slice(0, 10).every((status) => status === 401)).toBe(true);
    expect(statuses[10]).toBe(429);
  });

  // A confidential client's backend calls the token endpoint from one address:
  // a rule ahead of the defaults replaces that endpoint's limit only.
  it.effect("lets a rules override placed ahead of the defaults replace one endpoint's limit", () =>
    Effect.gen(function* () {
      const handler = ipLimitedHandler({
        rules: [
          { path: "/oauth2/token", methods: ["POST"], maxRequests: 100, window: 60_000 },
          ...HttpServer.defaultEndpointRules,
        ],
      });
      const statuses = (
        method: string,
        path: string,
        ip: string,
        count: number,
      ): Promise<ReadonlyArray<number>> =>
        Arr.reduce(
          Arr.range(1, count),
          Promise.resolve<ReadonlyArray<number>>([]),
          async (previous) => [
            ...(await previous),
            (await handler(fromAddress(method, path, ip))).status,
          ],
        );

      // The default allows 60 a minute; the override allows 100, then refuses.
      const token = yield* Effect.promise(() =>
        statuses("POST", "/oauth2/token", "203.0.113.50", 101),
      );
      expect(token.slice(0, 100).includes(429)).toBe(false);
      expect(token[100]).toBe(429);
      // Every other endpoint keeps its default: sign-in still allows 10.
      const signInStatuses = yield* Effect.promise(() =>
        statuses("POST", "/sessions", "203.0.113.50", 11),
      );
      expect(signInStatuses.slice(0, 10).includes(429)).toBe(false);
      expect(signInStatuses[10]).toBe(429);
    }),
  );

  // RFC 6749 §5.2: every token endpoint answer is no-store, the IP limit's
  // 429 included, so the limit must not run outside the marking.
  it.each([
    "/oauth2/token",
    "/oauth2/revoke",
    "/oauth2/introspect",
    "/oauth2/par",
    "/device/token",
  ])("marks a rate-limited %s 429 no-store", async (path) => {
    const handler = ipLimitedHandler({
      rules: [{ path, methods: ["POST"], maxRequests: 1, window: HOUR }],
    });
    await handler(fromAddress("POST", path, "203.0.113.60"));
    const refused = await handler(fromAddress("POST", path, "203.0.113.60"));
    expect(refused.status).toBe(429);
    expect(refused.headers.get("cache-control")).toBe("no-store");
  });

  it("builds with ipRateLimit: false and neither a RateLimiter nor an address source, and limits nothing", async () => {
    const { handler } = HttpServer.make({ services: makeFixture().services, ipRateLimit: false });
    const statuses: Array<number> = [];
    await inSequence(Arr.range(1, 12), async () => {
      const res = await handler(
        authRequest("password", { email: "nobody@example.com", password: PW }),
      );
      statuses.push(res.status);
    });
    expect(statuses).toEqual(Arr.replicate(401, 12));
  });

  it(
    "limits every endpoint the default rules cover, at its documented limit",
    { timeout: 30_000 },
    async () => {
      const handler = ipLimitedHandler();
      const outcomes: Array<string> = [];
      await inSequence(
        LIMITED_ENDPOINTS.map((endpoint, e) => ({ endpoint, ip: `198.20.0.${e}` })),
        async ({ endpoint: [method, path, max], ip }) => {
          const allowed: Array<number> = [];
          await inSequence(Arr.range(1, max), async () => {
            allowed.push((await handler(fromAddress(method, path, ip))).status);
          });
          const refused = await handler(fromAddress(method, path, ip));
          outcomes.push(`${method} ${path}: ${allowed.includes(429)} ${refused.status}`);
        },
      );
      expect(outcomes).toEqual(
        LIMITED_ENDPOINTS.map(([method, path]) => `${method} ${path}: false 429`),
      );
    },
  );
});
/**
 * The auth API composed by hand from the exported group layers, outside
 * `Http.make`: no startup check, no `ClientIP` middleware.
 */
const handBuiltHandler = (services: Layer.Layer<AuthServices>): Handler => {
  const platform = Layer.mergeAll(Etag.layer, Path.layer, HttpPlatform.layer).pipe(
    Layer.provideMerge(FileSystem.layerNoop({})),
  );
  const api = HttpApiBuilder.layer(AuthApi).pipe(
    Layer.provide(HttpServer.groupLayers({ secure: false })),
    Layer.provide(platform),
  );
  return HttpRouter.toWebHandler(api.pipe(Layer.provideMerge(services)), {
    disableLogger: true,
  }).handler;
};

/** A hooks stack with `IPRateLimitPlugin` (one sign-in per hour per address). */
const ipRateLimitHooks = (): Layer.Layer<Hooks> =>
  // NormalizeEmailPlugin runs after it, so the check sees through the stack.
  composePlugins([
    IPRateLimitPlugin({ signIn: { maxRequests: 1, window: HOUR } }),
    NormalizeEmailPlugin,
  ]).pipe(
    Layer.provide(Hooks.Default),
    Layer.provide(RateLimiter.layer()),
    Layer.provide(memoryRateLimitStoreLayer()),
  );

/** Six wrong passwords for a new account; the statuses they got. */
const wrongPasswords = async (handler: Handler) => {
  await signUp(handler, "ada@example.com");
  return Promise.all(
    Arr.makeBy(6, () =>
      handler(authRequest("password", { email: "ada@example.com", password: "wrong" })),
    ),
  ).then((responses) => responses.map((res) => res.status));
};

describe("make keeps the default per-account buckets in its RateLimiter", () => {
  it.effect("draws password attempts from the RateLimiter's store", () =>
    Effect.gen(function* () {
      const buckets = MutableHashMap.empty<string, TokenBucketState>();
      const storeLimiter = RateLimiter.layer().pipe(
        Layer.provide(Layer.succeed(RateLimitStore, memoryRateLimitStore(undefined, buckets))),
      );
      const { handler } = HttpServer.make({
        services: Layer.merge(makeFixture({ hooks: Hooks.Default }).services, storeLimiter),
        cookie: { secure: false },
        ipRateLimit: false,
      });
      const statuses = yield* Effect.promise(() => wrongPasswords(handler));
      expect(statuses.filter((status) => status === 429)).toHaveLength(1);
      expect(
        Arr.filter(Arr.fromIterable(MutableHashMap.keys(buckets)), (key) =>
          key.startsWith("authenticate:password:user:"),
        ),
      ).toHaveLength(1);
    }),
  );

  it.effect("keeps them in the process without a RateLimiter", () =>
    Effect.gen(function* () {
      const { handler } = HttpServer.make({
        services: makeFixture({ hooks: Hooks.Default }).services,
        cookie: { secure: false },
        ipRateLimit: false,
      });
      const statuses = yield* Effect.promise(() => wrongPasswords(handler));
      expect(statuses.filter((status) => status === 429)).toHaveLength(1);
    }),
  );
});

describe("rate limits need a RateLimiter when make is called", () => {
  it("throws RateLimiterConfigError from make when ipRateLimit has no RateLimiter", () => {
    const fixture = makeFixture();
    expect(() =>
      HttpServer.make({
        services: fixture.services,
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    expect(() =>
      HttpServer.make({
        services: fixture.services,
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(/ipRateLimit \(on by default\) configured with no RateLimiter/);
  });

  it("throws from make when the device service has no RateLimiter for the user-code limit", () => {
    const fixture = makeFixture();
    expect(() =>
      HttpServer.make({
        ipRateLimit: false,
        services: fixture.featureServicesWithoutRateLimiter,
        cookie: { secure: false },
      }),
    ).toThrow(
      /the device user-code limit \(lookups and decisions\) configured with no RateLimiter/,
    );
  });

  it("builds without a RateLimiter when the device service opts out, and leaves lookups and decisions unlimited", async () => {
    const fixture = makeFixture({ deviceAllowMissingRateLimiter: true });
    const handler = asSameOriginBrowser(
      HttpServer.make({
        ipRateLimit: false,
        services: fixture.featureServicesWithoutRateLimiter,
        cookie: { secure: false },
      }).handler,
    );
    const sid = await signUp(handler, "device-unlimited@example.com");
    // An unknown code is a 400 every time: no limiter, by explicit choice.
    await Arr.reduce(Arr.range(1, 12), Promise.resolve(), async (previous) => {
      await previous;
      const res = await handler(deviceDecisionRequest("BCDF-GHJK", "denied", asCookie(sid)));
      expect(res.status).toBe(400);
    });
  });

  it("limits device lookups and decisions to 10 per caller, whatever the codes", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const sid = await signUp(handler, "device-guesser@example.com");
    // Each guess names a different code: the bucket is the caller's, not the code's.
    await Arr.reduce(Arr.range(1, 10), Promise.resolve(), async (previous, n) => {
      await previous;
      const guess = `BCDF-${String(n).padStart(4, "0")}`;
      const res = await handler(
        n % 2 === 0
          ? deviceLookupRequest(guess, asCookie(sid))
          : deviceDecisionRequest(guess, "denied", asCookie(sid)),
      );
      expect(res.status).toBe(400);
    });
    const eleventh = await handler(deviceDecisionRequest("BCDF-9999", "approved", asCookie(sid)));
    expect(eleventh.status).toBe(429);
    // Another caller has a bucket of its own.
    const other = await signUp(handler, "device-other@example.com");
    expect((await handler(deviceLookupRequest("BCDF-9999", asCookie(other)))).status).toBe(400);
  });

  it.effect("builds and serves when a RateLimiter is in services", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const { handler } = HttpServer.make({
        services: Layer.merge(fixture.services, memoryRateLimiterLayer()),
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      });

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "password",
            { email: "nobody@example.com", password: PW },
            { "cf-connecting-ip": "203.0.113.5" },
          ),
        ),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("builds without any rate limit, with no RateLimiter", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const { handler } = HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
      });

      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW })),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect(
    "builds services once, for the check and the handler, and releases them on dispose",
    () =>
      Effect.gen(function* () {
        let builds = 0;
        let released = 0;
        const counted = Layer.effectDiscard(
          Effect.acquireRelease(
            Effect.sync(() => void builds++),
            () => Effect.sync(() => void released++),
          ),
        );
        const fixture = makeFixture();
        const { handler, dispose } = HttpServer.make({
          ipRateLimit: false,
          services: Layer.merge(fixture.services, counted),
          cookie: { secure: false },
        });
        expect(builds).toBe(1);
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        );
        expect(res.status).toBe(401);
        expect(builds).toBe(1);
        expect(released).toBe(0);
        yield* Effect.promise(() => dispose());
        expect(released).toBe(1);
      }),
  );

  it("releases the services it built when make throws", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () => Effect.sync(() => void released++)),
    );
    const fixture = makeFixture();
    expect(() =>
      HttpServer.make({
        services: Layer.merge(fixture.services, counted),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    expect(released).toBe(1);
  });

  it.effect("fails the handler's build instead when services build asynchronously", () =>
    Effect.gen(function* () {
      // make cannot see services that finish building after it returns, so it
      // cannot throw. The same check then fails the build: every request rejects.
      const fixture = makeFixture();
      const asyncStep = Layer.effectDiscard(promiseOrDie(() => Promise.resolve()));
      const { handler } = HttpServer.make({
        services: Layer.merge(fixture.services, asyncStep),
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      });

      yield* Effect.promise(() =>
        expect(
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        ).rejects.toBeInstanceOf(RateLimiterConfigError),
      );
    }),
  );
});

describe("IPRateLimitPlugin needs a client-address source under make", () => {
  it("throws ClientAddressConfigError from make with no trustedProxy and no opt-out", () => {
    const fixture = makeFixture({ hooks: ipRateLimitHooks() });
    expect(() =>
      HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
      }),
    ).toThrow(ClientAddressConfigError);
    expect(() => HttpServer.make({ ipRateLimit: false, services: fixture.services })).toThrow(
      /IPRateLimitPlugin keys its limits on the client address/,
    );
  });

  it.effect("builds with trustedProxy and keys each address on its own budget", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ hooks: ipRateLimitHooks() });
      const { handler } = HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
      });
      const signInFrom = (ip: string) =>
        handler(
          authRequest(
            "password",
            { email: "nobody@example.com", password: PW },
            { "cf-connecting-ip": ip },
          ),
        );

      expect((yield* Effect.promise(() => signInFrom("203.0.113.20"))).status).toBe(401);
      expect((yield* Effect.promise(() => signInFrom("203.0.113.20"))).status).toBe(429);
      expect((yield* Effect.promise(() => signInFrom("203.0.113.21"))).status).toBe(401);
    }),
  );

  it.effect("refuses an address-less sign-in with 429 under a trustedProxy", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ hooks: ipRateLimitHooks() });
      const { handler } = HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
      });

      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW })),
      );
      expect(res.status).toBe(429);
      expect(yield* Effect.promise(() => res.json())).toMatchObject({
        errors: [
          {
            status: "429",
            detail: "Client address unavailable; this request cannot be rate limited",
          },
        ],
      });
    }),
  );
});

describe("the exported group layers outside make refuse rather than skip", () => {
  it.effect(
    "refuses device lookups and decisions with 429 when no RateLimiter is in scope, and logs it as an error",
    () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const handler = handBuiltHandler(
          Layer.merge(makeFixture().featureServicesWithoutRateLimiter, Logger.layer([collector])),
        );
        const sid = yield* Effect.promise(() => signUp(handler, "device-hand-built@example.com"));
        const res = yield* Effect.promise(() =>
          handler(deviceDecisionRequest("BCDF-GHJK", "denied", asCookie(sid))),
        );
        expect(res.status).toBe(429);
        expect(yield* Effect.promise(() => res.json())).toMatchObject({
          errors: [{ detail: "No RateLimiter in services; this request cannot be rate limited" }],
        });
        // The misconfiguration reaches the server log, not only the response.
        expect(logs).toContainEqual({
          level: "Error",
          message:
            "[effect-auth] the device user-code limit is configured with no RateLimiter in services; the request is refused",
        });
      }),
  );

  it.effect(
    "runs device lookups and decisions without the limit when the device service opts out",
    () =>
      Effect.gen(function* () {
        const handler = handBuiltHandler(
          makeFixture({ deviceAllowMissingRateLimiter: true }).featureServicesWithoutRateLimiter,
        );
        const sid = yield* Effect.promise(() => signUp(handler, "device-opt-out@example.com"));
        const res = yield* Effect.promise(() =>
          handler(deviceDecisionRequest("BCDF-GHJK", "denied", asCookie(sid))),
        );
        expect(res.status).toBe(400);
      }),
  );

  it.effect(
    "refuses a sign-in through IPRateLimitPlugin with 429 when no ClientIP is in scope",
    () =>
      Effect.gen(function* () {
        const handler = handBuiltHandler(makeFixture({ hooks: ipRateLimitHooks() }).services);
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        );
        expect(res.status).toBe(429);
        expect(yield* Effect.promise(() => res.json())).toMatchObject({
          errors: [
            {
              status: "429",
              detail: "No ClientIP service in scope; this request cannot be rate limited",
            },
          ],
        });
      }),
  );
});

/** A thrown or rejected value, checked to be the `Error` every refusal here is. */
const thrownError = <A>(thrown: A): A & Error => {
  assert(P.isError(thrown), "expected an Error");
  return thrown;
};

/** What `thunk` throws, or a failed assertion when it returns. */
const thrownBy = (thunk: () => HttpServer.AuthWebHandler): Error =>
  Result.match(Result.try(thunk), {
    onSuccess: () => expect.unreachable("expected a throw"),
    onFailure: thrownError,
  });

/** Let the event loop run a few macrotasks (setImmediate callbacks). */
const macrotasks = async (count: number): Promise<void> => {
  if (count <= 0) return;
  await new Promise((resolve) => setImmediate(resolve));
  await macrotasks(count - 1);
};

class BootError extends Schema.TaggedError<BootError, { readonly brand: unique symbol }>()(
  "BootError",
  {
    reason: Schema.String,
  },
) {}

// The build queues a fork's start (priority 0) and then its own resumption
// at `priority`. Resuming finishes the build, so the fork runs after make
// returns when the build resumes first, and during make otherwise.
const order = (priority: number): Array<string> => {
  const ran: Array<string> = [];
  const queued = Layer.effectDiscard(
    Effect.gen(function* () {
      yield* Effect.forkScoped(Effect.sync(() => void ran.push("fork")));
      yield* Effect.yieldNowWith(priority);
      ran.push("build");
    }),
  );
  HttpServer.make({
    ipRateLimit: false,
    services: queued.pipe(Layer.provideMerge(makeFixture().services)),
    cookie: { secure: false },
  });
  return ran;
};

describe("make builds services synchronously, up to their exit", () => {
  it.effect("returns while a fiber that services forked keeps running, and dispose stops it", () =>
    Effect.gen(function* () {
      // A busy fiber the build forks and never awaits. make must not wait for it.
      // If it did, make would only return once this fiber died at the bound below,
      // so the bound turns a hang into a failed assertion.
      const BOUND = 10_000;
      let returned = false;
      let spins = 0;
      let interrupted = false;
      const busy = Layer.effectDiscard(
        Effect.forkScoped(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.suspend(() => {
                spins++;
                return !returned && spins >= BOUND
                  ? Effect.die(new TestFailure({ message: "make waited on a forked fiber" }))
                  : Effect.void;
              }),
            ),
          ).pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
        ),
      );
      const fixture = makeFixture();

      const { handler, dispose } = HttpServer.make({
        ipRateLimit: false,
        // provideMerge builds `busy` on the build's own fiber, after the rest.
        services: busy.pipe(Layer.provideMerge(fixture.services)),
        cookie: { secure: false },
      });
      returned = true;
      expect(spins).toBeLessThan(BOUND);

      // The fiber runs on after make returns, and the handler is served beside it.
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW })),
      );
      expect(res.status).toBe(401);
      const running = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(running);
      expect(interrupted).toBe(false);

      yield* Effect.promise(() => dispose());
      expect(interrupted).toBe(true);
      const stopped = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBe(stopped);
    }),
  );

  it.effect("returns when services build asynchronously beside a busy forked fiber", () =>
    Effect.gen(function* () {
      // The build waits on asynchronous work while a forked fiber stays busy. make
      // returns at once and leaves the build to finish later (the fallback below).
      const BOUND = 10_000;
      let returned = false;
      let spins = 0;
      const busy = Layer.effectDiscard(
        Effect.forkScoped(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.suspend(() => {
                spins++;
                return !returned && spins >= BOUND
                  ? Effect.die(new TestFailure({ message: "make waited on a forked fiber" }))
                  : Effect.void;
              }),
            ),
          ),
        ),
      );
      const asyncStep = Layer.effectDiscard(promiseOrDie(() => Promise.resolve()));
      const fixture = makeFixture();

      const { handler, dispose } = HttpServer.make({
        // The yield runs first, so the merge forks `busy` once the build has
        // started: a fiber forked while make starts the build could take another
        // path than one forked by a build that is already running.
        services: Layer.mergeAll(fixture.services, busy, asyncStep).pipe(
          Layer.provide(Layer.effectDiscard(Effect.yieldNow)),
        ),
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      });
      returned = true;
      expect(spins).toBeLessThan(BOUND);
      const atReturn = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(atReturn);

      // The startup check runs when the build finishes, and fails the handler's build.
      yield* Effect.promise(() =>
        expect(
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        ).rejects.toBeInstanceOf(RateLimiterConfigError),
      );
      yield* Effect.promise(() => dispose());
    }),
  );

  it("throws for a build whose own fiber runs past Effect's op budget", () => {
    // provideMerge builds on the build's own fiber, which make runs to its exit
    // however many operations that takes, as Effect.runSync does.
    const long = Layer.effectDiscard(
      Effect.forEach(Array.from({ length: 3000 }), () => Effect.void, {
        concurrency: 1,
        discard: true,
      }),
    );
    expect(() =>
      HttpServer.make({
        services: long.pipe(Layer.provideMerge(makeFixture().services)),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
  });

  it.effect("runs the tasks the build queued after its last step", () =>
    Effect.gen(function* () {
      // The build forks A, which completes the Deferred, then B, then awaits the
      // Deferred. Both forks queue their start on the build's own queue, and A's
      // start finishes the build before B's has run: B must still run, not be
      // dropped with the build's queue.
      let bRan = false;
      const forks = Layer.effectDiscard(
        Effect.gen(function* () {
          const done = yield* Deferred.make<void>();
          yield* Effect.forkScoped(Deferred.succeed(done, undefined));
          yield* Effect.forkScoped(Effect.sync(() => void (bRan = true)));
          yield* Deferred.await(done);
        }),
      );
      const fixture = makeFixture();

      const { dispose } = HttpServer.make({
        ipRateLimit: false,
        // provideMerge builds `forks` last, on the build's own fiber.
        services: forks.pipe(Layer.provideMerge(fixture.services)),
        cookie: { secure: false },
      });
      yield* Effect.promise(() => macrotasks(3));
      expect(bRan).toBe(true);
      yield* Effect.promise(() => dispose());
    }),
  );

  it.effect("interrupts a forkChild fiber when the build finishes, so it never runs", () =>
    Effect.gen(function* () {
      // Effect.forkChild ties the fiber to the build. The build finishes before
      // make returns, so the fiber is interrupted before its first step.
      let started = false;
      const child = Layer.effectDiscard(Effect.forkChild(Effect.sync(() => void (started = true))));
      const fixture = makeFixture();

      const { dispose } = HttpServer.make({
        ipRateLimit: false,
        services: child.pipe(Layer.provideMerge(fixture.services)),
        cookie: { secure: false },
      });
      yield* Effect.promise(() => macrotasks(3));
      expect(started).toBe(false);
      yield* Effect.promise(() => dispose());
    }),
  );

  it.effect("runs the build's queued tasks by priority, lowest first", () =>
    Effect.gen(function* () {
      const first = order(-1);
      const after = order(1);
      yield* Effect.promise(() => macrotasks(3));
      expect(first).toEqual(["build", "fork"]);
      expect(after).toEqual(["fork", "build"]);
    }),
  );

  it("closes the services and rethrows when the startup check itself throws", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () => Effect.sync(() => void released++)),
    );
    const boom = new TestFailure({ message: "unreadable hooks" });
    // A Hooks value whose client-address record throws when the check reads it.
    const throwingHooks = Layer.effect(
      Hooks,
      Effect.gen(function* () {
        const hooks = yield* Hooks;
        return Object.defineProperty(
          { ...hooks },
          Symbol.for("@thomasfosterau/effect-auth/Hooks/clientAddressKeyed"),
          {
            get: () => {
              // The getter runs when the handler reads the hook, outside this generator.
              // oxlint-disable-next-line effect/throw-in-effect-gen
              throw boom;
            },
          },
        );
      }),
    ).pipe(Layer.provide(Hooks.Default));
    const services = Layer.mergeAll(makeFixture().services, counted, throwingHooks);

    expect(
      thrownBy(() =>
        HttpServer.make({ ipRateLimit: false, services: services, cookie: { secure: false } }),
      ),
    ).toBe(boom);
    expect(released).toBe(1);
  });

  it("finishes an asynchronous finalizer after make throws, and logs a failed release", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    let released = false;
    // Releasing waits on a promise, then fails.
    const slowRelease = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        promiseOrDie(() => Promise.resolve()).pipe(
          Effect.andThen(Effect.sync(() => void (released = true))),
          Effect.andThen(Effect.die(new TestFailure({ message: "release failed" }))),
        ),
      ),
    );
    const fixture = makeFixture();

    expect(() =>
      HttpServer.make({
        services: Layer.merge(fixture.services, slowRelease),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    // make threw before the finalizer's promise settled.
    expect(released).toBe(false);
    await macrotasks(3);
    expect(released).toBe(true);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*releasing the services Http\.make or Http\.makeAsync refused failed.*release failed/s,
      ),
    );
  });

  it("logs a release that fails synchronously, and throws the reason it refused the services", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const failingRelease = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        Effect.die(new TestFailure({ message: "release failed" })),
      ),
    );
    const fixture = makeFixture();

    expect(() =>
      HttpServer.make({
        services: Layer.merge(fixture.services, failingRelease),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*releasing the services Http\.make or Http\.makeAsync refused failed.*release failed/s,
      ),
    );
  });

  it("throws a typed failure of the services build from make, and releases what it built", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () => Effect.sync(() => void released++)),
    );
    const failure = new BootError({ reason: "no database" });
    // provideMerge builds `counted` before the failing layer runs.
    const services = Layer.effectDiscard(Effect.fail(failure)).pipe(
      Layer.provideMerge(Layer.merge(makeFixture().services, counted)),
    );

    expect(
      thrownBy(() => HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false } })),
    ).toBe(failure);
    expect(released).toBe(1);
  });

  it("throws a defect of the services build from make as the defect itself", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () => Effect.sync(() => void released++)),
    );
    const defect = new TestFailure({ message: "services could not start" });
    const services = Layer.effectDiscard(Effect.die(defect)).pipe(
      Layer.provideMerge(Layer.merge(makeFixture().services, counted)),
    );

    expect(
      thrownBy(() => HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false } })),
    ).toBe(defect);
    expect(released).toBe(1);
  });

  it.effect("hands a fiber the build left running to the default scheduler when make throws", () =>
    Effect.gen(function* () {
      // A detached fiber outlives the services scope that make closes before it
      // throws. It must still run once make has thrown, not wait on make's queue.
      // The bound turns a make that waits on it into a failed assertion.
      const BOUND = 10_000;
      let thrown = false;
      let spins = 0;
      let detached = Option.none<Fiber.Fiber<never>>();
      const spinner = Layer.effectDiscard(
        Effect.forkDetach(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.suspend(() => {
                spins++;
                return !thrown && spins >= BOUND
                  ? Effect.die(new TestFailure({ message: "make waited on a forked fiber" }))
                  : Effect.void;
              }),
            ),
          ),
        ).pipe(Effect.tap((fiber) => Effect.sync(() => void (detached = Option.some(fiber))))),
      );
      const failure = new BootError({ reason: "after the fork" });
      const services = Layer.effectDiscard(Effect.fail(failure)).pipe(
        Layer.provideMerge(spinner),
        Layer.provideMerge(makeFixture().services),
      );

      expect(
        thrownBy(() =>
          HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false } }),
        ),
      ).toBe(failure);
      thrown = true;
      expect(spins).toBeLessThan(BOUND);
      const atThrow = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(atThrow);
      assert(Option.isSome(detached), "the services build forked the spinner");
      yield* Fiber.interrupt(detached.value);
    }),
  );
});

/** What `promise` rejects with, or a failed assertion when it resolves. */
const rejectionOf = (promise: Promise<HttpServer.AuthWebHandler>): Promise<Error> =>
  promise.then(() => expect.unreachable("expected a rejection"), thrownError);

/** A fiber body that yields once per tick and counts its ticks until `stopped`. */
const ticker = () => {
  const state = { ticks: 0, stopped: false };
  const tick: Effect.Effect<void> = Effect.suspend(() => {
    if (state.stopped) return Effect.void;
    state.ticks++;
    return Effect.andThen(Effect.yieldNow, tick);
  });
  return { state, tick };
};

const unknownPasswordSignIn = () =>
  authRequest("password", { email: "nobody@example.com", password: PW });

describe("makeAsync builds services fully before it resolves", () => {
  // `ipRateLimit` with no RateLimiter in services: the startup check refuses it.
  const limitWithoutLimiter = {
    cookie: { secure: false },
    trustedProxy: ClientIP.cloudflare,
    ipRateLimit: {},
  } as const;

  // Services that finish building only after a synchronous call returns, so
  // `make` cannot throw for them and takes the fallback.
  const asynchronous: ReadonlyArray<readonly [string, () => Layer.Layer<AuthServices>]> = [
    [
      "an Effect.promise step, as a database connection makes",
      () =>
        Layer.merge(
          makeFixture().services,
          Layer.effectDiscard(
            promiseOrDie(() => new Promise<void>((resolve) => setTimeout(resolve, 1))),
          ),
        ),
    ],
    [
      "merged layers that yield",
      () =>
        Layer.mergeAll(
          makeFixture().services,
          Layer.effectDiscard(Effect.yieldNow),
          Layer.effectDiscard(Effect.yieldNow),
        ),
    ],
    [
      "a merged layer that runs past Effect's op budget",
      () =>
        Layer.mergeAll(
          makeFixture().services,
          Layer.effectDiscard(
            Effect.forEach(Array.from({ length: 3000 }), () => Effect.void, {
              concurrency: 1,
              discard: true,
            }),
          ),
        ),
    ],
    [
      "a provideMerge chain with an asynchronous step",
      () =>
        Layer.effectDiscard(Effect.void).pipe(
          Layer.provideMerge(Layer.effectDiscard(promiseOrDie(() => Promise.resolve()))),
          Layer.provideMerge(makeFixture().services),
        ),
    ],
    [
      "a forkScoped fiber that yields before it completes a Deferred the build awaits",
      () =>
        Layer.effectDiscard(
          Effect.gen(function* () {
            const ready = yield* Deferred.make<void>();
            yield* Effect.forkScoped(
              Effect.yieldNow.pipe(Effect.andThen(Deferred.succeed(ready, undefined))),
            );
            yield* Deferred.await(ready);
          }),
        ).pipe(Layer.provideMerge(makeFixture().services)),
    ],
  ];

  Arr.forEach(asynchronous, ([composition, services]) => {
    it.effect(
      `rejects RateLimiterConfigError for ${composition}, where make takes the fallback`,
      () =>
        Effect.gen(function* () {
          const made = HttpServer.make({ services: services(), ...limitWithoutLimiter });
          yield* Effect.promise(() =>
            expect(made.handler(unknownPasswordSignIn())).rejects.toBeInstanceOf(
              RateLimiterConfigError,
            ),
          );
          yield* Effect.promise(() => made.dispose());

          const error = yield* Effect.promise(() =>
            rejectionOf(HttpServer.makeAsync({ services: services(), ...limitWithoutLimiter })),
          );
          expect(error).toBeInstanceOf(RateLimiterConfigError);
          expect(String(error)).toMatch(
            /ipRateLimit \(on by default\) configured with no RateLimiter/,
          );
        }),
    );
  });

  it.effect(
    "rejects ClientAddressConfigError for an IPRateLimitPlugin with no address source, built asynchronously",
    () =>
      Effect.gen(function* () {
        const services = Layer.merge(
          makeFixture({ hooks: ipRateLimitHooks() }).services,
          Layer.effectDiscard(promiseOrDie(() => Promise.resolve())),
        );
        const error = yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({ ipRateLimit: false, services, cookie: { secure: false } }),
          ),
        );
        expect(error).toBeInstanceOf(ClientAddressConfigError);
        expect(String(error)).toMatch(/IPRateLimitPlugin/);
      }),
  );

  it.effect(
    "rejects ClientAddressConfigError for ipRateLimit with no address source, before it builds anything",
    () =>
      Effect.gen(function* () {
        let builds = 0;
        const counted = Layer.effectDiscard(Effect.sync(() => void builds++));
        const error = yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({
              services: Layer.merge(makeFixture().services, counted),
              ipRateLimit: {},
            }),
          ),
        );
        expect(error).toBeInstanceOf(ClientAddressConfigError);
        expect(builds).toBe(0);
      }),
  );

  it.effect(
    "rejects with a failure of the services build after its asynchronous finalizers finish, where make takes the fallback",
    () =>
      Effect.gen(function* () {
        let released = 0;
        let finishedAtRejection = -1;
        const slowRelease = Layer.effectDiscard(
          Effect.acquireRelease(Effect.void, () =>
            promiseOrDie(() => new Promise<void>((resolve) => setTimeout(resolve, 1))).pipe(
              Effect.andThen(Effect.sync(() => void released++)),
            ),
          ),
        );
        const failure = new BootError({ reason: "no database" });
        const services = () =>
          Layer.effectDiscard(Effect.fail(failure)).pipe(
            Layer.provideMerge(Layer.merge(makeFixture().services, slowRelease)),
          );

        // Effect releases what the failed build acquired before the build ends, so
        // the asynchronous finalizer keeps make from seeing the failure.
        const made = HttpServer.make({
          ipRateLimit: false,
          services: services(),
          cookie: { secure: false },
        });
        yield* Effect.promise(() =>
          expect(made.handler(unknownPasswordSignIn())).rejects.toBe(failure),
        );
        yield* Effect.promise(() => made.dispose());
        expect(released).toBe(1);

        const error = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            ipRateLimit: false,
            services: services(),
            cookie: { secure: false },
          }).then(
            () => expect.unreachable("expected a rejection"),
            (cause) => {
              finishedAtRejection = released;
              return thrownError(cause);
            },
          ),
        );
        expect(error).toBe(failure);
        expect(finishedAtRejection).toBe(2);
      }),
  );

  it.effect("rejects with a defect of the services build as the defect itself", () =>
    Effect.gen(function* () {
      const defect = new TestFailure({ message: "services could not start" });
      const services = Layer.effectDiscard(
        promiseOrDie(() => Promise.resolve()).pipe(Effect.andThen(Effect.die(defect))),
      ).pipe(Layer.provideMerge(makeFixture().services));
      expect(
        yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({ ipRateLimit: false, services, cookie: { secure: false } }),
          ),
        ),
      ).toBe(defect);
    }),
  );

  it("releases what it built before it rejects, asynchronous finalizers included, and logs a failed release", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    let released = 0;
    let finishedAtRejection = -1;
    const slowFailingRelease = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        promiseOrDie(() => new Promise<void>((resolve) => setTimeout(resolve, 1))).pipe(
          Effect.andThen(Effect.sync(() => void released++)),
          Effect.andThen(Effect.die(new TestFailure({ message: "release failed" }))),
        ),
      ),
    );
    const services = Layer.merge(makeFixture().services, slowFailingRelease);

    const error = await HttpServer.makeAsync({ services, ...limitWithoutLimiter }).then(
      () => expect.unreachable("expected a rejection"),
      (cause) => {
        finishedAtRejection = released;
        return thrownError(cause);
      },
    );
    expect(error).toBeInstanceOf(RateLimiterConfigError);
    expect(finishedAtRejection).toBe(1);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*releasing the services Http\.make or Http\.makeAsync refused failed.*release failed/s,
      ),
    );
  });

  it.effect("rejects with what the startup check throws, and releases what it built", () =>
    Effect.gen(function* () {
      let released = 0;
      const counted = Layer.effectDiscard(
        Effect.acquireRelease(Effect.void, () => Effect.sync(() => void released++)),
      );
      const boom = new TestFailure({ message: "unreadable hooks" });
      const throwingHooks = Layer.effect(
        Hooks,
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return Object.defineProperty(
            { ...hooks },
            Symbol.for("@thomasfosterau/effect-auth/Hooks/clientAddressKeyed"),
            {
              get: () => {
                // The getter runs when the handler reads the hook, outside this generator.
                // oxlint-disable-next-line effect/throw-in-effect-gen
                throw boom;
              },
            },
          );
        }),
      ).pipe(Layer.provide(Hooks.Default));
      const services = Layer.mergeAll(makeFixture().services, counted, throwingHooks);

      expect(
        yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({
              ipRateLimit: false,
              services: services,
              cookie: { secure: false },
            }),
          ),
        ),
      ).toBe(boom);
      expect(released).toBe(1);
    }),
  );

  it.effect(
    "builds services once, asynchronous steps included, serves that build, and releases it on dispose",
    () =>
      Effect.gen(function* () {
        let builds = 0;
        let released = 0;
        const counted = Layer.effectDiscard(
          Effect.acquireRelease(
            promiseOrDie(() => Promise.resolve()).pipe(
              Effect.andThen(Effect.sync(() => void builds++)),
            ),
            () => Effect.sync(() => void released++),
          ),
        );
        const { handler, dispose } = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            services: Layer.mergeAll(makeFixture().services, counted, memoryRateLimiterLayer()),
            ...limitWithoutLimiter,
          }),
        );
        expect(builds).toBe(1);
        const res = yield* Effect.promise(() =>
          handler(
            authRequest(
              "password",
              { email: "nobody@example.com", password: PW },
              { "cf-connecting-ip": "203.0.113.5" },
            ),
          ),
        );
        expect(res.status).toBe(401);
        expect(builds).toBe(1);
        expect(released).toBe(0);
        yield* Effect.promise(() => dispose());
        expect(released).toBe(1);
      }),
  );

  it.effect("resolves while a fiber that services forked keeps running, and dispose stops it", () =>
    Effect.gen(function* () {
      let spins = 0;
      let interrupted = false;
      const busy = Layer.effectDiscard(
        Effect.forkScoped(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.sync(() => void spins++),
            ),
          ).pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
        ),
      );
      const { handler, dispose } = yield* Effect.promise(() =>
        HttpServer.makeAsync({
          ipRateLimit: false,
          services: Layer.mergeAll(
            makeFixture().services,
            busy,
            Layer.effectDiscard(promiseOrDie(() => Promise.resolve())),
          ),
          cookie: { secure: false },
        }),
      );
      const res = yield* Effect.promise(() => handler(unknownPasswordSignIn()));
      expect(res.status).toBe(401);
      const running = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(running);
      expect(interrupted).toBe(false);
      yield* Effect.promise(() => dispose());
      expect(interrupted).toBe(true);
    }),
  );

  /** Yield to the event loop until `state.ticks` reaches `target`, for at most 1,000 turns. */
  const untilTicks = async (
    state: { ticks: number },
    target: number,
    turns = 1000,
  ): Promise<void> => {
    if (turns <= 0 || state.ticks >= target) return;
    await macrotasks(1);
    await untilTicks(state, target, turns - 1);
  };

  it.effect(
    "interrupts a forkChild loop when the layer that forks it finishes, so its ticks are frozen by the time the promise resolves",
    () =>
      Effect.gen(function* () {
        const counter = ticker();
        let interrupted = false;
        // The forking layer waits until the child has ticked three times, then finishes.
        const forking = Layer.effectDiscard(
          Effect.gen(function* () {
            yield* Effect.forkChild(
              counter.tick.pipe(
                Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true))),
              ),
            );
            const untilThreeTicks: Effect.Effect<void> = Effect.suspend(() =>
              counter.state.ticks >= 3
                ? Effect.void
                : Effect.andThen(Effect.yieldNow, untilThreeTicks),
            );
            yield* untilThreeTicks;
          }),
        );
        onTestFinished(() => {
          counter.state.stopped = true;
        });
        const { dispose } = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            ipRateLimit: false,
            services: Layer.merge(makeFixture().services, forking),
            cookie: { secure: false },
          }),
        );
        const atResolve = counter.state.ticks;
        expect(atResolve).toBeGreaterThanOrEqual(3);
        expect(interrupted).toBe(true);
        yield* Effect.promise(() => macrotasks(3));
        expect(counter.state.ticks).toBe(atResolve);
        yield* Effect.promise(() => dispose());
      }),
  );

  it.effect(
    "keeps a forkDetach loop running after the promise resolves, and dispose does not stop it",
    () =>
      Effect.gen(function* () {
        const counter = ticker();
        const detached = Layer.effectDiscard(Effect.forkDetach(counter.tick));
        onTestFinished(() => {
          counter.state.stopped = true;
        });
        const { dispose } = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            ipRateLimit: false,
            services: Layer.merge(makeFixture().services, detached),
            cookie: { secure: false },
          }),
        );
        const atResolve = counter.state.ticks;
        yield* Effect.promise(() => untilTicks(counter.state, atResolve + 1));
        expect(counter.state.ticks).toBeGreaterThan(atResolve);
        yield* Effect.promise(() => dispose());
        const atDispose = counter.state.ticks;
        yield* Effect.promise(() => untilTicks(counter.state, atDispose + 1));
        expect(counter.state.ticks).toBeGreaterThan(atDispose);
      }),
  );
});

const options = (strict: boolean) => ({
  services: makeFixture().services,
  cookie: { secure: false },
  ipRateLimit: false as const,
  signUpAttributes: ["nickname", "banned", "scimExternalId"],
  strict,
});

describe("signUpAttributes naming a protected attribute", () => {
  it("warns, naming the protected keys, and starts without strict", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const { dispose } = HttpServer.make(options(false));
    onTestFinished(dispose);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(/WARN .*signUpAttributes names "banned", "scimExternalId"/s),
    );
    expect(logged.join("\n")).not.toContain('"nickname"');
  });

  it.effect("refuses to start under strict, in make and makeAsync", () =>
    Effect.gen(function* () {
      const error = thrownBy(() => HttpServer.make(options(true)));
      expect(error).toBeInstanceOf(SignUpAttributesConfigError);
      assert(error instanceof SignUpAttributesConfigError);
      expect(error.attributes).toStrictEqual(["banned", "scimExternalId"]);
      yield* Effect.promise(() =>
        expect(HttpServer.makeAsync(options(true))).rejects.toBeInstanceOf(
          SignUpAttributesConfigError,
        ),
      );
    }),
  );

  it("says nothing about a list of unprotected keys", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const { dispose } = HttpServer.make({ ...options(true), signUpAttributes: ["nickname"] });
    onTestFinished(dispose);
    expect(log.mock.calls.map(String).join("\n")).not.toContain("signUpAttributes");
  });
});

// A layer whose build records `acquired` and whose release records
// `released`, merged beside the fixture so it builds before `step` (which
// runs on the build's own fiber).
const recordedServices = (
  events: Array<string>,
  step: Layer.Layer<never>,
  names: readonly [acquired: string, released: string] = ["acquired", "released"],
): Layer.Layer<AuthServices> =>
  step.pipe(
    Layer.provideMerge(
      Layer.merge(
        makeFixture().services,
        Layer.effectDiscard(
          Effect.acquireRelease(
            Effect.sync(() => void events.push(names[0])),
            () => Effect.sync(() => void events.push(names[1])),
          ),
        ),
      ),
    ),
  );

describe("make with strict", () => {
  // Services whose build has not finished when make has run it synchronously.
  // Each settles without a timer, so the fallback below finishes deterministically.
  const pending: ReadonlyArray<readonly [string, () => Layer.Layer<AuthServices>]> = [
    [
      "merged layers that yield",
      () =>
        Layer.mergeAll(
          makeFixture().services,
          Layer.effectDiscard(Effect.yieldNow),
          Layer.effectDiscard(Effect.yieldNow),
        ),
    ],
    [
      "an Effect.promise step",
      () =>
        Layer.effectDiscard(promiseOrDie(() => Promise.resolve())).pipe(
          Layer.provideMerge(makeFixture().services),
        ),
    ],
    [
      "a forkScoped fiber that yields before it completes a Deferred the build awaits",
      () =>
        Layer.effectDiscard(
          Effect.gen(function* () {
            const ready = yield* Deferred.make<void>();
            yield* Effect.forkScoped(
              Effect.yieldNow.pipe(Effect.andThen(Deferred.succeed(ready, undefined))),
            );
            yield* Deferred.await(ready);
          }),
        ).pipe(Layer.provideMerge(makeFixture().services)),
    ],
  ];

  Arr.forEach(pending, ([composition, services]) => {
    it.effect(
      `throws ServicesBuildPendingError for ${composition}, and takes the fallback without it`,
      () =>
        Effect.gen(function* () {
          const error = thrownBy(() =>
            HttpServer.make({
              ipRateLimit: false,
              services: services(),
              cookie: { secure: false },
              strict: true,
            }),
          );
          expect(error).toBeInstanceOf(ServicesBuildPendingError);
          expect(String(error)).toMatch(/Use Http\.makeAsync/);

          // Without the option, make returns and the handler serves the build once
          // it finishes.
          const { handler, dispose } = HttpServer.make({
            ipRateLimit: false,
            services: services(),
            cookie: { secure: false },
          });
          expect((yield* Effect.promise(() => handler(unknownPasswordSignIn()))).status).toBe(401);
          yield* Effect.promise(() => dispose());

          // An explicit false is the default.
          const off = HttpServer.make({
            ipRateLimit: false,
            services: services(),
            cookie: { secure: false },
            strict: false,
          });
          expect((yield* Effect.promise(() => off.handler(unknownPasswordSignIn()))).status).toBe(
            401,
          );
          yield* Effect.promise(() => off.dispose());
        }),
    );
  });

  it.effect("returns the handler for a synchronous build", () =>
    Effect.gen(function* () {
      const { handler, dispose } = HttpServer.make({
        ipRateLimit: false,
        services: makeFixture().services,
        cookie: { secure: false },
        strict: true,
      });
      expect((yield* Effect.promise(() => handler(unknownPasswordSignIn()))).status).toBe(401);
      yield* Effect.promise(() => dispose());
    }),
  );

  it("throws a synchronous build's own failure, and its startup errors", () => {
    const failure = new BootError({ reason: "no database" });
    const failing = Layer.effectDiscard(Effect.fail(failure)).pipe(
      Layer.provideMerge(makeFixture().services),
    );
    expect(
      thrownBy(() =>
        HttpServer.make({
          ipRateLimit: false,
          services: failing,
          cookie: { secure: false },
          strict: true,
        }),
      ),
    ).toBe(failure);

    expect(() =>
      HttpServer.make({
        services: makeFixture().services,
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
        strict: true,
      }),
    ).toThrow(RateLimiterConfigError);
  });

  it.effect("interrupts the build and releases what it acquired before it throws", () =>
    Effect.gen(function* () {
      let acquired = 0;
      let released = 0;
      let interrupted = false;
      const counted = Layer.effectDiscard(
        Effect.acquireRelease(
          Effect.sync(() => void acquired++),
          () => Effect.sync(() => void released++),
        ),
      );
      // Never completed: only interruption ends this step.
      const gate = Deferred.makeUnsafe<void>();
      const waiting = Layer.effectDiscard(
        Deferred.await(gate).pipe(
          Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true))),
        ),
      );
      const services = waiting.pipe(
        Layer.provideMerge(Layer.merge(makeFixture().services, counted)),
      );

      const error = thrownBy(() =>
        HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false }, strict: true }),
      );
      expect(error).toBeInstanceOf(ServicesBuildPendingError);
      expect(acquired).toBe(1);
      expect(interrupted).toBe(true);
      expect(released).toBe(1);

      // Nothing runs again once make has thrown.
      yield* Effect.promise(() => macrotasks(3));
      expect(acquired).toBe(1);
      expect(released).toBe(1);
    }),
  );

  it.effect("interrupts a merged layer that keeps yielding", () =>
    Effect.gen(function* () {
      let spins = 0;
      let interrupted = false;
      const spinning = Layer.effectDiscard(
        Effect.forever(
          Effect.andThen(
            Effect.yieldNow,
            Effect.sync(() => void spins++),
          ),
        ).pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
      );
      const services = Layer.merge(makeFixture().services, spinning);

      expect(
        thrownBy(() =>
          HttpServer.make({
            ipRateLimit: false,
            services,
            cookie: { secure: false },
            strict: true,
          }),
        ),
      ).toBeInstanceOf(ServicesBuildPendingError);
      expect(interrupted).toBe(true);
      const atThrow = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBe(atThrow);
    }),
  );

  it.effect("finishes an asynchronous finalizer after make throws", () =>
    Effect.gen(function* () {
      let released = false;
      const slowRelease = Layer.effectDiscard(
        Effect.acquireRelease(Effect.void, () =>
          promiseOrDie(() => Promise.resolve()).pipe(
            Effect.andThen(Effect.sync(() => void (released = true))),
          ),
        ),
      );
      const services = Layer.effectDiscard(promiseOrDie(() => Promise.resolve())).pipe(
        Layer.provideMerge(Layer.merge(makeFixture().services, slowRelease)),
      );

      expect(
        thrownBy(() =>
          HttpServer.make({
            ipRateLimit: false,
            services,
            cookie: { secure: false },
            strict: true,
          }),
        ),
      ).toBeInstanceOf(ServicesBuildPendingError);
      expect(released).toBe(false);
      yield* Effect.promise(() => macrotasks(3));
      expect(released).toBe(true);
    }),
  );

  it("interrupts the build before it releases what the build acquired", () => {
    const events: Array<string> = [];
    const gate = Deferred.makeUnsafe<void>();
    const waiting = Layer.effectDiscard(
      Deferred.await(gate).pipe(
        Effect.onInterrupt(() => Effect.sync(() => void events.push("interrupted"))),
      ),
    );

    expect(
      thrownBy(() =>
        HttpServer.make({
          ipRateLimit: false,
          services: recordedServices(events, waiting),
          cookie: { secure: false },
          strict: true,
        }),
      ),
    ).toBeInstanceOf(ServicesBuildPendingError);
    expect(events).toEqual(["acquired", "interrupted", "released"]);
  });

  it.effect(
    "runs the build's unwinding to the end before it throws when the build yields while it unwinds",
    () =>
      Effect.gen(function* () {
        const events: Array<string> = [];
        const gate = Deferred.makeUnsafe<void>();
        // The interrupted build yields before it records the interrupt, so its next
        // step is a task on the build's own dispatcher.
        const waiting = Layer.effectDiscard(
          Deferred.await(gate).pipe(
            Effect.onInterrupt(() =>
              Effect.yieldNow.pipe(
                Effect.andThen(Effect.yieldNow),
                Effect.andThen(Effect.sync(() => void events.push("interrupted"))),
              ),
            ),
          ),
        );

        expect(
          thrownBy(() =>
            HttpServer.make({
              ipRateLimit: false,
              services: recordedServices(events, waiting),
              cookie: { secure: false },
              strict: true,
            }),
          ),
        ).toBeInstanceOf(ServicesBuildPendingError);
        expect(events).toEqual(["acquired", "interrupted", "released"]);
        yield* Effect.promise(() => macrotasks(3));
        expect(events).toEqual(["acquired", "interrupted", "released"]);
      }),
  );

  it.effect(
    "releases after make throws when the build is in an uninterruptible acquire that awaits",
    () =>
      Effect.gen(function* () {
        const events: Array<string> = [];
        // acquireRelease's acquire is uninterruptible, so the interrupt waits for
        // its promise, and the whole release runs after make has thrown.
        const slowAcquire = Layer.effectDiscard(
          Effect.acquireRelease(
            promiseOrDie(() => Promise.resolve()).pipe(
              Effect.andThen(Effect.sync(() => void events.push("acquire 2"))),
            ),
            () => Effect.sync(() => void events.push("release 2")),
          ),
        );

        expect(
          thrownBy(() =>
            HttpServer.make({
              ipRateLimit: false,
              services: recordedServices(events, slowAcquire, ["acquire 1", "release 1"]),
              cookie: { secure: false },
              strict: true,
            }),
          ),
        ).toBeInstanceOf(ServicesBuildPendingError);
        expect(events).toEqual(["acquire 1"]);
        yield* Effect.promise(() => macrotasks(3));
        expect(events).toEqual(["acquire 1", "acquire 2", "release 2", "release 1"]);
      }),
  );

  it("logs the failure of a build whose finalizer is asynchronous, which the thrown error cannot carry", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    let released = false;
    // The step fails, and Effect runs its finalizer, which awaits, before the
    // build ends: the build has no exit when make has run it synchronously.
    const failing = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        promiseOrDie(() => Promise.resolve()).pipe(
          Effect.andThen(Effect.sync(() => void (released = true))),
        ),
      ).pipe(Effect.andThen(Effect.fail(new BootError({ reason: "no database" })))),
    ).pipe(Layer.provideMerge(makeFixture().services));

    expect(
      thrownBy(() =>
        HttpServer.make({
          ipRateLimit: false,
          services: failing,
          cookie: { secure: false },
          strict: true,
        }),
      ),
    ).toBeInstanceOf(ServicesBuildPendingError);
    expect(released).toBe(false);
    await macrotasks(3);
    expect(released).toBe(true);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*refused with ServicesBuildPendingError \(strict\) failed.*BootError/s,
      ),
    );
  });

  it("logs nothing for a build that ends by the interrupt alone", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const services = Layer.effectDiscard(promiseOrDie(() => Promise.resolve())).pipe(
      Layer.provideMerge(makeFixture().services),
    );
    expect(
      thrownBy(() =>
        HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false }, strict: true }),
      ),
    ).toBeInstanceOf(ServicesBuildPendingError);
    await macrotasks(3);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).not.toContainEqual(expect.stringMatching(/ServicesBuildPendingError/));
  });

  it("is the same class from the http subpath and from the root", () => {
    expect(HttpServer.ServicesBuildPendingError).toBe(ServicesBuildPendingError);
    expect(HttpSubpath.ServicesBuildPendingError).toBe(ServicesBuildPendingError);
    expect(Root.Errors.ServicesBuildPendingError).toBe(ServicesBuildPendingError);
  });

  it("is ignored by makeAsync, which waits for the build", async () => {
    await Arr.reduce(pending, Promise.resolve(), async (previous, [, services]) => {
      await previous;
      const { handler, dispose } = await HttpServer.makeAsync({
        ipRateLimit: false,
        services: services(),
        cookie: { secure: false },
        strict: true,
      });
      expect((await handler(unknownPasswordSignIn())).status).toBe(401);
      await dispose();
    });
  });
});
