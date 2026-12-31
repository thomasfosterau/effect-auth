/**
 * The in-memory auth server and request helpers the HTTP suites share.
 *
 * Never published (`tsconfig.json` excludes this file).
 */
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as HttpServer from "../http/HttpServer.ts";
import * as Password from "../password/Password.ts";
import type * as Types from "../Types.ts";
import {
  memoryUserUpdates,
  memoryMultiFactorStore,
  memoryOtpFailures,
  memoryRateLimitStore,
  memoryDeviceAuthorizationStore,
  memorySessionStore,
} from "./MemoryStores.ts";
import { testRootSecretLayer } from "./RootSecret.ts";
import { assert, expect } from "vite-plus/test";
import type { AuthServices } from "../http/HttpServer.ts";
import { SessionStore, type SessionAttributesUpdate, type SessionTouch } from "../SessionStore.ts";
import { UserStore } from "../UserStore.ts";
import { SessionService } from "../SessionService.ts";
import { type AuthLifecycleConfig, AuthLifecycleService } from "../AuthLifecycle.ts";
import {
  type EmailPasswordConfig,
  EmailPasswordService,
  EmailPasswordStore,
} from "../email/EmailPassword.ts";
import { PasswordHasher } from "../password/Password.ts";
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
import { composePlugins, Hooks } from "../Hooks.ts";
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
import { ClientIP } from "../ClientIP.ts";
import { EmailVerificationError } from "../Errors.ts";
import { IPRateLimitPlugin } from "../plugins/IPRateLimit.ts";
import { NormalizeEmailPlugin } from "../plugins/NormalizeEmail.ts";
import { RateLimiter, RateLimitStore, type RateLimitEntry } from "../RateLimit.ts";
import { inlineDeliveryScheduler } from "./Delivery.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { asSameOriginBrowser } from "./SameOriginBrowser.ts";

export const HOUR = 60 * 60 * 1000;

const SESSION_CONFIG: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: HOUR, idlePeriod: HOUR },
};

export const PW = "password-123-strong";

export const PW2 = "new-password-456";

// One shared (stateless) hasher; low scrypt cost keeps the suite fast while
// still exercising real hashing end to end.
const hasher = Password.pbkdf2Hasher({ iterations: 1000 });

export interface Fixture {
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
export const makeFixture = (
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
        Array.fromIterable(MutableHashMap.values(sessions)).filter(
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
        MutableHashMap.forEach(verifications, (verification, token) => {
          if (verification.userId === userId) MutableHashMap.remove(verifications, token);
        });
      }),
    getLatestByUserId: (userId) =>
      Effect.sync(() => {
        let latest = Option.none<EmailVerification>();
        MutableHashMap.forEach(verifications, (verification) => {
          if (
            verification.userId === userId &&
            !Option.exists(latest, (held) => held.createdAt >= verification.createdAt)
          ) {
            latest = Option.some(verification);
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
        return Array.findFirst(MutableHashMap.values(magicLinks), (link) => link.email === email);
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
        MutableHashMap.forEach(accountTokens, (rec, text) => {
          if (rec.userId === userId) MutableHashMap.remove(accountTokens, text);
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
    verificationRecords: () => Array.fromIterable(MutableHashMap.values(verifications)),
    userExists: (userId) => MutableHashMap.has(usersById, userId),
    clearPasswords: () => MutableHashMap.clear(passwordHashes),
    editSessions: (edit) =>
      MutableHashMap.forEach(sessions, (session, id) =>
        MutableHashMap.set(sessions, id, edit(session)),
      ),
  };
};

/** A `RateLimiter` over an in-memory store, for the limits that need one. */
export const memoryRateLimiterLayer = (): Layer.Layer<RateLimiter> =>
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
export type Handler = (request: Request) => Promise<Response>;

/** How {@link handlerFor} presents a request: as a same-origin page sends it, unless `false`. */
const presentedAs = (sameOriginBrowser?: boolean) =>
  sameOriginBrowser === false ? (handler: Handler) => handler : asSameOriginBrowser<[]>;

export const handlerFor = (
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
export const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** A JSON response body, parsed as the wire carried it. */
export const parseJson = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Json));

/** A JSON response body, decoded against the shape the test reads from it. */
export const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

/** A body's own fields, in the order the wire carried them. */
export const JsonFields = Schema.Record(Schema.String, Schema.Json);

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

export const SessionDocumentBody = Schema.Struct({
  data: WireResource,
  included: Schema.optional(Schema.Array(WireResource)),
});

export const CollectionBody = Schema.Struct({ data: Schema.Array(WireResource) });

/** A resource object flattened to the `{ id, ...attributes }` view the tests read. */
export const flatten = (resource: WireResource): Schema.Json => ({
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
export const sessionBody = async <S extends Schema.ConstraintDecoder<unknown>>(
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
export const collectionBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => {
  const document = Schema.decodeUnknownSync(CollectionBody)(await response.json());
  return Schema.decodeSync(schema)(document.data.map(flatten));
};

/** The first error object's `detail` and `status` of a JSON:API error document. */
export const ErrorDocumentBody = Schema.Struct({
  errors: Schema.Array(
    Schema.Struct({ status: Schema.String, detail: Schema.optional(Schema.String) }),
  ),
});

// The response bodies several tests read.
export const UserIdBody = Schema.Struct({ user: Schema.Struct({ id: Schema.String }) });

export const UserEmailBody = Schema.Struct({ user: Schema.Struct({ email: Schema.String }) });

export const UserEmailVerifiedBody = Schema.Struct({
  user: Schema.Struct({ email: Schema.String, emailVerified: Schema.Boolean }),
});

export const IdListBody = Schema.Array(Schema.Struct({ id: Schema.String }));

export const TotpEnrollmentBody = Schema.Struct({
  secret: Schema.String,
  backupCodes: Schema.Array(Schema.String),
});

export const jsonRequest = (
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

export const getRequest = (path: string, headers: Record<string, string> = {}) =>
  new Request(`http://test${path}`, { headers });

export const deleteRequest = (path: string, headers: Record<string, string> = {}) =>
  new Request(`http://test${path}`, { method: "DELETE", headers });

export const firstValue = <A>(values: ReadonlyArray<A>): A =>
  Option.match(Array.head(values), {
    onNone: () => assert.fail("expected at least one value"),
    onSome: (value) => value,
  });

export const sessionIdFromSetCookie = (response: Response): string => {
  const setCookie = response.headers.get("set-cookie") ?? "";
  const match = /conduit_session=([^;]+)/.exec(setCookie);
  if (match === null) return assert.fail(`no session cookie in: ${setCookie}`);
  const sessionId = match[1];
  if (sessionId === undefined) return assert.fail(`no session id in: ${setCookie}`);
  return sessionId;
};

export const asCookie = (sessionId: string) => ({ cookie: `conduit_session=${sessionId}` });

/** `GET` this for the session the request carries, with its user included. */
export const CURRENT_SESSION = "/sessions/current?include=user";

/** A JSON:API request document body. */
export const jsonApiRequest = (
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
export const writeRequest = (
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
export const deviceLookupRequest = (userCode: string, headers: Record<string, string> = {}) =>
  writeRequest(
    "POST",
    "/device-authorizations/lookups",
    { data: { type: "device-authorization-lookups", attributes: { userCode } } },
    headers,
  );

/** `POST /device-authorizations/decisions`: approve or deny a device's user code. */
export const deviceDecisionRequest = (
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
export const authRequest = (
  flow: AuthFlow,
  fields: { readonly [key: string]: Schema.Json } = {},
  headers: Record<string, string> = {},
): Request => {
  const { rememberMe, token, ...rest } = fields;
  const id = Predicate.isString(token) ? token : "";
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
export const metaBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> =>
  Schema.decodeUnknownSync(schema)(
    Schema.decodeUnknownSync(Schema.Struct({ meta: Schema.Unknown }))(await response.json()).meta,
  );

/** The `POST /users` (sign-up) document carrying `attributes`. */
export const signUpDocument = (attributes: Schema.Json) => ({
  data: { type: "users", attributes },
});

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
export const authBody = async <S extends Schema.ConstraintDecoder<unknown>>(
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
export const signUp = async (
  handler: Handler,
  email: string,
  password: string = PW,
): Promise<string> => {
  const res = await handler(authRequest("sign-up", { email, password }));
  expect(res.status).toBe(201);
  return sessionIdFromSetCookie(res);
};

/** Sign an existing user in and return their session id. */
export const signIn = async (
  handler: Handler,
  email: string,
  password: string = PW,
): Promise<string> => {
  const res = await handler(authRequest("password", { email, password }));
  expect(res.status).toBe(201);
  return sessionIdFromSetCookie(res);
};

export const totpFor = (secret: string) => Effect.runPromise(generateTotp(secret));

// The previous time step's code (within the default ±1 window). Confirming
// enrollment with it leaves the current step's code unused, so the replay
// guard doesn't reject the later challenge redemption.
export const previousTotpFor = (secret: string) =>
  Effect.runPromise(
    generateHotp(secret, Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000 / 30) - 1),
  );

/** Everything a caller can observe of a response. */
export const observe = async (response: Response) => ({
  status: response.status,
  headers: globalThis.Array.from(response.headers.entries()),
  body: await response.text(),
});

/** Run `step` over `items` one after another, as a limiter counts requests. */
export const inSequence = <A>(
  items: ReadonlyArray<A>,
  step: (item: A) => Promise<void>,
): Promise<void> =>
  Array.reduce(items, Promise.resolve(), async (previous, item) => {
    await previous;
    await step(item);
  });

/** A bodiless request from the visitor `ip`, behind Cloudflare. */
export const fromAddress = (method: string, path: string, ip: string, headers = {}): Request =>
  new Request(`http://test${path}`, {
    method,
    headers: { "cf-connecting-ip": ip, ...headers },
  });

/**
 * Every endpoint the default IP rules limit, with a concrete path and
 * the number of requests the default rule allows from one address.
 */
export const LIMITED_ENDPOINTS: ReadonlyArray<
  readonly [method: string, path: string, max: number]
> = [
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
  ["POST", "/device-bound-sessions", 300],
  ["POST", "/device-bound-sessions/refresh", 300],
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

/** The fixture's services with an in-memory `RateLimiter`. */
export const limitedServices = (): Layer.Layer<AuthServices> =>
  Layer.merge(makeFixture().services, memoryRateLimiterLayer());

/** A handler with the IP limit on and an in-memory `RateLimiter`, behind Cloudflare. */
export const ipLimitedHandler = (ipRateLimit?: HttpServer.HttpIPRateLimitConfig): Handler =>
  HttpServer.make({
    services: limitedServices(),
    cookie: { secure: false },
    trustedProxy: ClientIP.cloudflare,
    ...(ipRateLimit !== undefined && { ipRateLimit }),
  }).handler;

/** A hooks stack with `IPRateLimitPlugin` (one sign-in per hour per address). */
export const ipRateLimitHooks = (): Layer.Layer<Hooks> =>
  // NormalizeEmailPlugin runs after it, so the check sees through the stack.
  composePlugins([
    IPRateLimitPlugin({ signIn: { maxRequests: 1, window: HOUR } }),
    NormalizeEmailPlugin,
  ]).pipe(
    Layer.provide(Hooks.Default),
    Layer.provide(RateLimiter.layer()),
    Layer.provide(memoryRateLimitStoreLayer()),
  );
