/**
 * The `sessions` and `device-sessions` groups, and every way to sign in.
 *
 * @internal
 */
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi, type SignInDocument } from "../HttpApi.ts";
import { noReferrer, noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { AuthLifecycleService } from "../../AuthLifecycle.ts";
import { SessionService } from "../../SessionService.ts";
import type { SessionOrChallenge } from "../../email/EmailPassword.ts";
import { AnonymousService } from "../../Anonymous.ts";
import { UsernameService } from "../../Username.ts";
import { ClientCertificateSignInService } from "../../ClientCertificate.ts";
import { base64UrlDecode } from "../../multifactor/WebAuthn.ts";
import { fromHeaders } from "../../SessionResolution.ts";
import * as PlatformCrypto from "../../PlatformCrypto.ts";
import { sessionCacheGateAttributes, encodeSessionCacheCookie } from "../../SessionCookieCache.ts";
import * as Types from "../../Types.ts";
import type { DigitalCredentialError } from "../../digitalcredentials/DigitalCredentialError.ts";
import type { DigitalCredentialResponse } from "../../digitalcredentials/DigitalCredentialVerifier.ts";
import { resolveWalletSignIn } from "../DigitalCredentialsGroup.ts";
import { confirmFedCmLogin, renewFedCmLogin } from "../FedCmLogin.ts";
import { signInWithFedCm } from "../FedCmSignInsGroup.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import {
  badRequestFor,
  hookFailures,
  invalidCode,
  storeFailure,
  internalServerError,
} from "../Failures.ts";
import {
  resolveOptional,
  resolveEmailOtp,
  resolvePhoneOtp,
  resolveMagicLink,
  resolveGoogleOneTap,
  resolvePasskeySignIn,
} from "../OptionalServices.ts";
import {
  HttpCookieConfig,
  setResponseCookie,
  dataCookieName,
  dataCookieOptions,
  sessionIdFromRequest,
  type ResolvedCookieConfig,
  readOtpAttempt,
  readDeviceSessionIds,
  sessionCookieOptions,
  clearCookieOptions,
  multiCookieName,
} from "../CookieConfig.ts";
import {
  requireSession,
  resolveAnySession,
  sessionIds,
  requireRecentSignIn,
  sessionValidationFailure,
  reissueSessionCredentials,
} from "../RequestSession.ts";
import {
  sessionResource,
  CURRENT,
  loadUserResource,
  userResource,
  clientUser,
} from "../UserResources.ts";
import {
  clearSiteDataOnSignOut,
  clearSessionCookies,
  answerSignIn,
  type SignInOutcome,
  renewBrowserState,
} from "../SessionResponse.ts";

/** Resolve the username service, or fail with 404. */
const resolveUsername = resolveOptional(UsernameService, "Username sign-in is not enabled");

/** Resolve the anonymous service, or fail with 404. */
const resolveAnonymous = resolveOptional(AnonymousService, "Anonymous sign-in is not enabled");

/**
 * Layer implementing the `sessions` group: list, read and revoke the
 * signed-in user's sessions (see `sessionsGroup` in `HttpApi.ts`).
 */
export const sessionsGroupLayer = HttpApiBuilder.group(AuthApi, "sessions", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return (
      handlers
        .handle("list", ({ request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            const sessionManager = yield* SessionService;
            const sessions = yield* sessionManager
              .listSessions(resolved.user.id)
              .pipe(Effect.catch(internalServerError));

            return Handlers.collection(sessions.map(sessionResource));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("get", ({ params, query, request }) =>
          Effect.gen(function* () {
            // A device's machine session may read itself.
            const { resolved, cacheHit, token } = yield* resolveAnySession(request, cfg);
            yield* noStore;
            yield* confirmFedCmLogin(request, cfg, { session: resolved.session, token });
            const withUser = query.include?.includes("user") === true;
            if (params.id !== CURRENT && params.id !== resolved.session.id) {
              const sessionManager = yield* SessionService;
              const sessions = yield* sessionManager
                .listSessions(resolved.user.id)
                .pipe(Effect.catch(internalServerError));
              const session = sessions.find((candidate) => candidate.id === params.id);
              if (session === undefined) {
                return yield* new S.NotFound({ message: "Session not found" });
              }
              return withUser
                ? Handlers.data(sessionResource(session), {
                    included: [yield* loadUserResource(resolved.user)],
                  })
                : Handlers.data(sessionResource(session));
            }
            // On a store validation (cache miss) refresh the signed cache cookie
            // so subsequent reads within `maxAge` skip the store.
            if (Option.isSome(cfg.cache) && !cacheHit) {
              const cache = cfg.cache.value;
              const value = yield* encodeSessionCacheCookie(
                resolved,
                cache,
                yield* Clock.currentTimeMillis,
                resolved.session.id,
                yield* sessionCacheGateAttributes,
              ).pipe(PlatformCrypto.provide, Effect.orDie);
              // A user holding a server-only attribute is never snapshotted.
              if (Option.isSome(value)) {
                yield* setResponseCookie(
                  dataCookieName(cfg),
                  value.value,
                  dataCookieOptions(cfg, cache),
                );
              }
            }
            // A cache-served answer deliberately skips the store round-trip, so
            // the derived email fields are omitted there.
            const user = cacheHit
              ? userResource(yield* clientUser(resolved.user))
              : yield* loadUserResource(resolved.user);

            return withUser
              ? Handlers.data(sessionResource(resolved.session), { included: [user] })
              : Handlers.data(sessionResource(resolved.session));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("delete", ({ params, request }) =>
          Effect.gen(function* () {
            const sessionManager = yield* SessionService;
            const presented = sessionIdFromRequest(request, cfg);
            const signsOut =
              params.id === CURRENT ||
              (Option.isSome(presented) &&
                Array.contains(yield* sessionIds(presented.value), params.id));
            if (signsOut) {
              // Signing out answers 204 whether or not the session was still
              // valid: the cookies are cleared either way.
              if (Option.isSome(presented)) {
                yield* Effect.ignore(sessionManager.invalidateSession(presented.value));
              }
              yield* clearSiteDataOnSignOut(cfg);
              return yield* clearSessionCookies(request, cfg, Option.getOrUndefined(presented));
            }
            const resolved = yield* requireSession(request, cfg);
            // Signing another session out is itself a high-privilege change:
            // a stolen cookie must not be able to evict the owner.
            yield* requireRecentSignIn(
              resolved.session,
              "Confirm it's you to sign out another session",
            );
            const revoked = yield* sessionManager
              .revokeSessionById(resolved.user.id, params.id)
              .pipe(Effect.catch(internalServerError));
            // A foreign or unknown id gets the same answer (anti-enumeration).
            if (!revoked) return yield* new S.NotFound({ message: "Session not found" });
            return yield* Effect.void;
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("deleteOthers", ({ request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            yield* requireRecentSignIn(
              resolved.session,
              "Confirm it's you to sign out your other sessions",
            );
            const sessionManager = yield* SessionService;
            yield* sessionManager
              .revokeOtherSessions(resolved.user.id, resolved.session.id)
              .pipe(Effect.catch(internalServerError));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        // Sign in: `201` with the session, or `202` when it awaits a second
        // factor or a verified address.
        .handle("create", ({ payload }) =>
          signInWith(payload.data.attributes, cfg).pipe(
            Effect.flatMap((outcome) => answerSignIn(outcome, cfg)),
            JsonApiErrors.mapHttpErrors,
          ),
        )
    );
  }),
);

/** Sign in with an email address and password. */
const signInWithPassword = (
  credential: {
    readonly email: string;
    readonly password: string;
    readonly captchaToken?: string;
  },
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const lifecycle = yield* AuthLifecycleService;
    const result = yield* lifecycle
      .signIn({
        email: credential.email,
        password: credential.password,
        ...(credential.captchaToken !== undefined && { captchaToken: credential.captchaToken }),
        ...(rememberMe !== undefined && { rememberMe }),
      })
      .pipe(
        Effect.catchTags({
          InvalidCredentialsError: (error) =>
            Effect.fail(new S.Unauthorized({ message: error.message, code: error.code })),
          InvalidInputError: badRequestFor,
          AuthError: (error) => internalServerError(error),
          HashingError: (error) => internalServerError(error),
          EmailVerificationError: (error) => internalServerError(error),
          ...hookFailures,
        }),
      );

    return { ...result, method: "email-password" } satisfies SignInOutcome;
  });

/** Sign in with a username and password. */
const signInWithUsername = (
  credential: {
    readonly username: string;
    readonly password: string;
    readonly captchaToken?: string;
  },
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const username = yield* resolveUsername;
    const result = yield* username.service
      .signIn(
        definedKeys({
          username: credential.username,
          password: credential.password,
          captchaToken: credential.captchaToken,
          ...(rememberMe !== undefined && { rememberMe }),
        }),
      )
      .pipe(
        Effect.catchTags({
          UsernameError: (error) => Effect.fail(new S.Unauthorized({ message: error.message })),
          InvalidCredentialsError: (error) =>
            Effect.fail(new S.Unauthorized({ message: error.message })),
          EmailNotVerifiedError: (error) =>
            Effect.fail(new S.Unauthorized({ message: error.message })),
          HashingError: (error) => internalServerError(error),
          AuthError: (error) => internalServerError(error),
          ...hookFailures,
        }),
      );

    return {
      ...result,
      needsEmailVerification: false,
      method: "username",
    } satisfies SignInOutcome;
  });

/** The outcome of a passwordless sign-in, which never awaits a verification. */
const passwordless =
  (method: string) =>
  (result: { readonly user: Types.User } & SessionOrChallenge): SignInOutcome => ({
    ...result,
    needsEmailVerification: false,
    method,
  });

/** Sign in with a one-time code sent by email, beside its attempt id when bound. */
const signInWithEmailOtp =
  (cfg: ResolvedCookieConfig) => (credential: { readonly email: string; readonly otp: string }) =>
    Effect.flatMap(
      Effect.zip(resolveEmailOtp, HttpServerRequest.HttpServerRequest),
      ([{ service }, request]) =>
        service
          .signIn(credential.email, credential.otp, readOtpAttempt(request, cfg, "email"))
          .pipe(
            Effect.catchTags({
              EmailOtpError: invalidCode,
              InvalidInputError: badRequestFor,
              AuthError: internalServerError,
              ...hookFailures,
            }),
            Effect.map(passwordless("email-otp")),
          ),
    );

/** Sign in with a one-time code sent by SMS, beside its attempt id when bound. */
const signInWithPhoneOtp =
  (cfg: ResolvedCookieConfig) =>
  (credential: { readonly phoneNumber: string; readonly otp: string }) =>
    Effect.flatMap(
      Effect.zip(resolvePhoneOtp, HttpServerRequest.HttpServerRequest),
      ([{ service }, request]) =>
        service
          .signIn(credential.phoneNumber, credential.otp, readOtpAttempt(request, cfg, "phone"))
          .pipe(
            Effect.catchTags({
              PhoneOtpError: invalidCode,
              InvalidInputError: badRequestFor,
              AuthError: internalServerError,
              ...hookFailures,
            }),
            Effect.map(passwordless("phone-otp")),
          ),
    );

/** Sign in with the token from a magic-link email. */
const signInWithMagicLink = (credential: { readonly token: string }) =>
  Effect.flatMap(Effect.andThen(noReferrer, resolveMagicLink), ({ service }) =>
    service.verify(credential.token).pipe(
      Effect.catchTags({
        MagicLinkError: invalidCode,
        AuthError: internalServerError,
        ...hookFailures,
      }),
      Effect.map(passwordless("magic-link")),
    ),
  );

/** Sign in as a new guest user. */
const signInAnonymously = Effect.fn("signInAnonymously")(function* () {
  const anonymous = yield* resolveAnonymous;
  const result = yield* anonymous.service.signInAnonymous().pipe(
    Effect.catchTags({
      AuthError: (error) => internalServerError(error),
      ...hookFailures,
    }),
  );

  return { ...result, needsEmailVerification: false, method: "anonymous" } satisfies SignInOutcome;
});

/** Sign in with a Google One Tap id token. */
const signInWithGoogleOneTap = (credential: { readonly idToken: string; readonly nonce: string }) =>
  Effect.gen(function* () {
    const oneTap = yield* resolveGoogleOneTap;
    const result = yield* oneTap.service.signIn(credential.idToken, credential.nonce).pipe(
      Effect.catchTags({
        GoogleOneTapError: (error) =>
          Effect.fail(new S.Unauthorized({ message: error.message, code: error.code })),
        AuthError: (error) => internalServerError(error),
        ...hookFailures,
      }),
    );

    return { ...result, needsEmailVerification: false, method: "google" } satisfies SignInOutcome;
  });

/** A passkey assertion that does not verify, whatever the reason: `401`. */
const passkeyRefused = () => Effect.fail(new S.Unauthorized({ message: "Passkey sign-in failed" }));

/**
 * An assertion by a passkey no account holds, over a live challenge: the same
 * `401` with the code `PASSKEY_UNKNOWN`, so the browser can tell its password
 * manager to stop offering it.
 */
const passkeyUnknown = () =>
  Effect.fail(new S.Unauthorized({ message: "Passkey sign-in failed", code: "PASSKEY_UNKNOWN" }));

/** Sign in with a passkey assertion for a `passkey-sign-ins` challenge. */
const signInWithPasskey = (credential: {
  readonly challenge: string;
  readonly id: string;
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
  readonly signature: string;
}) =>
  Effect.flatMap(resolvePasskeySignIn, ({ service }) =>
    service
      .signIn(base64UrlDecode(credential.challenge), {
        credentialId: base64UrlDecode(credential.id),
        authenticatorData: base64UrlDecode(credential.authenticatorData),
        clientDataJSON: base64UrlDecode(credential.clientDataJSON),
        signature: base64UrlDecode(credential.signature),
      })
      .pipe(
        Effect.catchTags({
          WebAuthnVerificationError: passkeyRefused,
          CredentialNotFoundError: passkeyUnknown,
          ChallengeNotFoundError: passkeyRefused,
          ChallengeExpiredError: passkeyRefused,
          AuthError: internalServerError,
          ...hookFailures,
        }),
        Effect.map(passwordless("passkey")),
      ),
  );

/** Resolve the smartcard sign-in service, or fail with 404. */
const resolveClientCertificate = resolveOptional(
  ClientCertificateSignInService,
  "Smartcard sign-in is not enabled",
);

/** A certificate that does not sign anyone in, whatever the reason: `401`. */
const certificateRefused = () =>
  Effect.fail(new S.Unauthorized({ message: "Smartcard sign-in failed" }));

/** Sign in with the smartcard certificate the proxy forwarded with the request. */
const signInWithClientCertificate = () =>
  Effect.gen(function* () {
    const { service } = yield* resolveClientCertificate;
    const request = yield* HttpServerRequest.HttpServerRequest;
    return yield* service.signIn(fromHeaders(request.headers)).pipe(
      Effect.catchTags({
        ClientCertificateError: certificateRefused,
        AuthError: internalServerError,
        ...hookFailures,
      }),
      Effect.map(passwordless("client-certificate")),
    );
  });

/** A wallet presentation that does not sign anyone in, whatever the reason: `401`, the reason logged. */
const walletRefused = ({ message, reason }: DigitalCredentialError) =>
  Effect.andThen(
    Effect.logWarning(`[effect-auth] wallet sign-in refused (${reason}): ${message}`),
    Effect.fail(new S.Unauthorized({ message: "Wallet sign-in failed" })),
  );

/** Sign in with a wallet's answer to a `digital-credential-requests`. */
const signInWithWallet = (credential: {
  readonly state: string;
  readonly response: DigitalCredentialResponse;
}) =>
  Effect.flatMap(resolveWalletSignIn, (wallets) =>
    wallets.signIn(credential.state, credential.response).pipe(
      Effect.catchTags({
        DigitalCredentialError: walletRefused,
        AuthError: internalServerError,
        ...hookFailures,
      }),
      Effect.map(passwordless("digital-credential")),
    ),
  );

/** Sign in with the credential a `POST /sessions` carries. */
const signInWith = (
  { credential, rememberMe }: typeof SignInDocument.Type.data.attributes,
  cfg: ResolvedCookieConfig,
) =>
  Match.value(credential).pipe(
    Match.discriminatorsExhaustive("method")({
      password: (password) => signInWithPassword(definedKeys(password), rememberMe),
      username: (username) => signInWithUsername(definedKeys(username), rememberMe),
      "email-otp": signInWithEmailOtp(cfg),
      "phone-otp": signInWithPhoneOtp(cfg),
      "magic-link": signInWithMagicLink,
      anonymous: () => signInAnonymously(),
      "google-one-tap": signInWithGoogleOneTap,
      passkey: signInWithPasskey,
      fedcm: (fedCm) => Effect.map(signInWithFedCm(fedCm), passwordless("fedcm")),
      "client-certificate": signInWithClientCertificate,
      "digital-credential": signInWithWallet,
    }),
  );

/** The device's session token whose hash is the listed device-session `id`. */
const deviceTokenFor = (
  tokens: ReadonlyArray<string>,
  id: string,
): Effect.Effect<Option.Option<string>> =>
  Effect.map(Effect.forEach(tokens, sessionIds, { concurrency: "unbounded" }), (digests) =>
    Array.findFirst(tokens, (_, index) => Array.contains(digests[index] ?? [], id)),
  );

/**
 * Layer implementing the `device-sessions` group: the accounts signed in on
 * this device (see `deviceSessionsGroup` in `HttpApi.ts`). The device's
 * cookies hold the session tokens; the wire carries only their hashes.
 */
export const deviceSessionsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "device-sessions",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      /**
       * The session tokens this device holds (its device list, then the active
       * session when the list lacks it), and the active one; `404` when
       * multi-session is off.
       */
      const deviceTokens = (request: HttpServerRequest.HttpServerRequest) =>
        Effect.gen(function* () {
          if (Option.isNone(cfg.multiSession)) {
            return yield* new S.NotFound({ message: "Multi-session is not enabled" });
          }
          // The device's own sessions, validated here rather than in `resolveSession`.
          yield* noStore;

          const active = sessionIdFromRequest(request, cfg);
          const listed = readDeviceSessionIds(request, cfg);
          const tokens = Array.dedupe(Option.isNone(active) ? listed : [...listed, active.value]);
          return { active, tokens };
        });

      return handlers
        .handle("list", ({ request }) =>
          Effect.gen(function* () {
            const { active, tokens } = yield* deviceTokens(request);
            const activeIds = Option.isNone(active) ? [] : yield* sessionIds(active.value);
            const sessionManager = yield* SessionService;
            const validated = Array.getSomes(
              yield* Effect.forEach(
                tokens,
                // A token that no longer validates is left out; a store fault
                // is a 500, not a shorter list.
                (token) =>
                  sessionManager.validateSession(token).pipe(
                    Effect.map((result) => ({ token, validated: result })),
                    Effect.asSome,
                    Effect.catch(sessionValidationFailure),
                    Effect.catchTags({
                      Unauthorized: () => Effect.succeedNone,
                      AuthError: internalServerError,
                    }),
                  ),
                { concurrency: 1 },
              ),
            );
            const reissues = Array.flatMap(validated, ({ token, validated: { reissued } }) =>
              reissued === undefined ? [] : [{ presented: token, issued: reissued }],
            );
            if (Array.isArrayNonEmpty(reissues)) yield* reissueSessionCredentials(cfg, reissues);
            const valid = validated.map(({ validated: { session, user } }) => ({ session, user }));
            const users = yield* Effect.forEach(
              Array.dedupeWith(
                valid.map(({ user }) => user),
                (left, right) => left.id === right.id,
              ),
              loadUserResource,
              { concurrency: 1 },
            );

            return Handlers.collection(
              valid.map(({ session }) =>
                R.DeviceSession.make({
                  id: session.id,
                  attributes: {
                    active: Array.contains(activeIds, session.id),
                    expiresAt: session.expiresAt,
                    createdAt: session.createdAt,
                    lastActivityAt: session.lastActivityAt,
                    attributes: session.attributes,
                  },
                  relationships: { user: { data: R.User.ref(session.userId) } },
                }),
              ),
              { included: users },
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("setActive", ({ payload, request }) =>
          Effect.gen(function* () {
            const { tokens } = yield* deviceTokens(request);
            const target = payload.data;
            if (target === null) {
              return yield* new S.BadRequest({
                message:
                  "Name the device session to switch to; sign out with DELETE /sessions/current",
              });
            }
            const token = yield* deviceTokenFor(tokens, target.id);
            if (Option.isNone(token)) {
              return yield* new S.BadRequest({ message: "Session is not on this device" });
            }
            const sessionManager = yield* SessionService;
            const resolved = yield* sessionManager.validateSession(token.value).pipe(
              Effect.catch(sessionValidationFailure),
              Effect.catchTags({
                Unauthorized: () =>
                  Effect.fail(new S.BadRequest({ message: "Invalid or expired session" })),
                AuthError: internalServerError,
              }),
            );
            // A credential reissued as it was read is the one to switch to.
            const active = resolved.reissued ?? { session: resolved.session, token: token.value };
            if (resolved.reissued !== undefined) {
              yield* reissueSessionCredentials(cfg, [
                { presented: token.value, issued: resolved.reissued },
              ]);
            }
            yield* setResponseCookie(
              cfg.name,
              active.token,
              sessionCookieOptions(cfg, active.session.expiresAt),
            );
            yield* renewBrowserState(cfg);
            yield* renewFedCmLogin(cfg, Option.some({ ...active, persistent: true }));
            // The cached session data describes the previous account.
            return yield* Option.isNone(cfg.cache)
              ? Effect.void
              : setResponseCookie(dataCookieName(cfg), "", clearCookieOptions(cfg));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("delete", ({ params, request }) =>
          Effect.gen(function* () {
            const { active, tokens } = yield* deviceTokens(request);
            const token = yield* deviceTokenFor(tokens, params.id);
            if (Option.isNone(token)) {
              return yield* new S.NotFound({ message: "Session is not on this device" });
            }
            const sessionManager = yield* SessionService;
            yield* storeFailure(sessionManager.invalidateSession(token.value));
            if (Option.contains(active, token.value)) {
              // Signing out the active account clears the session cookies and
              // drops it from the device list.
              return yield* clearSessionCookies(request, cfg, token.value);
            }
            return yield* setResponseCookie(
              multiCookieName(cfg),
              readDeviceSessionIds(request, cfg)
                .filter((id) => id !== token.value)
                .join("."),
              sessionCookieOptions(cfg, DateTime.add(yield* DateTime.now, { days: 30 })),
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);
