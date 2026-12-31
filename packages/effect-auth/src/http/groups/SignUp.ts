/**
 * The groups that create an account or prove an address or second factor.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import type { AuthError, UserNotFoundError } from "../../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi, type SecondFactorVerificationDocument } from "../HttpApi.ts";
import { isRecipientSendCapped } from "../../RecipientSendLimit.ts";
import { noReferrer, noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { AuthLifecycleService } from "../../AuthLifecycle.ts";
import { EmailPasswordService } from "../../email/EmailPassword.ts";
import { IdentifierStore, lookupIdentifier } from "../../Identifier.ts";
import { EmailVerificationService } from "../../email/EmailVerification.ts";
import { PasswordResetService } from "../../password/PasswordReset.ts";
import { onlyAttributes, UserService } from "../../User.ts";
import * as Types from "../../Types.ts";
import { EmailPolicy, parseEmail } from "../../Normalize.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import {
  forbiddenFor,
  badRequestFor,
  passwordPolicyFailure,
  hookFailures,
  secondFactorRejected,
  resendTooSoon,
  internalServerError,
} from "../Failures.ts";
import { HttpCookieConfig, setOtpAttemptCookie } from "../CookieConfig.ts";
import { SignUpAttributes } from "../ServerSettings.ts";
import { requireSession, refuseWhileImpersonating, actingAs } from "../RequestSession.ts";
import { answerSignIn, type SignInOutcome, issueSession, signedIn } from "../SessionResponse.ts";
import { loadUserResource, userResource, clientUser } from "../UserResources.ts";
import {
  resolveMultiFactor,
  resolveEmailOtp,
  resolvePhoneOtp,
  resolveMagicLink,
  resolveGoogleOneTap,
} from "../OptionalServices.ts";

/**
 * The most the attributes a sign-up keeps (after the
 * {@link AuthWebHandlerOptions.signUpAttributes} allow-list) may take, as JSON
 * text in UTF-8: 4096 bytes. A sign-up whose kept attributes are larger
 * is refused with `400`; keys the allow-list drops never count.
 *
 * @since 0.1.0
 * @category constants
 */
export const SIGN_UP_ATTRIBUTES_MAX_BYTES = 4096;

const encodeJsonText = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const utf8 = new TextEncoder();

/**
 * The sign-up input for a `POST /users` payload: of its `attributes`, only the
 * keys `allowed` names, and those within {@link SIGN_UP_ATTRIBUTES_MAX_BYTES}.
 * Any other key is dropped without an error, so the answer does not
 * tell a caller which keys the server guards. The services strip the
 * server-only, ban and SCIM keys again, whatever `allowed` names.
 */
const signUpInput = (payload: S.SignUpPayload, allowed: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const attributes = Option.flatMap(Option.fromUndefinedOr(payload.attributes), (given) =>
      onlyAttributes(given, allowed),
    );
    if (
      Option.isSome(attributes) &&
      utf8.encode(encodeJsonText(attributes.value)).length > SIGN_UP_ATTRIBUTES_MAX_BYTES
    ) {
      return yield* new S.BadRequest({
        message: `Sign-up attributes must be at most ${SIGN_UP_ATTRIBUTES_MAX_BYTES} bytes as JSON`,
        code: "INVALID_INPUT",
      });
    }

    return {
      email: payload.email,
      password: payload.password,
      ...(payload.name !== undefined && { name: payload.name }),
      ...(Option.isSome(attributes) && { attributes: attributes.value }),
      ...(payload.captchaToken !== undefined && { captchaToken: payload.captchaToken }),
    };
  });

/**
 * Answer a lookup of the signed-in caller's own account: a user that has gone
 * since the session was resolved is `401`, a store failure a generic `500`.
 */
const asCaller = <A, R>(
  self: Effect.Effect<A, UserNotFoundError | AuthError, R>,
): Effect.Effect<A, S.Unauthorized | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    UserNotFoundError: () => Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
    AuthError: (error) => internalServerError(error),
  });

/** The id that names the signed-in user. */
const ME = "me";

/**
 * Layer implementing the `users` group: the signed-in user's own profile
 * (see `usersGroup` in `HttpApi.ts`).
 */
export const usersGroupLayer = HttpApiBuilder.group(AuthApi, "users", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;
    const allowedSignUpAttributes = yield* SignUpAttributes;

    return (
      handlers
        .handle("changePassword", ({ payload, request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            yield* refuseWhileImpersonating(resolved.session);
            const { currentPassword, newPassword, revokeOtherSessions } = payload.data.attributes;
            const emailPassword = yield* EmailPasswordService;
            yield* emailPassword
              .changePassword({
                userId: resolved.user.id,
                ...(currentPassword !== undefined && { currentPassword }),
                newPassword,
                ...(revokeOtherSessions !== undefined && { revokeOtherSessions }),
                currentSessionId: resolved.session.id,
                session: resolved.session,
              })
              .pipe(
                actingAs(resolved.session),
                Effect.catchTags({
                  InvalidCredentialsError: (error) =>
                    Effect.fail(new S.BadRequest({ message: error.message, code: error.code })),
                  ReauthenticationRequiredError: (error) =>
                    Effect.fail(new S.Forbidden({ message: error.message, code: error.code })),
                  AuthError: (error) => internalServerError(error),
                  HashingError: (error) => internalServerError(error),
                  PasswordPolicyError: passwordPolicyFailure,
                  ...hookFailures,
                  ImpersonationForbiddenError: forbiddenFor,
                }),
              );
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        // Sign up: `201` with the new session, or `202` when none was issued
        // (always, under `antiEnumeration`, so a held address answers alike).
        .handle("create", ({ payload }) =>
          signUpWith(payload.data.attributes, allowedSignUpAttributes).pipe(
            Effect.flatMap((outcome) => answerSignIn(outcome, cfg)),
            JsonApiErrors.mapHttpErrors,
          ),
        )
        .handle("update", ({ params, payload, request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            // `me` or the caller's own id; any other user is not the caller's to
            // edit, and gets the answer an unknown id would.
            if (params.id !== ME && params.id !== resolved.user.id) {
              return yield* new S.NotFound({ message: "User not found" });
            }
            const attributes = payload.data.attributes ?? {};
            const userService = yield* UserService;
            const updated = yield* userService
              .updateUser(resolved.user.id, {
                ...(attributes.name !== undefined && { name: attributes.name }),
                ...(attributes.image !== undefined && { image: attributes.image }),
              })
              .pipe(asCaller);

            return Handlers.data(yield* loadUserResource(updated));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
    );
  }),
);

/** Redeem a second-factor challenge with a TOTP or backup code. */
const verifySecondFactor = (
  token: string,
  attributes: typeof SecondFactorVerificationDocument.Type.data.attributes,
) =>
  Effect.gen(function* () {
    const multiFactor = yield* resolveMultiFactor;
    const result =
      attributes.method === "totp"
        ? yield* multiFactor.service.verifyTotp(token, attributes.code).pipe(
            Effect.catchTags({
              MultiFactorError: secondFactorRejected,
              HashingError: (error) => internalServerError(error),
              AuthError: (error) => internalServerError(error),
              ...hookFailures,
            }),
          )
        : yield* multiFactor.service.verifyBackupCode(token, attributes.code).pipe(
            Effect.catchTags({
              MultiFactorError: secondFactorRejected,
              AuthError: (error) => internalServerError(error),
              ...hookFailures,
            }),
          );
    const userService = yield* UserService;
    const user = yield* userService.getUser(result.userId).pipe(Effect.catch(internalServerError));

    return {
      user,
      session: result.session,
      token: result.token,
      needsEmailVerification: false,
      method: "multi-factor",
    } satisfies SignInOutcome & Types.IssuedSession;
  });

/**
 * The user a sign-up answers with, taking `email` from the address the sign-up
 * was made with (unverified, as every address is at sign-up) rather than from
 * the identifier store. For an address held unverified by another user (see
 * `AuthLifecycleResult.identifier`) the user is a stand-in no identifier names,
 * so a store lookup would leave its `email` fields out and give the address
 * away; this builds every answer the same way.
 */
const signUpUserResource = (user: Types.User, email: string): R.User => {
  const resource = userResource(user);
  return R.User.make({
    id: resource.id,
    attributes: { ...resource.attributes, email, emailVerified: false },
  });
};

/** Sign up with an email address and password. */
const signUpWith = (payload: S.SignUpPayload, allowedAttributes: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const lifecycle = yield* AuthLifecycleService;
    const input = yield* signUpInput(payload, allowedAttributes);
    const result = yield* lifecycle.signUp(input).pipe(
      Effect.catchTags({
        AuthError: (error) => internalServerError(error),
        EmailInUseError: (error) =>
          Effect.fail(new S.Conflict({ message: error.message, code: error.code })),
        EmailNotVerifiedError: (error) => Effect.fail(new S.BadRequest({ message: error.message })),
        HashingError: (error) => internalServerError(error),
        EmailVerificationError: (error) => internalServerError(error),
        PasswordPolicyError: passwordPolicyFailure,
        SignUpDisabledError: forbiddenFor,
        InvalidInputError: badRequestFor,
        ...hookFailures,
      }),
    );

    return {
      ...result,
      method: "email-password",
      ...(result.identifier?.type === "email" && {
        userResource: signUpUserResource(yield* clientUser(result.user), result.identifier.value),
      }),
    } satisfies SignInOutcome;
  });

/**
 * Layer implementing `POST /sessions` (sign-in) and the
 * `second-factor-challenges` group.
 */
export const secondFactorChallengesGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "second-factor-challenges",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers.handle("verify", ({ payload }) =>
        verifySecondFactor(
          payload.data.relationships.challenge.data.id,
          payload.data.attributes,
        ).pipe(
          Effect.flatMap((outcome) =>
            Effect.flatMap(issueSession(outcome, cfg, outcome.method, undefined), () =>
              signedIn(outcome),
            ),
          ),
          JsonApiErrors.mapHttpErrors,
        ),
      );
    }),
);

/**
 * Layer implementing the `otp-challenges` group: send a code or a magic link.
 * A code bound to its requester (`requesterBinding`) answers its attempt id in
 * an `HttpOnly` cookie (`<name>_otp_email`, `<name>_otp_phone`), which
 * `POST /sessions` and `POST /reauthentications` read back. Pass the same
 * `config` as `sessionsGroupLayer`'s, so both name the same cookie.
 */
export const otpChallengesGroupLayer = HttpApiBuilder.group(AuthApi, "otp-challenges", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers.handle("create", ({ payload }) =>
      Effect.gen(function* () {
        // Anti-enumeration: each service succeeds silently for an unknown
        // address or number; only a malformed one (400) and store and delivery
        // failures (500) surface.
        const challenge = payload.data.attributes;
        // The send gate (`beforeSendCode`, the captcha).
        const options = definedKeys({ captchaToken: challenge.captchaToken });
        return yield* Match.value(challenge).pipe(
          Match.discriminatorsExhaustive("channel")({
            email: ({ email, purpose }) =>
              Effect.flatMap(resolveEmailOtp, ({ service }) =>
                service.send(email, purpose, options).pipe(
                  Effect.flatMap(({ attemptId }) => setOtpAttemptCookie(cfg, "email", attemptId)),
                  Effect.catchTags({
                    AuthError: (error) => internalServerError(error),
                    EmailOtpError: (error) => internalServerError(error),
                    InvalidInputError: badRequestFor,
                    ResendTooSoonError: resendTooSoon,
                    ...hookFailures,
                  }),
                ),
              ),
            phone: ({ phoneNumber, purpose }) =>
              Effect.flatMap(resolvePhoneOtp, ({ service }) =>
                service.send(phoneNumber, purpose, options).pipe(
                  Effect.flatMap(({ attemptId }) => setOtpAttemptCookie(cfg, "phone", attemptId)),
                  Effect.catchTags({
                    PhoneOtpError: (error) => internalServerError(error),
                    InvalidInputError: badRequestFor,
                    AuthError: (error) => internalServerError(error),
                    ResendTooSoonError: resendTooSoon,
                    ...hookFailures,
                  }),
                ),
              ),
            "magic-link": ({ email }) =>
              Effect.flatMap(resolveMagicLink, ({ service }) =>
                service.send(email, options).pipe(
                  Effect.catchTags({
                    AuthError: (error) => internalServerError(error),
                    MagicLinkError: (error) => internalServerError(error),
                    InvalidInputError: badRequestFor,
                    ResendTooSoonError: resendTooSoon,
                    ...hookFailures,
                  }),
                ),
              ),
          }),
        );
      }).pipe(Effect.asVoid, JsonApiErrors.mapHttpErrors),
    );
  }),
);

/** Layer implementing the `email-verifications` group. */
export const emailVerificationsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "email-verifications",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers
        .handle("create", ({ payload }) =>
          Effect.gen(function* () {
            const identifiers = yield* IdentifierStore;
            const verification = yield* EmailVerificationService;
            const email = yield* parseEmail(payload.data.attributes.email, yield* EmailPolicy).pipe(
              Effect.catchTag("InvalidInputError", badRequestFor),
            );
            const identifier = yield* lookupIdentifier(identifiers, "email", email).pipe(
              Effect.catch(internalServerError),
            );
            // Anti-enumeration: the same answer whether or not the address has
            // an account, or is already verified, or is inside its resend
            // cooldown or past its send cap: a 429 there alone
            // would name an unverified account. The send goes off the response
            // path, so neither the mail round trip nor a vendor failure tells an
            // unverified account apart either.
            if (Option.isSome(identifier) && !identifier.value.verified) {
              yield* verification
                .resendVerification(identifier.value.userId, identifier.value.value, {
                  offResponsePath: true,
                })
                .pipe(
                  Effect.catchIf(isRecipientSendCapped, () => Effect.void),
                  Effect.catchTags({
                    ResendTooSoonError: () => Effect.void,
                    AuthError: (error) => internalServerError(error),
                    EmailVerificationError: (error) => internalServerError(error),
                    ...hookFailures,
                  }),
                );
            }
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("redeem", ({ payload, request }) =>
          Effect.gen(function* () {
            yield* noReferrer;
            const lifecycle = yield* AuthLifecycleService;
            const redemption = payload.data.attributes;
            const result = yield* (
              "token" in redemption
                ? lifecycle.verifyEmail({ token: redemption.token })
                : Effect.gen(function* () {
                    // A code entered in a session verifies only that user's
                    // address; without one (or with one no longer valid) it is
                    // bound to the address alone.
                    const requester = yield* requireSession(request, cfg).pipe(
                      Effect.asSome,
                      Effect.catchTag("Unauthorized", () => Effect.succeedNone),
                    );
                    return yield* lifecycle.verifyEmailCode({
                      email: redemption.email,
                      code: redemption.code,
                      ...Option.match(requester, {
                        onNone: () => ({}),
                        onSome: ({ user }) => ({ requesterId: user.id }),
                      }),
                    });
                  })
            ).pipe(
              Effect.catchTags({
                EmailVerificationError: (error) =>
                  Effect.fail(new S.BadRequest({ message: error.message })),
                UserNotFoundError: (error) =>
                  Effect.fail(new S.BadRequest({ message: error.message })),
                AuthError: (error) => internalServerError(error),
                ...hookFailures,
              }),
            );
            // `201` with the session when verification signs the user in, `202`
            // with the challenge when the second-factor gate stops it.
            if (result.session === undefined && result.secondFactor === undefined) {
              return yield* Effect.void;
            }
            return yield* answerSignIn({ ...result, method: "email-password" }, cfg);
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);

/** Layer implementing the `password-resets` group. */
export const passwordResetsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "password-resets",
  (handlers) =>
    handlers
      .handle("create", ({ payload }) =>
        Effect.gen(function* () {
          const passwordReset = yield* PasswordResetService;
          const { email, captchaToken } = payload.data.attributes;
          // The send gate (`beforeSendCode`, the captcha).
          yield* passwordReset.requestPasswordReset(email, definedKeys({ captchaToken })).pipe(
            Effect.catchTags({
              AuthError: (error) => internalServerError(error),
              PasswordResetError: (error) => internalServerError(error),
              InvalidInputError: badRequestFor,
              ...hookFailures,
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("redeem", ({ payload }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          const { token, newPassword } = payload.data.attributes;
          const passwordReset = yield* PasswordResetService;
          yield* passwordReset.resetPassword(token, newPassword).pipe(
            Effect.catchTags({
              PasswordResetError: (error) =>
                Effect.fail(new S.BadRequest({ message: error.message })),
              PasswordPolicyError: passwordPolicyFailure,
              AuthError: (error) => internalServerError(error),
              HashingError: (error) => internalServerError(error),
              ...hookFailures,
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
);

/** Layer implementing the `google-one-tap-nonces` group. */
export const googleOneTapNoncesGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "google-one-tap-nonces",
  (handlers) =>
    handlers.handle("create", () =>
      Effect.gen(function* () {
        const oneTap = yield* resolveGoogleOneTap;
        // The single-use nonce is this caller's alone: a cached answer would
        // hand it to the next caller.
        yield* noStore;
        const nonce = yield* oneTap.service.createNonce.pipe(
          Effect.catchTags({
            GoogleOneTapError: (error) => internalServerError(error),
            AuthError: (error) => internalServerError(error),
          }),
        );

        return Handlers.data(R.GoogleOneTapNonce.make({ id: nonce, attributes: {} }));
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
);
