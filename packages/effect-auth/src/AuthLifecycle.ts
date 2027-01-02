import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Errors from "./Errors.ts";
import { EmailPolicy, normalizeEmail, parseEmail } from "./Normalize.ts";
import * as DeliveryScheduler from "./DeliveryScheduler.ts";
import { Hooks, type HookError } from "./Hooks.ts";
import { buildRecipientSendGate, isRecipientSendCapped } from "./RecipientSendLimit.ts";
import type { RateLimitStore } from "./RateLimit.ts";
import {
  answeredByStandIn,
  EmailPasswordService,
  type SecondFactorChallenge,
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SignInInput,
  type SignUpInput,
} from "./email/EmailPassword.ts";
import {
  type Identifier,
  IdentifierStore,
  lookupIdentifier,
  type IdentifierType,
} from "./Identifier.ts";
import { UserStore } from "./UserStore.ts";
import {
  type EmailVerificationResult,
  EmailVerificationService,
} from "./email/EmailVerification.ts";
import { EmailOtpService } from "./email/EmailOtp.ts";
import { SessionService } from "./SessionService.ts";
import { firstProofServices, proveAddress } from "./FirstProof.ts";
import {
  DEFAULT_SERVER_ONLY_ATTRIBUTES,
  UserService,
  withoutSignUpProtectedAttributes,
} from "./User.ts";
import type * as Types from "./Types.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { SecureRandom } from "effect/crypto";
import type { Digest } from "effect/crypto";

/**
 * Configuration for {@link AuthLifecycleService}.
 *
 * The stand-in check that picks the existing-account notice over the
 * verification send (`answeredByStandIn`, in `email/EmailPassword.ts`) assumes
 * read-your-writes: the identifier store must show a fresh sign-up's
 * just-claimed address, or, if it lags, the user store must show the fresh
 * user. A store that lags on both can send a fresh sign-up the notice instead
 * of its verification link.
 */
export interface AuthLifecycleConfig {
  /**
   * Whether an account must verify its address. Leave it out: the lifecycle
   * follows `EmailPasswordConfig.requireEmailVerification`, and the layer dies
   * with {@link AuthLifecycleConfigError} when the two disagree, since an
   * unverified user could then sign in, or be locked out with no email sent.
   * It counts only over an `EmailPasswordService` implementation that does not
   * say.
   *
   * @deprecated Set it on `EmailPasswordService.layer`.
   */
  readonly requireEmailVerification?: boolean;
  readonly sendOnSignUp?: boolean;
  readonly sendOnSignIn?: boolean;
  readonly autoSignInAfterVerification?: boolean;
  /**
   * How an address is verified: `"link"` (the default) sends a single-use
   * link through `EmailVerificationService`, redeemed with `verifyEmail`;
   * `"code"` sends a one-time code through `EmailOtpService` (purpose
   * `"email-verification"`), redeemed with `verifyEmailCode`. The layer needs
   * the service its mode names, and dies with {@link AuthLifecycleConfigError}
   * without it.
   */
  readonly verification?: "link" | "code";
  /**
   * Sends an address's holder a notice that someone tried to sign up with
   * it, in place of the verification email a fresh sign-up gets, when
   * `EmailPasswordConfig.antiEnumeration` answers a sign-up for an address
   * another user holds. `emailCallbacks(...).sendExistingAccountNotice` in
   * `Delivery.ts` derives it from an `EmailSender` (purpose
   * `"existing-account"`).
   *
   * That sign-up is answered by a stand-in user that no row backs, so a
   * verification link would be one the address's holder can never use.
   * `signUp` therefore stores no verification record for it, runs no
   * verification hooks, and sends this notice in place of the link. It sends
   * only where a fresh sign-up sends a verification email
   * (`requireEmailVerification`, with `sendOnSignUp` left on), so each of the
   * two answers makes one send.
   *
   * Sign-up hands both sends, this notice and the fresh branch's verification
   * email, to the host's `DeliveryScheduler` (`DeliveryScheduler.ts`) rather
   * than awaiting them, whichever callbacks they come from. Neither answer
   * waits on the vendor, and a failed send never fails the sign-up: it is
   * logged, counted on `effect_auth_delivery_sends_total` and passed to the
   * `afterDeliveryFailure` hook. On Workers, provide
   * `DeliveryScheduler.waitUntil` so the runtime keeps the send alive past the
   * response.
   *
   * Unset, such a sign-up sends nothing. The notice is optional: the two
   * answers still match on status and timing, and differ only in that the
   * fresh branch writes a verification record the duplicate branch does not.
   *
   * `beforeCreateVerification` and `afterCreateVerification`, and anything
   * they enforce (throttling, captcha, bans), apply only to the fresh branch's
   * verification send. The notice is sent without them.
   */
  readonly sendExistingAccountNotice?: (
    email: string,
  ) => Effect.Effect<void, Errors.AuthError | Errors.EmailVerificationError>;
  /**
   * The per-recipient cap on `sendExistingAccountNotice`: at most `max`
   * notices to one address within `window`, counted through the
   * `RateLimitStore`. Default 5 an hour; `false` turns it off. Every sign-up
   * that would send one counts, and a sign-up past the cap is answered as any
   * other with the notice left unsent, so the cap reveals nothing.
   */
  readonly recipientSendLimit?: Types.RecipientSendLimit | false;
}

/**
 * Outcome of a sign-up or sign-in through {@link AuthLifecycleService}.
 */
export interface AuthLifecycleResult {
  /**
   * The user the flow signed up, signed in or verified. From `signUp` for an
   * address another user already holds, it is a stand-in built only from the
   * caller's input, which no row backs: see `identifier`.
   */
  readonly user: Types.User;
  /**
   * The login handle a sign-up was made with, trimmed and lower-cased. The
   * caller has proven nothing about it yet, so a sign-up answer that names the
   * user (over HTTP, the `201` of a sign-up that issued a session) reports it
   * as the user's `email` with `emailVerified: false`. Set by
   * `signUp`. It is one of:
   *
   * - the email address the sign-up claimed;
   * - under `antiEnumeration`, the address another user holds, answered with
   *   `EmailPasswordService`'s stand-in user;
   * - with `antiEnumeration` off, the address another user holds unverified.
   *   `signUp` answers it with no session and `needsEmailVerification: true`
   *   instead of failing, and re-issues that user's verification when
   *   `sendOnSignUp` is set. The `user` it answers with is a stand-in built
   *   only from the caller's input, never the holder's id or stored data: a
   *   random UUID for its `id`, the submitted `name` and `attributes` (`{}`
   *   when none, less the keys a sign-up never stores: see
   *   `SignUpInput.attributes`), no `image`, and one timestamp, taken during the request, for
   *   both `createdAt` and `updatedAt`. The caller has not proven they own the
   *   address, so the holder's profile stays with the holder. An address held
   *   verified fails with `EmailInUseError`.
   */
  readonly identifier?: { readonly type: IdentifierType; readonly value: string };
  readonly session?: Types.Session;
  /** The raw session token, present with `session`: the credential the client presents; `session.id` is its digest. */
  readonly token?: string;
  readonly needsEmailVerification: boolean;
  /** Present when a second factor is required to complete sign-in. */
  readonly secondFactor?: SecondFactorChallenge;
  /**
   * Propagated from `SignInInput.rememberMe`. When `false`, the HTTP layer
   * emits a browser-session cookie (no `Max-Age`/`Expires`).
   */
  readonly rememberMe?: boolean;
}

/**
 * Input to {@link AuthLifecycleService.verifyEmail}: the verification token and the attributes for the session it may issue.
 */
export interface VerifyEmailInput {
  readonly token: string;
  readonly sessionAttributes?: Types.Attributes;
}

/**
 * Input to {@link AuthLifecycleService.verifyEmailCode}: the address, the code
 * sent to it, and the attributes for the session it may issue.
 */
export interface VerifyEmailCodeInput {
  readonly email: string;
  readonly code: string;
  /**
   * The user of the session the request came with, when it came with one. The
   * code then verifies only an address that user holds: a code entered in
   * someone else's session is refused as a wrong one, unspent.
   */
  readonly requesterId?: string;
  readonly sessionAttributes?: Types.Attributes;
}

/**
 * {@link AuthLifecycleService.layer} was built without the service its
 * `verification` mode needs (`EmailVerificationService` for `"link"`,
 * `EmailOtpService` for `"code"`), or with a `requireEmailVerification` the
 * `EmailPasswordService` contradicts.
 */
export class AuthLifecycleConfigError extends Schema.TaggedError<
  AuthLifecycleConfigError,
  { readonly brand: unique symbol }
>()("AuthLifecycleConfigError", { message: Schema.String }) {}

/**
 * Email-and-password sign-up and sign-in orchestrated with email verification: sends verification emails, gates sign-in on a verified address when configured, and can sign the user in on verification.
 *
 * Requires `EmailPasswordService`, `EmailVerificationService`, `SessionService`, `UserService`, `UserStore`, `IdentifierStore` and `Hooks`.
 */
export class AuthLifecycleService extends Context.Service<
  AuthLifecycleService,
  {
    readonly signUp: (
      input: SignUpInput,
    ) => Effect.Effect<
      AuthLifecycleResult,
      | Errors.AuthError
      | Errors.EmailInUseError
      | Errors.HashingError
      | Errors.EmailVerificationError
      | Errors.EmailNotVerifiedError
      | Errors.PasswordPolicyError
      | Errors.SignUpDisabledError
      | Errors.InvalidInputError
      | HookError
    >;

    readonly signIn: (
      input: SignInInput,
    ) => Effect.Effect<
      AuthLifecycleResult,
      | Errors.AuthError
      | Errors.HashingError
      | Errors.InvalidCredentialsError
      | Errors.InvalidInputError
      | Errors.EmailVerificationError
      | HookError
    >;

    /**
     * Verify an address from its verification token and, with
     * `autoSignInAfterVerification`, sign its holder in.
     *
     * The first time an address is verified, the account's password is
     * cleared and all its sessions are revoked before the address is marked
     * verified. Its account was created by a sign-up that proved nothing
     * about the address, so whoever chose that password may not be whoever
     * holds the address. The verifier then sets a password, with
     * `EmailPasswordService.setPassword` from the session this issues or
     * through a password reset, before anyone can sign in with one.
     * Verifying an address already verified changes neither.
     */
    readonly verifyEmail: (
      input: VerifyEmailInput,
    ) => Effect.Effect<
      AuthLifecycleResult,
      Errors.AuthError | Errors.EmailVerificationError | Errors.UserNotFoundError | HookError
    >;

    /**
     * Verify an address from the code `verification: "code"` sent it
     * (`EmailOtpService.check`, purpose `"email-verification"`: single use,
     * every guess counted against the address first), then, as
     * {@link verifyEmail} does, run the address's first proof and, with
     * `autoSignInAfterVerification`, sign its holder in. A wrong, expired or
     * spent code, a code for an address no account holds, and one entered in
     * another user's session (`requesterId`) all fail with
     * `EmailVerificationError`.
     */
    readonly verifyEmailCode: (
      input: VerifyEmailCodeInput,
    ) => Effect.Effect<
      AuthLifecycleResult,
      Errors.AuthError | Errors.EmailVerificationError | Errors.UserNotFoundError | HookError
    >;
  }
>()("@effect-auth/AuthLifecycleService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: AuthLifecycleConfig = {}) =>
    Layer.effect(AuthLifecycleService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

const asVerificationError = (error: { readonly message: string }) =>
  Effect.fail(new Errors.EmailVerificationError({ message: error.message, cause: error }));

/** The password service's `requireEmailVerification`, the lifecycle's own where it does not say. */
const verificationRequired = (
  config: AuthLifecycleConfig,
  emailPassword: typeof EmailPasswordService.Service,
): Effect.Effect<boolean> => {
  const own = config.requireEmailVerification;
  const policy = emailPassword.requireEmailVerification;
  if (!Predicate.isBoolean(policy)) return Effect.succeed(own ?? false);
  return own === undefined || own === policy
    ? Effect.succeed(policy)
    : Effect.die(
        new AuthLifecycleConfigError({
          message: `requireEmailVerification is ${String(own)} on AuthLifecycleService and ${String(policy)} on EmailPasswordService: set it on EmailPasswordService.layer only`,
        }),
      );
};

const notConfigured = (what: string) =>
  new Errors.EmailVerificationError({ message: `${what} are not configured` });

export const make = (
  config: AuthLifecycleConfig = {},
): Effect.Effect<
  typeof AuthLifecycleService.Service,
  never,
  | EmailPasswordService
  | IdentifierStore
  | UserStore
  | SessionService
  | UserService
  | Hooks
  | RateLimitStore
  | Digest.Digest
  | SecureRandom.SecureRandom
> =>
  Effect.gen(function* () {
    const random = yield* SecureRandom.SecureRandom;
    const sendOnSignIn = config.sendOnSignIn ?? false;
    const autoSignInAfterVerification = config.autoSignInAfterVerification ?? true;

    // FIX 1: consume the app-configured EmailPasswordService from context
    // rather than reconstructing inline (which silently dropped disableSignUp,
    // minPasswordLength, maxPasswordLength, etc.).
    const emailPassword = yield* EmailPasswordService;
    const requireEmailVerification = yield* verificationRequired(config, emailPassword);
    const sendOnSignUp = config.sendOnSignUp ?? requireEmailVerification;
    const identifiers = yield* IdentifierStore;
    const userStore = yield* UserStore;
    const verificationMode = config.verification ?? "link";
    const emailPolicy = yield* EmailPolicy;
    const links = yield* Effect.serviceOption(EmailVerificationService);
    const codes = yield* Effect.serviceOption(EmailOtpService);
    if (verificationMode === "link" && Option.isNone(links)) {
      return yield* Effect.die(
        new AuthLifecycleConfigError({
          message: 'verification: "link" needs EmailVerificationService in context',
        }),
      );
    }
    if (verificationMode === "code" && Option.isNone(codes)) {
      return yield* Effect.die(
        new AuthLifecycleConfigError({
          message: 'verification: "code" needs EmailOtpService in context',
        }),
      );
    }
    const requireLinks = Effect.fromOption(links, () => notConfigured("Verification links"));
    const requireCodes = Effect.fromOption(codes, () => notConfigured("Verification codes"));
    const userService = yield* UserService;
    const hooks = yield* Hooks;
    const sessionManager = yield* SessionService;
    const checkSecondFactor = yield* resolveSecondFactorCheck;
    const firstProof = yield* firstProofServices({
      identifiers,
      passwords: { clearPasswordHash: emailPassword.clearPassword },
      sessions: sessionManager,
    });
    const detached = yield* DeliveryScheduler.makeDetachedSend;
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);
    const notify = config.sendExistingAccountNotice;
    // Past the address's cap the notice is skipped, never refused, so the
    // sign-up is answered as any other.
    const sendExistingAccountNotice = (email: string) =>
      notify === undefined
        ? Effect.void
        : recipientSendGate("existing-account", email).pipe(
            Effect.andThen(detached("existing-account", notify(email))),
            Effect.catchIf(isRecipientSendCapped, () => Effect.void),
          );
    const serverOnly = userService.serverOnlyAttributes ?? DEFAULT_SERVER_ONLY_ATTRIBUTES;

    // The answer once an address is proved: the user, signed in with
    // `autoSignInAfterVerification` unless the second-factor gate stops it.
    const answerVerified = (user: Types.User, sessionAttributes?: Types.Attributes) =>
      autoSignInAfterVerification
        ? Effect.map(
            sessionOrChallenge(
              sessionManager,
              checkSecondFactor,
              user,
              "email-verification",
              sessionAttributes,
            ),
            (issued): AuthLifecycleResult => ({
              user,
              ...issued,
              needsEmailVerification: false,
            }),
          )
        : Effect.succeed<AuthLifecycleResult>({ user, needsEmailVerification: false });

    // The address's verification, as the mode sends it: a fresh link (or, on
    // a resend, one that replaces the outstanding links), or a code, which
    // always replaces the outstanding one.
    const sendVerification = (
      userId: string,
      email: string,
      { resend, offResponsePath }: { readonly resend: boolean; readonly offResponsePath: boolean },
    ): Effect.Effect<
      void,
      | Errors.AuthError
      | Errors.RateLimitError
      | Errors.ResendTooSoonError
      | Errors.EmailVerificationError
      | HookError
    > => {
      if (verificationMode === "link") {
        return Effect.flatMap(requireLinks, (service) =>
          Effect.asVoid(
            resend
              ? service.resendVerification(userId, email, { offResponsePath })
              : service.createVerification(userId, email, { offResponsePath }),
          ),
        );
      }
      const send = Effect.flatMap(requireCodes, (service) =>
        Effect.asVoid(service.send(email, "email-verification")),
      ).pipe(
        Effect.catchTags({
          EmailOtpError: asVerificationError,
          InvalidInputError: asVerificationError,
        }),
      );
      // Off the response path the code send is detached as the link's is,
      // its failure going to `afterDeliveryFailure`.
      return offResponsePath ? detached("email-verification", send) : send;
    };

    return {
      signUp: Effect.fn("AuthLifecycleService.signUp")(function* (rawInput: SignUpInput) {
        // Never a role, a ban or a SCIM key from the input: this
        // `UserService`'s server-only attributes are stripped here even when
        // `EmailPasswordService` was built without it in context, and the
        // stand-in below carries the same stripped bag.
        const input: SignUpInput =
          rawInput.attributes === undefined
            ? rawInput
            : {
                ...rawInput,
                attributes: withoutSignUpProtectedAttributes(rawInput.attributes, serverOnly),
              };
        // FIX 3: catch EmailInUseError to handle the atomicity gap — if
        // createVerification fails after the user+password are written, a retry
        // hits EmailInUseError for an unverified account. Re-issue the
        // verification token so the user can complete sign-up without needing
        // a support intervention.
        const outcome = yield* emailPassword.signUp(input).pipe(
          Effect.map((authResult) => ({ recovered: false as const, result: authResult })),
          Effect.catchTag("EmailInUseError", (error) =>
            Effect.gen(function* () {
              // The address `EmailPasswordService.signUp` found taken: the one
              // its `beforeSignUp` hooks returned, not the raw input.
              const email = error.email ?? normalizeEmail(input.email);
              const foundIdentifier = yield* lookupIdentifier(identifiers, "email", email);
              const foundExisting = Option.isNone(foundIdentifier)
                ? Option.none()
                : yield* userStore.get(foundIdentifier.value.userId);

              if (
                Option.isNone(foundIdentifier) ||
                Option.isNone(foundExisting) ||
                foundIdentifier.value.verified
              ) {
                return yield* error;
              }
              const identifier = foundIdentifier.value;
              const existing = foundExisting.value;

              // Unverified duplicate: resend to the holder (also invalidates
              // stale tokens, matching FIX 5 behaviour).
              // Inside the resend cooldown, or past the send cap, the holder's
              // outstanding link stands, and the answer is the same.
              if (sendOnSignUp) {
                yield* sendVerification(existing.id, identifier.value, {
                  resend: true,
                  offResponsePath: true,
                }).pipe(
                  Effect.catchTag("ResendTooSoonError", () => Effect.void),
                  Effect.catchIf(isRecipientSendCapped, () => Effect.void),
                );
              }

              // The caller has proven nothing about the address, so the answer
              // is a stand-in built only from their own input: never
              // the holder's id, profile or timestamps.
              const now = yield* DateTime.now;

              return {
                recovered: true as const,
                user: {
                  id: yield* random.uuidV4(),
                  ...(input.name !== undefined && { name: input.name }),
                  createdAt: now,
                  updatedAt: now,
                  attributes: input.attributes ?? {},
                } satisfies Types.User,
                identifier: { type: "email" as const, value: email },
              };
            }),
          ),
        );

        if (outcome.recovered) {
          return {
            user: outcome.user,
            identifier: outcome.identifier,
            needsEmailVerification: true,
          } satisfies AuthLifecycleResult;
        }

        const result = outcome.result;
        const email = result.identifier?.value;
        // A freshly claimed email identifier is always unverified.
        const needsEmailVerification = requireEmailVerification;

        if (sendOnSignUp && needsEmailVerification && email !== undefined) {
          // Under anti-enumeration, an address another user holds is answered
          // by a stand-in no row backs: a verification record for it would
          // point at no user, and its link would reach the address's holder
          // and never verify. That holder gets the existing-account notice
          // instead, so each answer makes one send. Both sends go off the
          // response path, so neither answer waits on the vendor or fails
          // with it, which would tell the two apart.
          if (yield* answeredByStandIn(identifiers, userStore, result, input.email)) {
            yield* sendExistingAccountNotice(email);
          } else {
            // A first link is never held back, and a detached code send
            // never fails the caller.
            yield* sendVerification(result.user.id, email, {
              resend: false,
              offResponsePath: true,
            }).pipe(Effect.catchTag("ResendTooSoonError", () => Effect.void));
          }
        }

        return {
          user: result.user,
          ...(result.identifier !== undefined && { identifier: result.identifier }),
          ...(!needsEmailVerification &&
            result.session !== undefined && { session: result.session, token: result.token }),
          needsEmailVerification,
        } satisfies AuthLifecycleResult;
      }),

      signIn: Effect.fn("AuthLifecycleService.signIn")(function* (input: SignInInput) {
        const signInResult = yield* Effect.catchTag(
          emailPassword.signIn(input),
          "EmailNotVerifiedError",
          (error) =>
            Effect.gen(function* () {
              const foundIdentifier = yield* lookupIdentifier(identifiers, "email", error.email);
              const foundUser = Option.isNone(foundIdentifier)
                ? Option.none()
                : yield* userStore.get(foundIdentifier.value.userId);

              if (Option.isNone(foundIdentifier) || Option.isNone(foundUser)) {
                return yield* new Errors.InvalidCredentialsError({
                  message: "Invalid email or password",
                });
              }
              const identifier = foundIdentifier.value;
              const user = foundUser.value;

              // FIX 5: use resendVerification (which invalidates prior tokens
              // via deleteByUserId) instead of createVerification.
              // Inside the resend cooldown, or past the send cap, the
              // outstanding link stands.
              if (sendOnSignIn) {
                yield* sendVerification(user.id, identifier.value, {
                  resend: true,
                  offResponsePath: false,
                }).pipe(
                  Effect.catchTag("ResendTooSoonError", () => Effect.void),
                  Effect.catchIf(isRecipientSendCapped, () => Effect.void),
                );
              }

              return {
                user,
                needsEmailVerification: true,
              } satisfies AuthLifecycleResult;
            }),
        );

        if ("needsEmailVerification" in signInResult) {
          return signInResult;
        }

        return {
          user: signInResult.user,
          ...(signInResult.session !== undefined && {
            session: signInResult.session,
            token: signInResult.token,
          }),
          ...(signInResult.secondFactor !== undefined && {
            secondFactor: signInResult.secondFactor,
          }),
          needsEmailVerification: false,
          ...(signInResult.rememberMe !== undefined && { rememberMe: signInResult.rememberMe }),
        } satisfies AuthLifecycleResult;
      }),

      verifyEmail: Effect.fn("AuthLifecycleService.verifyEmail")(function* (
        input: VerifyEmailInput,
      ) {
        // FIX 4: peekToken validates and returns the record without burning it,
        // so a failure in setVerified leaves the token valid for retry.
        const verification = yield* requireLinks;
        const verificationRecord = yield* verification.peekToken(input.token);

        // FIX 2: reject unless the token's email is still one of this user's
        // identifiers — a stale token for a since-removed address must not
        // verify anything.
        const tokenEmail = normalizeEmail(verificationRecord.email);
        const foundIdentifier = yield* lookupIdentifier(identifiers, "email", tokenEmail);
        if (
          Option.isNone(foundIdentifier) ||
          foundIdentifier.value.userId !== verificationRecord.userId
        ) {
          return yield* new Errors.EmailVerificationError({
            message: "Verification token is no longer valid for this email address",
          });
        }
        const identifier = foundIdentifier.value;

        // The address's first proof. Until now no one had shown
        // they own it, so the password, the other credentials and the
        // sessions on the account may be those of someone who signed up with
        // it first. `proveAddress` removes them all before marking the address
        // verified, so the verifier is left the only one holding the account;
        // a failure here leaves the token valid for retry, and a retry clears
        // again. FIX 4: durable state change BEFORE burning the token.
        yield* proveAddress(firstProof, identifier);
        const verifiedUser = yield* userService.getUser(verificationRecord.userId);

        // burnToken spends the token (once) and fires the afterVerifyEmail hook.
        const verificationResult = {
          userId: verificationRecord.userId,
          email: verificationRecord.email,
          verified: true,
        } satisfies EmailVerificationResult;
        yield* verification.burnToken(verificationRecord.token, verificationResult);

        return yield* answerVerified(verifiedUser, input.sessionAttributes);
      }),

      verifyEmailCode: Effect.fn("AuthLifecycleService.verifyEmailCode")(function* (
        input: VerifyEmailCodeInput,
      ) {
        const otp = yield* requireCodes;
        const email = yield* parseEmail(input.email, emailPolicy).pipe(
          Effect.catchTag("InvalidInputError", asVerificationError),
        );
        const wrongCode = new Errors.EmailVerificationError({
          message: "Invalid or expired verification code",
        });
        const heldByRequester = (holder: Option.Option<Identifier>) =>
          input.requesterId === undefined ||
          Option.exists(holder, (found) => found.userId === input.requesterId);
        // Bound to the session it is entered in: another user's code is
        // refused as a wrong one, before it is checked, so it stays usable
        // by its holder and the answer says nothing about the address.
        if (
          input.requesterId !== undefined &&
          !heldByRequester(yield* lookupIdentifier(identifiers, "email", email))
        ) {
          return yield* wrongCode;
        }
        // Counts the guess against the address and spends the code once it
        // matches. Unlike a link, the code is spent before the proof below,
        // so a failure there needs a new code.
        yield* otp.check(email, input.code, "email-verification").pipe(
          Effect.catchTags({
            EmailOtpError: asVerificationError,
            InvalidInputError: asVerificationError,
          }),
        );
        // Read again after the check: the address may have changed hands
        // while the code was outstanding.
        const found = yield* lookupIdentifier(identifiers, "email", email);
        if (Option.isNone(found) || !heldByRequester(found)) {
          return yield* wrongCode;
        }
        const identifier = found.value;
        yield* proveAddress(firstProof, identifier);
        const verifiedUser = yield* userService.getUser(identifier.userId);
        yield* hooks.afterVerifyEmail({
          userId: identifier.userId,
          email: identifier.value,
          verified: true,
        });
        return yield* answerVerified(verifiedUser, input.sessionAttributes);
      }),
    };
  });
