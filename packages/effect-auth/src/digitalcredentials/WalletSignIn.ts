/**
 * Accounts and wallet credentials: link a verified credential's holder to an
 * account, sign in with it later, and take it as step-up evidence.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import { type Mac, SecureRandom } from "effect/crypto";
import {
  resolveSecondFactorCheck,
  type SecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "../email/EmailPassword.ts";
import type * as Errors from "../Errors.ts";
import { type HookError, Hooks, reportAuthenticationFailure } from "../Hooks.ts";
import { IdentifierStore, lookupIdentifier } from "../Identifier.ts";
import { guardCurrentSession } from "../Impersonation.ts";
import { normalizeEmail } from "../Normalize.ts";
import { type OAuthAccount, OAuthAccountStore } from "../oauth/OAuthAccount.ts";
import { guardRecentSession } from "../Reauthentication.ts";
import { credentialSubjectDigests, type RootSecret } from "../RootSecret.ts";
import { SessionService } from "../SessionService.ts";
import type * as Types from "../Types.ts";
import { UserStore } from "../UserStore.ts";
import { verifiedAccountGate } from "../VerifiedAccount.ts";
import { firstSome } from "../X509.ts";
import { claimAt, type VerifiedClaim } from "./CredentialFormat.ts";
import { type CredentialRequest, type RequestPolicy, samePath } from "./CredentialRequest.ts";
import { type DigitalCredentialError, fail } from "./DigitalCredentialError.ts";
import {
  type DigitalCredentialResponse,
  DigitalCredentialVerifier,
  type PresentationRequest,
  type VerifiedPresentation,
} from "./DigitalCredentialVerifier.ts";

/**
 * How a verified credential finds its account: a link made with
 * `WalletSignInService.link`, or its issuer's `account.email` claim against
 * a verified email identifier.
 *
 * @since 0.21.0
 * @category models
 */
export type WalletMapping = "link" | "email";

/**
 * What a presentation to {@link WalletSignInService} is for.
 *
 * @since 0.21.0
 * @category models
 */
export type WalletPurpose = "sign-in" | "link" | "reauthenticate";

/**
 * A verified presentation, as `WalletSignInConfig.onVerified` sees it.
 *
 * @since 0.21.0
 * @category models
 */
export interface VerifiedWallet {
  readonly userId: string;
  readonly purpose: WalletPurpose;
  /** The name of the request policy. */
  readonly request: string;
  readonly issuerId: string;
  readonly type: string;
  readonly validUntil: Option.Option<DateTime.Utc>;
  /** Only the claims the policy marks `retain`. */
  readonly claims: ReadonlyArray<VerifiedClaim>;
}

/**
 * Configuration for {@link WalletSignInService.layer}.
 *
 * @since 0.21.0
 * @category models
 */
export interface WalletSignInConfig {
  /**
   * How a credential finds its account, tried in order. Default `["link"]`.
   * `"email"` trusts every issuer in the trust list to have verified the
   * address it states.
   */
  readonly mapping?: Array.NonEmptyReadonlyArray<WalletMapping>;
  /**
   * Whether a wallet sign-in skips an enrolled second factor. Default
   * `false`: no presentation proves the wallet asked for a PIN or biometric.
   */
  readonly satisfiesSecondFactor?: boolean;
  /**
   * Runs once a presentation is verified and its account known, before the
   * session is issued or the link stored; a failure fails the flow. The one
   * place to keep a claim or a verification result: nothing else does.
   */
  readonly onVerified?: (wallet: VerifiedWallet) => Effect.Effect<void, Errors.AuthError>;
}

/**
 * A credential linked to an account. It holds no claim, only the keyed
 * digest of the credential's subject.
 *
 * @since 0.21.0
 * @category models
 */
export interface WalletLink {
  readonly id: string;
  readonly userId: string;
  /** The trust list entry that vouched for it. */
  readonly issuerId: string;
  readonly createdAt: DateTime.Utc;
}

/**
 * What a wallet sign-in answers: the user, and the session or the
 * second-factor challenge.
 *
 * @since 0.21.0
 * @category models
 */
export type WalletSignInResult = { readonly user: Types.User } & SessionOrChallenge;

/**
 * Wallet sign-in, linking and step-up over a {@link DigitalCredentialVerifier}.
 * Links live in the `OAuthAccountStore` under the provider `wallet:<issuer id>`,
 * so deleting the user or a first proof of their address clears them.
 *
 * @since 0.21.0
 * @category services
 */
export class WalletSignInService extends Context.Service<
  WalletSignInService,
  {
    /**
     * Start a request under the policy named `request`. Linking and
     * re-authentication are for the signed-in user alone. Fails with
     * `"request"` when a credential the policy accepts could not find an
     * account.
     */
    readonly begin: (
      request: string,
      options: {
        readonly origin?: string;
      } & (
        | { readonly purpose: "sign-in" }
        | { readonly purpose: "link" | "reauthenticate"; readonly userId: string }
      ),
    ) => Effect.Effect<PresentationRequest, DigitalCredentialError | Errors.AuthError>;
    /**
     * Verify the response, find its user (fires `beforeAuthenticate` with
     * method `"digital-credential"`, unkeyed when it fails or finds no one)
     * and sign them in through the second-factor gate.
     */
    readonly signIn: (
      state: string,
      response: DigitalCredentialResponse,
      attributes?: Types.Attributes,
    ) => Effect.Effect<WalletSignInResult, DigitalCredentialError | Errors.AuthError | HookError>;
    /**
     * Link the presented credential to `userId`. A credential enrolment: the
     * account must hold a verified identifier, and a session in context must
     * be the user's own, not an impersonation, and recent. Fails with
     * `"linked"` when another account holds the credential; linking one's own
     * again answers the link it has.
     */
    readonly link: (
      userId: string,
      state: string,
      response: DigitalCredentialResponse,
    ) => Effect.Effect<
      WalletLink,
      | DigitalCredentialError
      | Errors.AuthError
      | Errors.UnverifiedAccountError
      | Errors.ImpersonationForbiddenError
      | Errors.ReauthenticationRequiredError
    >;
    /**
     * Verify that `userId` presents a credential of their own, as step-up
     * evidence. `ReauthenticationService` calls it for a
     * `"digital-credential"` proof. Fails with `"unbound"` for anyone else's.
     */
    readonly check: (
      userId: string,
      state: string,
      response: DigitalCredentialResponse,
    ) => Effect.Effect<void, DigitalCredentialError | Errors.AuthError | HookError>;
    readonly list: (userId: string) => Effect.Effect<ReadonlyArray<WalletLink>, Errors.AuthError>;
    /** Remove one of `userId`'s links; another user's id is a no-op. */
    readonly unlink: (
      userId: string,
      linkId: string,
    ) => Effect.Effect<
      void,
      Errors.AuthError | Errors.ImpersonationForbiddenError | Errors.ReauthenticationRequiredError
    >;
  }
>()("@effect-auth/WalletSignInService") {
  static readonly layer = (
    config: WalletSignInConfig = {},
  ): Layer.Layer<
    WalletSignInService,
    never,
    | DigitalCredentialVerifier
    | SessionService
    | UserStore
    | OAuthAccountStore
    | Hooks
    | RootSecret
    | SecureRandom.SecureRandom
    | Mac.Mac
  > => Layer.effect(WalletSignInService, make(config));
}

const METHOD = "digital-credential";
const PROVIDER_PREFIX = "wallet:";

const satisfied: SecondFactorCheck = () => Effect.succeedNone;

const encodeSubject = Schema.encodeSync(Schema.fromJsonString(Schema.Array(Schema.Json)));

const isSubjectValue = (value: Types.Json): boolean =>
  Predicate.isNumber(value) || (Predicate.isString(value) && String.isNonEmpty(value.trim()));

/**
 * The text a link digests: the issuer, the type and the subject claims, each
 * with its path. `None` when a claim is empty, which would name every holder.
 */
const subjectOf = ({ credential, policy }: VerifiedPresentation): Option.Option<string> =>
  Option.flatMap(Option.fromUndefinedOr(policy.account?.subject), (paths) =>
    Option.map(
      Option.all(
        Array.map(paths, (path) =>
          Option.map(
            Option.filter(claimAt(credential, path), isSubjectValue),
            (value): Types.Json => [path, value],
          ),
        ),
      ),
      (claims) => encodeSubject([credential.issuerId, credential.type, ...claims]),
    ),
  );

/** The text of the presentation's `account.email` claim. */
const emailOf = ({ credential, policy }: VerifiedPresentation): Option.Option<string> =>
  Option.fromUndefinedOr(policy.account?.email).pipe(
    Option.flatMap((path) => claimAt(credential, path)),
    Option.filter(Predicate.isString),
  );

const toLink = (account: OAuthAccount): WalletLink => ({
  id: account.id,
  userId: account.userId,
  issuerId: account.provider.slice(PROVIDER_PREFIX.length),
  createdAt: account.createdAt,
});

const retained = ({ credential, policy }: VerifiedPresentation): ReadonlyArray<VerifiedClaim> =>
  Array.filter(credential.claims, (claim) =>
    policy.claims.some((asked) => asked.retain === true && samePath(asked.path, claim.path)),
  );

const unbound = () => fail("unbound", "The credential is not linked to an account");

/** `account`, when it is `userId`'s. */
const ownLink = (
  userId: string,
  account: OAuthAccount,
): Effect.Effect<OAuthAccount, DigitalCredentialError> =>
  account.userId === userId
    ? Effect.succeed(account)
    : Effect.fail(fail("linked", "Another account holds this credential"));

const make = (config: WalletSignInConfig) =>
  Effect.gen(function* () {
    const verifier = yield* DigitalCredentialVerifier;
    const sessions = yield* SessionService;
    const users = yield* UserStore;
    const accounts = yield* OAuthAccountStore;
    const identifiers = yield* Effect.serviceOption(IdentifierStore);
    const hooks = yield* Hooks;
    const random = yield* SecureRandom.SecureRandom;
    const digestsOf = yield* credentialSubjectDigests;
    const requireVerifiedAccount = yield* verifiedAccountGate;
    const reportFailure = reportAuthenticationFailure(hooks);
    const checkSecondFactor =
      config.satisfiesSecondFactor === true ? satisfied : yield* resolveSecondFactorCheck;
    const mapping = config.mapping ?? ["link"];

    /** Whether a credential of this kind could find an account for `purpose`. */
    const findsAccount = (credential: CredentialRequest, purpose: WalletPurpose): boolean =>
      (credential.account?.subject !== undefined &&
        (purpose === "link" || mapping.includes("link"))) ||
      (purpose !== "link" && credential.account?.email !== undefined && mapping.includes("email"));

    const requireUsable = (request: string, purpose: WalletPurpose) =>
      Option.exists(verifier.policy(request), ({ credentials }: RequestPolicy) =>
        credentials.every((credential) => findsAccount(credential, purpose)),
      )
        ? Effect.void
        : Effect.fail(fail("request", "No such request policy serves that purpose"));

    const linkedAccount = (issuerId: string, digests: ReadonlyArray<string>) => {
      const provider = `${PROVIDER_PREFIX}${issuerId}`;
      return firstSome(digests, (digest) =>
        Effect.map(
          accounts.get(provider, digest),
          // A store that compares loosely must not answer for another credential.
          Option.filter((held) => held.provider === provider && held.providerId === digest),
        ),
      );
    };

    const linkedUserId = (presentation: VerifiedPresentation) =>
      Option.match(subjectOf(presentation), {
        onNone: () => Effect.succeedNone,
        onSome: (subject) =>
          Effect.map(
            Effect.flatMap(digestsOf(subject), (digests) =>
              linkedAccount(presentation.credential.issuerId, digests),
            ),
            Option.map((account) => account.userId),
          ),
      });

    const emailUserId = (presentation: VerifiedPresentation) =>
      Option.match(Option.all([identifiers, emailOf(presentation)]), {
        onNone: () => Effect.succeedNone,
        onSome: ([store, email]) =>
          Effect.map(lookupIdentifier(store, "email", normalizeEmail(email)), (found) =>
            Option.map(
              Option.filter(found, (identifier) => identifier.verified),
              (identifier) => identifier.userId,
            ),
          ),
      });

    const userIdOf = (presentation: VerifiedPresentation) =>
      firstSome(mapping, (kind) =>
        kind === "link" ? linkedUserId(presentation) : emailUserId(presentation),
      );

    const report = (
      userId: string,
      purpose: WalletPurpose,
      presentation: VerifiedPresentation,
    ): Effect.Effect<void, Errors.AuthError> =>
      config.onVerified === undefined
        ? Effect.void
        : config.onVerified({
            userId,
            purpose,
            request: presentation.request,
            issuerId: presentation.credential.issuerId,
            type: presentation.credential.type,
            validUntil: presentation.credential.validUntil,
            claims: retained(presentation),
          });

    /** Fail after firing `beforeAuthenticate` unkeyed, so the per-IP limit counts it. */
    const refuseUnkeyed = <E>(error: E): Effect.Effect<never, E | HookError> =>
      Effect.andThen(hooks.beforeAuthenticate({ method: METHOD }), Effect.fail(error));

    /** Store the link, or answer the one a concurrent request stored. */
    const createLink = (userId: string, issuerId: string, digest: string) =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;
        return yield* accounts
          .create({
            id: yield* random.uuidV4(),
            userId,
            provider: `${PROVIDER_PREFIX}${issuerId}`,
            providerId: digest,
            accessToken: "",
            createdAt: now,
            updatedAt: now,
          })
          .pipe(
            Effect.catchTag("AuthError", (error) =>
              Effect.flatMap(
                linkedAccount(issuerId, [digest]),
                (raced): Effect.Effect<OAuthAccount, DigitalCredentialError | Errors.AuthError> =>
                  Option.isSome(raced) ? ownLink(userId, raced.value) : Effect.fail(error),
              ),
            ),
          );
      });

    const linksOf = (userId: string) =>
      Effect.map(accounts.getByUserId(userId), (held) =>
        Array.filter(held, (account) => account.provider.startsWith(PROVIDER_PREFIX)),
      );

    return {
      begin: Effect.fn("WalletSignInService.begin")(function* (request, options) {
        yield* requireUsable(request, options.purpose);
        return yield* verifier.begin(request, options);
      }),
      signIn: Effect.fn("WalletSignInService.signIn")(function* (
        state: string,
        response: DigitalCredentialResponse,
        attributes?: Types.Attributes,
      ) {
        const presentation = yield* Effect.catchTag(
          verifier.complete(state, response, { purpose: "sign-in" }),
          "DigitalCredentialError",
          refuseUnkeyed,
        );
        const userId = yield* userIdOf(presentation);
        const user = Option.isSome(userId) ? yield* users.get(userId.value) : Option.none();
        if (Option.isNone(user)) return yield* refuseUnkeyed(unbound());
        yield* hooks.beforeAuthenticate({ method: METHOD, userId: user.value.id });
        yield* report(user.value.id, "sign-in", presentation);
        const outcome = yield* sessionOrChallenge(
          sessions,
          checkSecondFactor,
          user.value,
          METHOD,
          attributes,
        );

        return { user: user.value, ...outcome };
      }, reportFailure),
      link: Effect.fn("WalletSignInService.link")(function* (
        userId: string,
        state: string,
        response: DigitalCredentialResponse,
      ) {
        yield* guardCurrentSession;
        yield* guardRecentSession("Confirm it's you to link a wallet credential");
        yield* requireVerifiedAccount(userId);
        const presentation = yield* verifier.complete(state, response, { purpose: "link", userId });
        const { issuerId } = presentation.credential;
        const subject = yield* Effect.fromOption(subjectOf(presentation), () =>
          fail("claims", "The credential does not name its holder"),
        );
        const digests = yield* digestsOf(subject);
        const held = yield* linkedAccount(issuerId, digests);
        if (Option.isSome(held)) yield* ownLink(userId, held.value);
        yield* report(userId, "link", presentation);

        return toLink(
          Option.isSome(held) ? held.value : yield* createLink(userId, issuerId, digests[0]),
        );
      }),
      check: Effect.fn("WalletSignInService.check")(function* (
        userId: string,
        state: string,
        response: DigitalCredentialResponse,
      ) {
        yield* hooks.beforeAuthenticate({ method: METHOD, userId });
        const presentation = yield* verifier.complete(state, response, {
          purpose: "reauthenticate",
          userId,
        });
        if (!Option.contains(yield* userIdOf(presentation), userId)) return yield* unbound();
        return yield* report(userId, "reauthenticate", presentation);
      }, reportFailure),
      list: (userId: string) => Effect.map(linksOf(userId), Array.map(toLink)),
      unlink: Effect.fn("WalletSignInService.unlink")(function* (userId: string, linkId: string) {
        yield* guardCurrentSession;
        yield* guardRecentSession("Confirm it's you to unlink a wallet credential");
        const held = Array.findFirst(yield* linksOf(userId), (account) => account.id === linkId);
        if (Option.isSome(held)) {
          yield* accounts.delete(held.value.provider, held.value.providerId);
        }
      }),
    } satisfies typeof WalletSignInService.Service;
  });
