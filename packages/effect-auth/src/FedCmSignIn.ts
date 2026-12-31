/**
 * Signing a user in with an ID token the browser's FedCM prompt returned:
 * the nonce, the token's checks and the user it names. `FedCm` runs it for
 * every configured provider and `GoogleOneTap` for Google's own library.
 *
 * @internal
 */
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as String from "effect/String";
import { type Digest, SecureRandom } from "effect/crypto";
import type { HttpClient } from "effect/http";
import type { AuthError } from "./Errors.ts";
import { firstProofServices, userForProvenEmail } from "./FirstProof.ts";
import type { HookError } from "./Hooks.ts";
import { findIdentifierOwner, IdentifierStore } from "./Identifier.ts";
import { lifetime } from "./Lifetime.ts";
import { normalizeEmail } from "./Normalize.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import { SessionService } from "./SessionService.ts";
import { linkSubject } from "./SubjectLink.ts";
import { findByDigest, sha256TokenHasher, tokenDigests, tokenHasher } from "./TokenHash.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import {
  EmailPasswordStore,
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
  type SignInMethod,
} from "./email/EmailPassword.ts";
import {
  generateNonce,
  type OAuthAccountStore,
  OAuthUserStore,
  verifyIdToken,
} from "./oauth/OAuth.ts";

/** A single stored nonce entry. */
export interface FedCmNonceEntry {
  /** When the nonce stops being accepted. */
  readonly expiresAt: DateTime.Utc;
}

/**
 * The server-side nonces that stop a captured ID token from being replayed.
 * The services key it on the nonce's digest, never the raw nonce. FedCM
 * sign-in and Google One Tap share it.
 */
export class FedCmNonceStore extends Context.Service<
  FedCmNonceStore,
  {
    /** Persist a nonce digest until `expiresAt`. */
    readonly create: (nonceHash: string, expiresAt: DateTime.Utc) => Effect.Effect<void, AuthError>;
    /**
     * Spend a nonce: delete its entry and return it, as one atomic step, or
     * `None` when there is none. Of concurrent calls with one digest, at most
     * one receives it.
     */
    readonly consume: (
      nonceHash: string,
    ) => Effect.Effect<Option.Option<FedCmNonceEntry>, AuthError>;
  }
>()("@effect-auth/GoogleOneTapNonceStore") {}

/** Why a sign-in was refused; each service answers it with a code of its own. */
export type Refusal =
  | "token-invalid"
  | "nonce-unknown"
  | "nonce-expired"
  | "email-unverified"
  | "account-unavailable"
  | "email-in-use";

/** Who issued the token, and for whom. */
export interface TokenIssuer {
  /** The provider's name in logs and account links. */
  readonly id: string;
  readonly clientId: string;
  readonly issuer: string | ReadonlyArray<string>;
  readonly jwksEndpoint: string;
}

/** What tells one sign-in service over this core from another. */
export interface Options<E> {
  readonly method: SignInMethod;
  /** The name of the lifetime option, for its configuration error. */
  readonly nonceTtlOption: string;
  readonly nonceTtl?: Duration.Input;
  /** The `nonce` claims that stand for a nonce whose SHA-256 is `hex`. */
  readonly nonceClaims: (nonce: string, hex: string) => ReadonlyArray<string>;
  /** Where users are linked to the provider's `sub`; without it the email alone names them. */
  readonly links?: typeof OAuthAccountStore.Service;
  /** Whether a verified email may name an existing user the provider is not linked to. */
  readonly autoLink: boolean;
  readonly refuse: (refusal: Refusal, message: string, cause?: unknown) => E;
}

/** Result of a completed sign-in. */
export type SignInResult = {
  readonly user: Types.User;
  readonly isNewUser: boolean;
  /** The verified ID token's claims (`sub`, `email`, `name`, `picture`, …). */
  readonly claims: Types.JsonObject;
} & SessionOrChallenge;

/** What {@link make} reads from the context. */
export type Services =
  | FedCmNonceStore
  | OAuthUserStore
  | IdentifierStore
  | UserStore
  | SessionService
  | EmailPasswordStore
  | SecureRandom.SecureRandom
  | Digest.Digest
  | HttpClient.HttpClient;

interface SignInCore<E> {
  /** A fresh nonce, stored as its digest. */
  readonly createNonce: Effect.Effect<string, AuthError>;
  /** Spend `nonce`, check `token` against `issuer` and sign its user in. */
  readonly signIn: (
    issuer: TokenIssuer,
    token: string,
    nonce: string,
  ) => Effect.Effect<SignInResult, E | AuthError | HookError>;
}

/** The email the provider vouches for, if any. */
const attestedEmail = (claims: Types.JsonObject): Option.Option<string> => {
  const email = claims["email"];
  return Predicate.isString(email) && String.isNonEmpty(email) && claims["email_verified"] === true
    ? Option.some(normalizeEmail(email))
    : Option.none();
};

/** The sign-in shared by `FedCm` and `GoogleOneTap`. */
export const make = <E>(options: Options<E>): Effect.Effect<SignInCore<E>, never, Services> =>
  Effect.gen(function* () {
    const { links, refuse } = options;
    const outbound = yield* OutboundHttp.resolve();
    const nonceTtlMs = yield* lifetime(options.nonceTtlOption, "10 minutes", options.nonceTtl);
    const nonceStore = yield* FedCmNonceStore;
    const userStore = yield* OAuthUserStore;
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const sessions = yield* SessionService;
    const checkSecondFactor = yield* resolveSecondFactorCheck;
    const passwords = yield* EmailPasswordStore;
    const resolvedProof = yield* firstProofServices({ identifiers, passwords, sessions });
    const firstProof =
      links === undefined ? resolvedProof : { ...resolvedProof, oauthAccounts: links };
    const crypto = yield* SecureRandom.SecureRandom;
    const hashNonce = yield* tokenHasher;
    const nonceDigests = yield* tokenDigests;
    const sha256 = yield* sha256TokenHasher;

    const unavailable = () => refuse("account-unavailable", "Account is unavailable");

    /**
     * Spent atomically before anything else, so a nonce cannot be used again
     * even when verification fails, and of concurrent sign-ins only one goes on.
     */
    const spendNonce = Effect.fnUntraced(function* (nonce: string) {
      const spent = yield* findByDigest(yield* nonceDigests(nonce), nonceStore.consume);
      if (Option.isNone(spent)) {
        return yield* Effect.fail(refuse("nonce-unknown", "Unknown or already-used nonce"));
      }
      if (DateTime.isGreaterThan(yield* DateTime.now, spent.value.value.expiresAt)) {
        return yield* Effect.fail(refuse("nonce-expired", "Nonce has expired"));
      }

      return undefined;
    });

    const verify = Effect.fnUntraced(function* (issuer: TokenIssuer, token: string, nonce: string) {
      const hex = yield* sha256(nonce);
      return yield* verifyIdToken(token, {
        provider: issuer.id,
        jwksEndpoint: issuer.jwksEndpoint,
        issuer: issuer.issuer,
        audience: issuer.clientId,
        nonce: options.nonceClaims(nonce, hex),
      }).pipe(
        OutboundHttp.provide(outbound),
        Effect.mapError((error) => refuse("token-invalid", error.message, error)),
      );
    });

    /** The user already linked to the token's subject. */
    const linkedUser = Effect.fnUntraced(function* (
      store: typeof OAuthAccountStore.Service,
      provider: string,
      subject: string,
    ) {
      const link = yield* store.get(provider, subject);
      if (Option.isNone(link)) return Option.none<Types.User>();
      const user = yield* users.get(link.value.userId);

      return Option.isSome(user) ? user : yield* Effect.fail(unavailable());
    });

    /** The user the provider's verified email names, created when nobody holds the address. */
    const userByEmail = Effect.fnUntraced(function* (claims: Types.JsonObject, email: string) {
      const found = yield* findIdentifierOwner(identifiers, users.get, "email", email, unavailable);
      if (Option.isSome(found) && !options.autoLink) {
        return yield* Effect.fail(refuse("email-in-use", "This email is already in use"));
      }
      const { name, picture } = claims;
      const user = yield* userForProvenEmail(
        firstProof,
        found,
        email,
        (identifier) =>
          userStore.createUser({
            ...(Predicate.isString(name) && { name }),
            ...(Predicate.isString(picture) && { image: picture }),
            identifier,
          }),
        () => refuse("email-in-use", "This email is already in use"),
      );

      return { user, isNewUser: Option.isNone(found) };
    });

    const requireEmail = (claims: Types.JsonObject) =>
      Effect.mapError(Effect.fromOption(attestedEmail(claims)), () =>
        refuse("email-unverified", "The identity provider did not attest a verified email address"),
      );

    /** As {@link userByEmail}, for a service that links users to the provider's subject. */
    const userBySubject = Effect.fnUntraced(function* (
      store: typeof OAuthAccountStore.Service,
      provider: string,
      claims: Types.JsonObject,
    ) {
      const subject = claims["sub"];
      if (!Predicate.isString(subject) || String.isEmpty(subject)) {
        return yield* Effect.fail(refuse("token-invalid", "id_token has no sub"));
      }
      const linked = yield* linkedUser(store, provider, subject);
      if (Option.isSome(linked)) return { user: linked.value, isNewUser: false };
      const email = yield* requireEmail(claims);
      const named = yield* userByEmail(claims, email);
      yield* linkSubject(store, {
        id: yield* crypto.uuidV4(),
        provider,
        subject,
        userId: named.user.id,
        email,
      });

      return named;
    });

    return {
      createNonce: Effect.gen(function* () {
        const nonce = yield* generateNonce.pipe(
          Effect.provideService(SecureRandom.SecureRandom, crypto),
        );
        const expiresAt = DateTime.add(yield* DateTime.now, { milliseconds: nonceTtlMs });
        yield* nonceStore.create(yield* hashNonce(nonce), expiresAt);

        return nonce;
      }),
      signIn: Effect.fnUntraced(function* (issuer: TokenIssuer, token: string, nonce: string) {
        yield* spendNonce(nonce);
        const claims = yield* verify(issuer, token, nonce);
        const { isNewUser, user } = yield* links === undefined
          ? Effect.flatMap(requireEmail(claims), (email) => userByEmail(claims, email))
          : userBySubject(links, issuer.id, claims);
        const issued = yield* sessionOrChallenge(sessions, checkSecondFactor, user, options.method);

        return { user, ...issued, isNewUser, claims } satisfies SignInResult;
      }),
    };
  });
