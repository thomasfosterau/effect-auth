/**
 * The first proof of an address: before a flow verifies an unverified email
 * identifier on a proof, it clears the account's password and other credentials
 * and phone numbers and revokes its sessions, so the prover alone holds the
 * account. Issued JWTs expire on their own.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";
import type { Identifier, IdentifierStore } from "./Identifier.ts";
import type { EmailPasswordStore } from "./email/EmailPassword.ts";
import type { SessionService } from "./SessionService.ts";
import type * as Types from "./Types.ts";
import {
  type CreateUserResult,
  createUserWithIdentifier,
  type NewUserIdentifier,
} from "./UserStore.ts";
import {
  deleteCredentials,
  type UserCredentialStores,
  userCredentialStores,
} from "./UserCredentials.ts";
import { definedKeys } from "./DefinedKeys.ts";

/**
 * The credential and token stores {@link proveAddress} sweeps on a first
 * proof, each through its per-user delete (`UserCredentials.ts`, which
 * deleting a user shares): every one but the email verifications, which went
 * to the address being proven. Each is optional: an app without passkeys
 * provides no `CredentialStore`, and its absence means the account cannot
 * hold that kind of credential.
 */
export type FirstProofCredentials = Omit<UserCredentialStores, "emailVerifications">;

/** The services {@link proveAddress} writes through, resolved by the caller. */
export interface FirstProofServices extends FirstProofCredentials {
  readonly identifiers: typeof IdentifierStore.Service;
  readonly passwords: Pick<typeof EmailPasswordStore.Service, "clearPasswordHash">;
  readonly sessions: Pick<
    typeof SessionService.Service,
    "invalidateUserSessions" | "revokeOtherSessions"
  >;
}

/**
 * The {@link FirstProofServices} over the caller's `base` services and the
 * credential stores present in the context. A caller resolves it where it
 * resolves its other stores (at layer construction) and passes it to every
 * {@link proveAddress} it makes.
 */
export const firstProofServices = (
  base: Omit<FirstProofServices, keyof FirstProofCredentials>,
): Effect.Effect<FirstProofServices> =>
  Effect.map(userCredentialStores, ({ emailVerifications: _sentToTheProver, ...stores }) =>
    definedKeys({ ...base, ...stores }),
  );

/**
 * Remove every phone identifier `userId` holds: whoever added one could sign
 * in by phone code. A verified one proves only that someone held the number,
 * and until this proof that someone may be the squatter; the prover adds
 * their own number again.
 */
const removePhones = (
  identifiers: typeof IdentifierStore.Service,
  userId: string,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.flatMap(identifiers.listByUser(userId), (held) =>
    Effect.forEach(
      held.filter((identifier) => identifier.type === "phone"),
      (phone) => identifiers.delete(phone.id),
      { concurrency: 1, discard: true },
    ),
  );

/**
 * Remove every credential and pending grant `userId` holds other than its
 * password, phone identifiers and sessions. The email verifications went to
 * the prover's address, so the calling context's store of them is left out.
 */
const removeCredentials = (credentials: FirstProofCredentials, userId: string) =>
  deleteCredentials(
    { ...credentials, emailVerifications: { deleteByUserId: () => Effect.void } },
    userId,
  );

/**
 * Promote `identifier` to verified. When it is not verified yet, first clear
 * its account's password, remove its phone identifiers and its
 * other credentials and pending grants (the {@link FirstProofCredentials}
 * the caller passes: OIDC-provider tokens, consents and codes, device grants,
 * one-time tokens, password-reset and email-change tokens) and revoke its sessions,
 * last, so a session minted with a credential before its removal goes too;
 * the caller mints the prover's session (and, for OAuth, creates the link
 * being made now) afterwards. A prover who presented the proof over one of
 * the account's sessions (an invitation accepted while signed in) passes that
 * session's stored id (the token's digest, as `validateSession` answers it) as
 * `proverSessionId`, and it alone survives. An identifier that is already
 * verified is promoted with nothing removed. Returns what `setVerified`
 * returns (`None` when the identifier was deleted meanwhile).
 */
export const proveAddress = (
  services: FirstProofServices,
  identifier: Identifier,
  proverSessionId?: string,
): Effect.Effect<Option.Option<Identifier>, Errors.AuthError> =>
  Effect.gen(function* () {
    if (!identifier.verified) {
      yield* services.passwords.clearPasswordHash(identifier.userId);
      yield* removePhones(services.identifiers, identifier.userId);
      yield* removeCredentials(services, identifier.userId);
      yield* proverSessionId === undefined
        ? services.sessions.invalidateUserSessions(identifier.userId)
        : services.sessions.revokeOtherSessions(identifier.userId, proverSessionId);
    }
    return yield* services.identifiers.setVerified(identifier.id, yield* DateTime.now);
  });

/**
 * The user a proof of `email` signs in, given what `findIdentifierOwner`
 * found for it. An owner is returned, its address first promoted through
 * {@link proveAddress} when it is unverified. With no owner, `create` makes a
 * user holding the address already verified, and `taken` is the flow's error
 * when another user claims the address meanwhile.
 */
export const userForProvenEmail = <E, R, E2>(
  services: FirstProofServices,
  found: Option.Option<{ readonly identifier: Identifier; readonly user: Types.User }>,
  email: string,
  create: (identifier: NewUserIdentifier) => Effect.Effect<CreateUserResult, E, R>,
  taken: () => E2,
): Effect.Effect<Types.User, E | E2 | Errors.AuthError, R> =>
  Effect.gen(function* () {
    if (Option.isSome(found)) {
      const { identifier, user } = found.value;
      if (!identifier.verified) yield* proveAddress(services, identifier);
      return user;
    }
    const verifiedAt = yield* DateTime.now;
    const created = yield* createUserWithIdentifier(
      services.identifiers,
      { type: "email", value: email, verified: true, verifiedAt },
      create,
    ).pipe(Effect.catchTag("IdentifierTakenError", () => Effect.fail(taken())));

    return created.user;
  });
