/**
 * Deleting a user deletes what they hold: {@link purgeUser} removes the user's
 * credentials and tokens, the codes and links sent to their addresses, then the
 * sessions, the organization memberships, the identifiers and last the user
 * row, refusing first a last owner of an organization with other members.
 * Every path that deletes a user goes through it; {@link userPurgeStores}
 * resolves the optional stores.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import { definedKeys } from "./DefinedKeys.ts";
import { type EmailOtpPurpose, EmailOtpStore } from "./email/EmailOtp.ts";
import * as Errors from "./Errors.ts";
import type { Identifier, IdentifierStore } from "./Identifier.ts";
import { MagicLinkStore } from "./MagicLink.ts";
import {
  MemberStore,
  OrganizationOwnerRole,
  OrganizationStore,
  TeamStore,
} from "./Organization.ts";
import { deleteMembershipFrom } from "./organization/Shared.ts";
import { activeOwners } from "./OrganizationOwners.ts";
import { type PhoneOtpPurpose, PhoneOtpStore } from "./PhoneOtp.ts";
import {
  deleteCredentials,
  type UserCredentialStores,
  userCredentialStores,
} from "./UserCredentials.ts";

/**
 * The stores that key a pending sign-in proof by address rather than by user:
 * a magic link or a one-time code sent to an address the deleted user held.
 * Left in place, it would still be redeemable once the address is claimed
 * again, and sign its holder into the new account.
 */
export interface AddressProofStores {
  readonly magicLinks?: Pick<typeof MagicLinkStore.Service, "deleteByEmail">;
  readonly emailOtps?: Pick<typeof EmailOtpStore.Service, "delete">;
  readonly phoneOtps?: Pick<typeof PhoneOtpStore.Service, "delete">;
}

/** Every stored purpose of a code, so the purge leaves none behind. */
const emailOtpPurposes = Record.keys({
  "sign-in": true,
  "email-verification": true,
  "forget-password": true,
} satisfies Record<EmailOtpPurpose, true>);
const phoneOtpPurposes = Record.keys({
  "sign-in": true,
  "phone-verification": true,
} satisfies Record<PhoneOtpPurpose, true>);

/**
 * The member store and the owner role, when the app has organizations: the
 * purge deletes the user's memberships and refuses to remove an organization's
 * last owner. `teams` clears the team memberships under them, and
 * `organizations` names an organization in the refusal; one is absent only
 * where the app does not provide that store.
 */
export interface MembershipStores {
  readonly memberships?: {
    readonly members: Pick<
      typeof MemberStore.Service,
      "listMembersByUser" | "listMembersByOrganization" | "deleteMember"
    >;
    readonly teams: Option.Option<
      Pick<typeof TeamStore.Service, "listTeamsForMember" | "removeTeamMember">
    >;
    readonly organizations: Option.Option<
      Pick<typeof OrganizationStore.Service, "getOrganizationById">
    >;
    readonly ownerRole: string;
  };
}

/** The stores {@link purgeUser} clears that are present in the context. */
export type UserPurgeStores = UserCredentialStores & AddressProofStores & MembershipStores;

/**
 * The {@link UserPurgeStores} present in the context. A service resolves it at
 * layer construction; {@link purgeUser} and {@link ensureUserRemovable}
 * resolve it again on the call, so a store merged beside or after the service
 * is purged too.
 */
export const userPurgeStores: Effect.Effect<UserPurgeStores> = Effect.map(
  Effect.all(
    {
      credentials: userCredentialStores,
      magicLinks: Effect.serviceOption(MagicLinkStore),
      emailOtps: Effect.serviceOption(EmailOtpStore),
      phoneOtps: Effect.serviceOption(PhoneOtpStore),
      members: Effect.serviceOption(MemberStore),
      teams: Effect.serviceOption(TeamStore),
      organizations: Effect.serviceOption(OrganizationStore),
      ownerRole: OrganizationOwnerRole,
    },
    { concurrency: 1 },
  ),
  (found) =>
    definedKeys({
      ...found.credentials,
      magicLinks: Option.getOrUndefined(found.magicLinks),
      emailOtps: Option.getOrUndefined(found.emailOtps),
      phoneOtps: Option.getOrUndefined(found.phoneOtps),
      memberships: Option.getOrUndefined(
        Option.map(found.members, (members) => ({
          members,
          teams: found.teams,
          organizations: found.organizations,
          ownerRole: found.ownerRole,
        })),
      ),
    }),
);

/** `built`, completed with the stores the calling context adds to it. */
const withCurrentStores = <S extends UserPurgeStores>(built: S): Effect.Effect<S> =>
  Effect.map(userPurgeStores, (current) => {
    const memberships =
      built.memberships === undefined || current.memberships === undefined
        ? (built.memberships ?? current.memberships)
        : {
            ...built.memberships,
            teams: Option.orElse(
              built.memberships.teams,
              () => current.memberships?.teams ?? Option.none(),
            ),
            organizations: Option.orElse(
              built.memberships.organizations,
              () => current.memberships?.organizations ?? Option.none(),
            ),
          };
    return { ...current, ...built, ...(memberships !== undefined && { memberships }) };
  });

/**
 * Refuse to delete `userId` while they are the last active owner of an
 * organization that still has other members, naming the first such
 * organization. Run it before anything is deleted, so a refusal leaves the
 * account whole. The check and the deletion are separate reads: an owner
 * removed concurrently can still leave an organization ownerless.
 */
export const ensureUserRemovable = (
  stores: UserPurgeStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError | Errors.LastOrganizationOwnerError> =>
  Effect.flatMap(withCurrentStores(stores), (all) => refuseLastOwner(all, userId));

const refuseLastOwner = (
  stores: MembershipStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError | Errors.LastOrganizationOwnerError> => {
  const { memberships } = stores;
  if (memberships === undefined) return Effect.void;
  const { members, organizations, ownerRole } = memberships;
  return Effect.gen(function* () {
    const owned = activeOwners(yield* members.listMembersByUser(userId), ownerRole);
    yield* Effect.forEach(
      owned,
      (membership) =>
        Effect.gen(function* () {
          const others = Array.filter(
            yield* members.listMembersByOrganization(membership.organizationId),
            (member) => member.userId !== userId,
          );
          if (
            Array.isReadonlyArrayEmpty(others) ||
            Array.isReadonlyArrayNonEmpty(activeOwners(others, ownerRole))
          ) {
            return yield* Effect.void;
          }
          const organization = Option.isSome(organizations)
            ? yield* organizations.value.getOrganizationById(membership.organizationId)
            : Option.none();
          const name = Option.match(organization, {
            onNone: () => membership.organizationId,
            onSome: (found) => found.name,
          });
          return yield* new Errors.LastOrganizationOwnerError({
            message: `This user is the last owner of the organization '${name}', which has other members; transfer its ownership first`,
            organizationId: membership.organizationId,
          });
        }),
      { concurrency: 1, discard: true },
    );
  });
};

/** Delete every organization membership of `userId`, with its team memberships. */
const deleteMemberships = (
  stores: MembershipStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError> => {
  const { memberships } = stores;
  if (memberships === undefined) return Effect.void;
  const { members, teams } = memberships;
  return Effect.flatMap(members.listMembersByUser(userId), (held) =>
    Effect.forEach(held, (member) => deleteMembershipFrom(members, teams, member), {
      concurrency: 1,
      discard: true,
    }),
  );
};

/**
 * Delete the unspent magic links and one-time codes sent to `identifier`'s
 * address. The codes' failure budgets stay: they belong to the
 * address, not to the account, and a deletion must not reset them.
 */
const deleteAddressProofs = (
  stores: AddressProofStores,
  identifier: Identifier,
): Effect.Effect<void, Errors.AuthError> => {
  const { magicLinks, emailOtps, phoneOtps } = stores;
  if (identifier.type === "email") {
    return Effect.all(
      [
        magicLinks === undefined ? Effect.void : magicLinks.deleteByEmail(identifier.value),
        emailOtps === undefined
          ? Effect.void
          : Effect.forEach(
              emailOtpPurposes,
              (purpose) => emailOtps.delete(identifier.value, purpose),
              {
                concurrency: 1,
                discard: true,
              },
            ),
      ],
      { concurrency: 1, discard: true },
    );
  }
  if (identifier.type === "phone" && phoneOtps !== undefined) {
    return Effect.forEach(
      phoneOtpPurposes,
      (purpose) => phoneOtps.delete(identifier.value, purpose),
      {
        concurrency: 1,
        discard: true,
      },
    );
  }
  return Effect.void;
};

/** What {@link purgeUser} writes through. */
export interface UserPurgeServices extends UserPurgeStores {
  /** `None` only where users hold no identifiers (anonymous users). */
  readonly identifiers: Option.Option<
    Pick<typeof IdentifierStore.Service, "listByUser" | "deleteByUser">
  >;
  /** Revoke every session of the user (`SessionService.invalidateUserSessions`). */
  readonly revokeSessions: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  /** Delete the user row. */
  readonly deleteUser: (userId: string) => Effect.Effect<void, Errors.AuthError>;
}

/**
 * Delete `userId` and everything the account holds: its credentials and
 * tokens (`deleteCredentials`), the unspent magic links and one-time codes
 * sent to its addresses, then its sessions, then its organization and team
 * memberships, then its identifiers (releasing its addresses and handles),
 * and the user row last. A user who is the last active owner of an
 * organization with other members is refused first
 * ({@link ensureUserRemovable}), with nothing deleted.
 *
 * The steps run in order in the caller's fiber, so the user row goes only
 * once everything else has: a failure part-way leaves the user (with part of
 * what it held removed), never rows that name a user who no longer exists,
 * and the call can be retried, since every step is idempotent. The stores
 * see no transaction of their own; an app whose stores share one
 * (`effect/sql`'s `sql.withTransaction`, a drizzle Effect driver's
 * `db.transaction`) wraps the deleting call in it to make the purge atomic.
 */
export const purgeUser = (
  built: UserPurgeServices,
  userId: string,
): Effect.Effect<void, Errors.AuthError | Errors.LastOrganizationOwnerError> =>
  Effect.gen(function* () {
    const services = yield* withCurrentStores(built);
    yield* refuseLastOwner(services, userId);
    yield* deleteCredentials(services, userId);
    const { identifiers } = services;
    if (Option.isSome(identifiers)) {
      yield* Effect.forEach(
        yield* identifiers.value.listByUser(userId),
        (identifier) => deleteAddressProofs(services, identifier),
        { concurrency: 1, discard: true },
      );
    }
    yield* services.revokeSessions(userId);
    yield* deleteMemberships(services, userId);
    if (Option.isSome(identifiers)) yield* identifiers.value.deleteByUser(userId);
    yield* services.deleteUser(userId);
  });
