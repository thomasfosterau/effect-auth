import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { IdentifierStore } from "../Identifier.ts";
import { EmailPasswordStore } from "../email/EmailPassword.ts";
import { firstProofServices, proveAddress } from "../FirstProof.ts";
import { randomBase64UrlToken } from "../RandomToken.ts";
import { SessionService } from "../SessionService.ts";
import { tokenHasher, tokenMatcher } from "../TokenHash.ts";
import { normalizeEmail } from "../Normalize.ts";
import { lifetime } from "../Lifetime.ts";
import { SecureRandom } from "effect/crypto";
import {
  OrganizationError,
  type Organization,
  type Member,
  missingPermission,
  type Invitation,
} from "./Model.ts";
import { OrganizationStore, MemberStore, InvitationStore } from "./Stores.ts";
import { idGenerator, getOrganizationOrFail, invitationsTo } from "./Shared.ts";
import { MembershipService } from "./Memberships.ts";

/**
 * Configuration of {@link InvitationService}.
 *
 * @since 0.21.0
 * @category models
 */
export interface InvitationConfig {
  /**
   * Maximum number of pending, unexpired invitations per organization
   * (default: 100). `inviteMember`, and a resend that revives an expired
   * invitation, refuse past it.
   */
  readonly pendingInvitationLimit?: number;
  /**
   * Minimum time in milliseconds between two invitation emails from one
   * organization to one address (default: 60 seconds; `0` turns it off).
   * It covers `resendInvitation` and a fresh `inviteMember` after a
   * cancellation alike; a send inside it fails with `ResendTooSoonError`.
   */
  readonly invitationResendCooldown?: Duration.Input;
  /** Invitation lifetime (a number is milliseconds; default `"48 hours"`) */
  readonly invitationExpiresIn?: Duration.Input;
  /**
   * Invitation email delivery. The email's link carries `delivery.token`,
   * the invitation's secret, which the invitee presents to accept or reject
   * it; the token is never stored and is handed to nothing else.
   * Without this callback no token can reach an invitee, so
   * `inviteMember` and `resendInvitation` refuse.
   */
  readonly sendInvitationEmail?: (
    delivery: InvitationDelivery,
  ) => Effect.Effect<void, OrganizationError>;
}

/**
 * Input for inviting a member by email
 */
export interface InviteMemberInput {
  readonly email: string;
  readonly role: string;
}

/**
 * What {@link InvitationConfig.sendInvitationEmail} delivers: the stored
 * invitation, its organization, and the raw secret token for the link.
 */
export interface InvitationDelivery {
  readonly invitation: Invitation;
  readonly organization: Organization;
  /** The invitation's secret token (256 bits, base64url); put it in the link. */
  readonly token: string;
}

/**
 * The invitee's answer to an invitation: its id and, unless the user's
 * matching email identifier is verified, the secret token the invitation
 * email carried.
 */
export interface InvitationResponseInput {
  readonly invitationId: string;
  /**
   * The invitation email's secret token. Omit it to answer from a verified
   * matching email identifier (an in-app "pending invitations" list); an
   * unverified one needs the token, which is then its first proof.
   */
  readonly token?: string;
}

/**
 * Input for accepting an invitation.
 */
export interface AcceptInvitationInput extends InvitationResponseInput {
  /**
   * The stored id (the token's digest, as `validateSession` answers it) of
   * the session the acceptance arrives over. When the
   * token is the first proof of the invited address (the account's matching
   * email identifier is unverified), every other session of the account is
   * revoked and this one kept; without it, all are revoked.
   */
  readonly currentSessionId?: string;
}

/**
 * What accepting an invitation answers: the membership it created and the
 * invitation as stored after the answer (status `accepted`). The invitation
 * comes back here because the invitee cannot read it through
 * `listInvitations`, which takes `invitation:create`.
 */
export interface AcceptedInvitation {
  readonly member: Member;
  readonly invitation: Invitation;
}

/**
 * Invitations to join an organization by email.
 *
 * @since 0.21.0
 * @category services
 */
export class InvitationService extends Context.Service<
  InvitationService,
  {
    /**
     * Invite a user (by email) to the organization. Requires the
     * `invitation:create` permission, a `role` the organization defines, and
     * that the inviter holds every permission that role carries (no granting
     * beyond your own permissions). Rejects duplicate pending invitations for
     * the same email + organization and enforces `membershipLimit` and
     * `pendingInvitationLimit`. Fails with `ResendTooSoonError` inside
     * `invitationResendCooldown` of the organization's last email to the
     * address. Mints the invitation's secret token, stores its digest and
     * hands the raw token to `sendInvitationEmail`, which must be configured.
     */
    readonly inviteMember: (
      inviterId: string,
      organizationId: string,
      input: InviteMemberInput,
    ) => Effect.Effect<
      Invitation,
      OrganizationError | Errors.ResendTooSoonError | Errors.AuthError
    >;

    /**
     * Accept a pending invitation with the secret token its email carried,
     * or by id alone from a verified matching email identifier:
     * the invitation must be pending and unexpired, a token must
     * match its digest (a wrong token answers "Invitation not found"), and it
     * must be addressed to one of the user's email identifiers (without a
     * token, a verified one; anyone else is told "Invitation not found").
     * Its inviter must still be an active member holding `invitation:create`
     * and every permission of the invitation's role, so an invitation does
     * not outlive its inviter's demotion or removal.
     * Creates the membership and marks the invitation accepted.
     *
     * The token proves the address, so acceptance works for apps that run
     * without email verification. When the matching identifier is not
     * verified yet, the token is its first proof: like a magic link or an
     * email OTP, the account's password is cleared and its other
     * sessions are revoked (all of them without `currentSessionId`) before
     * the identifier is marked verified, so whoever signed up with the
     * address unproven no longer holds the account.
     *
     * Answers the new membership with the accepted invitation.
     */
    readonly acceptInvitation: (
      userId: string,
      input: AcceptInvitationInput,
    ) => Effect.Effect<AcceptedInvitation, OrganizationError | Errors.AuthError>;

    /**
     * Reject a pending invitation addressed to one of the user's email
     * identifiers, with the secret token its email carried or, without one,
     * from a verified matching identifier: declining is the addressee's act
     * too, so the id alone rejects nothing for anyone else.
     */
    readonly rejectInvitation: (
      userId: string,
      input: InvitationResponseInput,
    ) => Effect.Effect<Invitation, OrganizationError | Errors.AuthError>;

    /**
     * Cancel a pending invitation. The canceler needs the `invitation:cancel`
     * permission in the invitation's organization, checked before anything
     * else: an unknown id, a stranger and a member without it get the
     * same `OrganizationError`, and only a permitted member learns that the
     * invitation is no longer pending.
     */
    readonly cancelInvitation: (
      cancelerId: string,
      invitationId: string,
    ) => Effect.Effect<Invitation, OrganizationError | Errors.AuthError>;

    /**
     * Resend a pending invitation: the same row and id, a fresh secret token
     * (the link sent earlier stops working), its `expiresAt` pushed out by the
     * configured invitation TTL from now, and `sendInvitationEmail` invoked
     * again. Requires the `invitation:create` permission, like issuing one,
     * checked before anything else: an unknown id, a stranger and a
     * member without it get the same `OrganizationError`. A permitted member's
     * accepted, rejected or canceled invitation is refused with an
     * `OrganizationError` rather than silently re-issued. The actor must hold
     * every permission of the invitation's role and becomes its `inviterId`;
     * reviving an expired invitation counts against `pendingInvitationLimit`,
     * and a resend inside `invitationResendCooldown` fails with
     * `ResendTooSoonError`.
     */
    readonly resendInvitation: (
      actorId: string,
      invitationId: string,
    ) => Effect.Effect<
      Invitation,
      OrganizationError | Errors.ResendTooSoonError | Errors.AuthError
    >;

    /**
     * List all invitations for an organization (any status). Requires the
     * `invitation:create` permission, as issuing one does: the list
     * carries every invitee's email, role and inviter. A non-member, a
     * member without the permission and an organization that does not exist
     * are refused with the same `OrganizationError`, so the refusal does not
     * tell which organization ids exist.
     */
    readonly listInvitations: (
      actorId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, OrganizationError | Errors.AuthError>;

    /**
     * List pending, unexpired invitations addressed to an email.
     */
    readonly listUserInvitations: (
      email: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, Errors.AuthError>;

    /**
     * List the pending, unexpired invitations addressed to `userId`'s own
     * *verified* email identifiers: what an in-app "pending
     * invitations" list shows, and exactly the invitations the user may
     * answer by id without the emailed token. An unverified email
     * identifier contributes nothing, since holding it proves nothing about
     * the address; its invitations stay reachable through the emailed link.
     * Invitations are returned as stored, `tokenHash` included: the HTTP tier
     * never puts the digest on the wire.
     */
    readonly listInvitationsForUser: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, Errors.AuthError>;
  }
>()("@effect-auth/InvitationService") {
  /**
   * Construct a Layer providing this service.
   *
   * Accepting an invitation is a first proof of the invited address, which
   * clears an unproven account's password, credentials and sessions; hence
   * `IdentifierStore`, `EmailPasswordStore` and `SessionService`.
   *
   * @since 0.21.0
   */
  static readonly layer = (config: InvitationConfig = {}) =>
    Layer.effect(InvitationService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Create the invitation service.
 */
const make = (config: InvitationConfig) =>
  Effect.gen(function* () {
    const pendingInvitationLimit = config.pendingInvitationLimit ?? 100;
    const invitationResendCooldown = yield* lifetime(
      "OrganizationConfig.invitationResendCooldown",
      "1 minute",
      config.invitationResendCooldown,
      { allowZero: true },
    );
    const invitationExpiresIn = yield* lifetime(
      "OrganizationConfig.invitationExpiresIn",
      "48 hours",
      config.invitationExpiresIn,
    );

    const memberships = yield* MembershipService;
    const organizations = yield* OrganizationStore;
    const members = yield* MemberStore;
    const invitations = yield* InvitationStore;
    const hashToken = yield* tokenHasher;
    const matchesToken = yield* tokenMatcher;
    const identifiers = yield* IdentifierStore;
    const passwords = yield* EmailPasswordStore;
    const sessions = yield* SessionService;
    const firstProof = yield* firstProofServices({ identifiers, passwords, sessions });
    const crypto = yield* SecureRandom.SecureRandom;
    const generateId = yield* idGenerator;

    /** Enforce the per-organization cap on pending, unexpired invitations. */
    const ensureInvitationCapacity = (organizationId: string, now: DateTime.Utc) =>
      Effect.gen(function* () {
        const stored = yield* invitations.listInvitationsByOrganization(organizationId);
        const pending = Array.filter(
          stored,
          (invitation) =>
            invitation.status === "pending" && DateTime.isGreaterThan(invitation.expiresAt, now),
        );
        if (pending.length >= pendingInvitationLimit) {
          return yield* new OrganizationError({
            message: "Organization has reached its pending invitation limit",
          });
        }
        return yield* Effect.void;
      });

    /**
     * Refuse an invitation email sent inside `invitationResendCooldown` of
     * the organization's last one to the address, whatever that invitation's
     * status, so cancelling and re-inviting does not bypass it.
     */
    const ensureInvitationCooldown = (
      earlier: ReadonlyArray<Invitation>,
      organizationId: string,
      now: DateTime.Utc,
    ) => {
      const lastSent = Array.reduce(earlier, Number.NEGATIVE_INFINITY, (latest, invitation) =>
        invitation.organizationId === organizationId
          ? Math.max(latest, DateTime.toEpochMillis(invitation.sentAt ?? invitation.createdAt))
          : latest,
      );
      const wait = lastSent + invitationResendCooldown - DateTime.toEpochMillis(now);
      return invitationResendCooldown > 0 && wait > 0
        ? Effect.fail(
            new Errors.ResendTooSoonError({
              message: "An invitation was sent to this address too recently; try again later",
              retryAfter: Duration.millis(wait),
            }),
          )
        : Effect.void;
    };

    /**
     * Refuse an acceptance whose inviter could no longer issue it: they must
     * still be an active member holding `invitation:create` and every
     * permission of the invitation's role.
     */
    const requireInviterStillGrants = (invitation: Invitation) =>
      Effect.gen(function* () {
        const stale = new OrganizationError({
          message: "This invitation is no longer valid; ask for a new one",
        });
        const inviter = yield* memberships
          .requirePermission(invitation.inviterId, invitation.organizationId, "invitation:create")
          .pipe(Effect.catchTag("OrganizationError", () => Effect.fail(stale)));
        yield* memberships
          .requireGrant(invitation.organizationId, inviter, invitation.role)
          .pipe(Effect.catchTag("OrganizationError", () => Effect.fail(stale)));
      });

    /**
     * Mint an invitation's secret token and deliver it, returning the digest
     * to store. Refuses when no `sendInvitationEmail` is configured: the token
     * would reach nobody, and the invitation could never be accepted.
     */
    const issueInvitationToken = Effect.fn("issueInvitationToken")(function* () {
      const send = config.sendInvitationEmail;
      if (send === undefined) {
        return yield* new OrganizationError({
          message: "Invitations are not enabled: configure sendInvitationEmail",
        });
      }
      const token = yield* randomBase64UrlToken(crypto);

      const deliver = (invitation: Invitation, organization: Organization) =>
        send({ invitation, organization, token });
      return { tokenHash: yield* hashToken(token), deliver };
    });

    /** The pending, unexpired invitations addressed to `email`. */
    const pendingInvitationsTo = (email: string) =>
      Effect.gen(function* () {
        const addressed = yield* invitationsTo(invitations, email);
        const now = yield* DateTime.now;

        return addressed.filter(
          (invitation) =>
            invitation.status === "pending" && DateTime.isGreaterThan(invitation.expiresAt, now),
        );
      });

    /**
     * The proof an answer to `invitation` brings, with the user's email
     * identifier it is addressed to (if any). With a token, the token: it
     * must match the stored digest, and a mismatch answers "not found", so
     * the id alone confirms nothing. Without one, a verified matching
     * identifier is the proof: a user the invitation is not addressed
     * to still learns nothing ("not found"), and an unverified match is told
     * to bring the token, which then serves as the address's first proof.
     */
    const proveAnswer = (
      found: Option.Option<Invitation>,
      input: InvitationResponseInput,
      userId: string,
    ) =>
      Effect.gen(function* () {
        if (Option.isNone(found)) {
          return yield* new OrganizationError({ message: "Invitation not found" });
        }
        const invitation = found.value;
        const email = normalizeEmail(invitation.email);
        const identifier = Array.findFirst(
          yield* identifiers.listByUser(userId),
          (id) => id.type === "email" && id.value === email,
        );
        const proved =
          input.token === undefined
            ? Option.isSome(identifier)
            : yield* matchesToken(input.token, invitation.tokenHash);
        if (!proved) {
          return yield* new OrganizationError({ message: "Invitation not found" });
        }
        if (input.token === undefined && Option.exists(identifier, (id) => !id.verified)) {
          return yield* new OrganizationError({
            message:
              "Answering an invitation without its emailed token takes a verified email address",
          });
        }

        return { invitation, identifier };
      });

    /**
     * Load a pending invitation the user answers, with its secret token or
     * from a verified matching address ({@link proveAnswer}): it must be
     * addressed to one of `userId`'s email identifiers, which is returned
     * with it. Enforces expiry.
     */
    const getPendingInvitationFor = (input: InvitationResponseInput, userId: string) =>
      Effect.gen(function* () {
        const { invitation, identifier } = yield* proveAnswer(
          yield* invitations.getInvitation(input.invitationId),
          input,
          userId,
        );
        if (invitation.status !== "pending") {
          return yield* new OrganizationError({ message: "Invitation is no longer pending" });
        }
        if (Option.isNone(identifier)) {
          return yield* new OrganizationError({
            message: "This invitation is addressed to a different email",
          });
        }
        if (DateTime.isGreaterThan(yield* DateTime.now, invitation.expiresAt)) {
          return yield* new OrganizationError({ message: "Invitation has expired" });
        }

        return { invitation, identifier: identifier.value };
      });

    return InvitationService.of({
      inviteMember: Effect.fn("InvitationService.inviteMember")(function* (
        inviterId: string,
        organizationId: string,
        input: InviteMemberInput,
      ) {
        const inviter = yield* memberships.requirePermission(
          inviterId,
          organizationId,
          "invitation:create",
        );
        const organization = yield* getOrganizationOrFail(organizations, organizationId);
        yield* memberships.requireGrant(organizationId, inviter, input.role);
        yield* memberships.ensureCapacity(organizationId);

        const email = normalizeEmail(input.email);

        const existingInvitations = yield* invitationsTo(invitations, email);
        const now = yield* DateTime.now;
        const duplicate = existingInvitations.find(
          (invitation) =>
            invitation.organizationId === organizationId &&
            invitation.status === "pending" &&
            DateTime.isGreaterThan(invitation.expiresAt, now),
        );
        if (duplicate) {
          return yield* new OrganizationError({
            message: "A pending invitation already exists for this email",
          });
        }
        yield* ensureInvitationCapacity(organizationId, now);
        yield* ensureInvitationCooldown(existingInvitations, organizationId, now);

        const { tokenHash, deliver } = yield* issueInvitationToken();
        const invitation: Invitation = {
          id: yield* generateId(),
          organizationId,
          email,
          tokenHash,
          role: input.role,
          status: "pending",
          inviterId,
          expiresAt: DateTime.add(now, { milliseconds: invitationExpiresIn }),
          createdAt: now,
          sentAt: now,
        };

        const created = yield* invitations.createInvitation(invitation);
        yield* deliver(created, organization);

        return created;
      }),

      acceptInvitation: Effect.fn("InvitationService.acceptInvitation")(function* (
        userId: string,
        input: AcceptInvitationInput,
      ) {
        const { invitation, identifier } = yield* getPendingInvitationFor(input, userId);
        yield* requireInviterStillGrants(invitation);

        const existingMember = yield* members.getMember(invitation.organizationId, userId);
        if (Option.isSome(existingMember)) {
          return yield* new OrganizationError({
            message: "You are already a member of this organization",
          });
        }

        yield* memberships.ensureCapacity(invitation.organizationId);

        // The token proves the address. For an unverified identifier
        // it is the first proof, so it goes through proveAddress: the
        // password an unproven sign-up set is cleared and every session but
        // the prover's is revoked before the address counts as verified.
        // An answer without the token arrives only from a verified
        // identifier, so it never reaches proveAddress.
        if (!identifier.verified) {
          yield* proveAddress(firstProof, identifier, input.currentSessionId);
        }

        const member = yield* memberships.createMembership(
          invitation.organizationId,
          userId,
          invitation.role,
        );
        const accepted = yield* invitations.updateInvitation({ ...invitation, status: "accepted" });

        return { member, invitation: accepted };
      }),

      rejectInvitation: Effect.fn("InvitationService.rejectInvitation")(function* (
        userId: string,
        input: InvitationResponseInput,
      ) {
        const { invitation } = yield* getPendingInvitationFor(input, userId);
        return yield* invitations.updateInvitation({ ...invitation, status: "rejected" });
      }),

      cancelInvitation: Effect.fn("InvitationService.cancelInvitation")(function* (
        cancelerId: string,
        invitationId: string,
      ) {
        // The permission first: an unknown id, a stranger and a member
        // without it are refused alike, and only a permitted member learns
        // that an invitation is no longer pending.
        const foundInvitation = yield* invitations.getInvitation(invitationId);
        if (Option.isNone(foundInvitation)) return yield* missingPermission("invitation:cancel");
        const invitation = foundInvitation.value;
        yield* memberships.requirePermission(
          cancelerId,
          invitation.organizationId,
          "invitation:cancel",
        );
        if (invitation.status !== "pending") {
          return yield* new OrganizationError({ message: "Invitation is no longer pending" });
        }

        return yield* invitations.updateInvitation({ ...invitation, status: "canceled" });
      }),

      resendInvitation: Effect.fn("InvitationService.resendInvitation")(function* (
        actorId: string,
        invitationId: string,
      ) {
        // The permission first, as for `cancelInvitation`.
        const foundInvitation = yield* invitations.getInvitation(invitationId);
        if (Option.isNone(foundInvitation)) return yield* missingPermission("invitation:create");
        const invitation = foundInvitation.value;
        const actor = yield* memberships.requirePermission(
          actorId,
          invitation.organizationId,
          "invitation:create",
        );
        if (invitation.status !== "pending") {
          return yield* new OrganizationError({ message: "Invitation is no longer pending" });
        }
        const organization = yield* getOrganizationOrFail(organizations, invitation.organizationId);
        // The resender becomes the inviter, so they must be able to grant it.
        yield* memberships.requireGrant(invitation.organizationId, actor, invitation.role);
        const now = yield* DateTime.now;
        if (DateTime.isLessThanOrEqualTo(invitation.expiresAt, now)) {
          yield* ensureInvitationCapacity(invitation.organizationId, now);
        }
        yield* ensureInvitationCooldown(
          yield* invitationsTo(invitations, invitation.email),
          invitation.organizationId,
          now,
        );

        // The same row and id, so an expired-but-pending invitation is revived
        // rather than duplicated; only the digest is stored, so the token is
        // minted afresh and the link delivered earlier stops working.
        const { tokenHash, deliver } = yield* issueInvitationToken();
        const refreshed = yield* invitations.updateInvitation({
          ...invitation,
          tokenHash,
          inviterId: actorId,
          expiresAt: DateTime.add(now, { milliseconds: invitationExpiresIn }),
          sentAt: now,
        });
        yield* deliver(refreshed, organization);

        return refreshed;
      }),

      listInvitations: Effect.fn("InvitationService.listInvitations")(function* (
        actorId: string,
        organizationId: string,
      ) {
        // The permission that issues invitations reads them. An unknown
        // organization has no member, so it is refused exactly as a stranger is.
        yield* memberships.requirePermission(actorId, organizationId, "invitation:create");
        return yield* invitations.listInvitationsByOrganization(organizationId);
      }),

      listUserInvitations: Effect.fn("InvitationService.listUserInvitations")(function* (
        email: string,
      ) {
        return yield* pendingInvitationsTo(email);
      }),

      listInvitationsForUser: Effect.fn("InvitationService.listInvitationsForUser")(function* (
        userId: string,
      ) {
        const emails = (yield* identifiers.listByUser(userId))
          .filter((identifier) => identifier.type === "email" && identifier.verified)
          .map((identifier) => identifier.value);
        const pending = yield* Effect.forEach(emails, pendingInvitationsTo, {
          concurrency: 1,
        });

        // Each invitation is addressed to one email, so the lists are disjoint.
        return pending.flat();
      }),
    });
  });
