import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { emailDomain } from "../ManagedUser.ts";
import { normalizeDomain } from "../Normalize.ts";
import { OrganizationError, type Member, type OrganizationDomain } from "./Model.ts";
import {
  OrganizationStore,
  MemberStore,
  OrganizationDomainStore,
  DomainVerifier,
} from "./Stores.ts";
import { idGenerator, getOrganizationOrFail, defaultRoleOf } from "./Shared.ts";
import { MembershipService } from "./Memberships.ts";

/**
 * Input for claiming an email domain for an organization
 */
export interface AddOrganizationDomainInput {
  /**
   * Domain to claim; normalized (trimmed, lowercased) before storage. The
   * claim is always proved through DNS: an organization cannot choose
   * `manual` attestation, which is the operator's
   * ({@link OrganizationDomainService.attestDomain}).
   */
  readonly domain: string;
}

/**
 * Options for the operator's {@link OrganizationDomainService.attestDomain}.
 */
export interface AttestDomainOptions {
  /**
   * Who is attesting, recorded on the claim as
   * {@link OrganizationDomain.attestedBy}: the platform admin's user id
   * over HTTP, or any identifier the operator's tooling uses for its
   * operators. Omitted, the claim records no attester.
   */
  readonly attestedBy?: string;
}

/** `input`, normalized, or a refusal when it is not a plausible domain. */
const validDomain = (input: string): Effect.Effect<string, OrganizationError> => {
  const domain = normalizeDomain(input);
  return domain === "" || domain.includes("@") || !domain.includes(".")
    ? Effect.fail(new OrganizationError({ message: `'${input}' is not a valid domain` }))
    : Effect.succeed(domain);
};

/**
 * This organization's own claim on a normalized domain, `null` when it has
 * none. Other organizations' claims are never consulted.
 */
const ownClaimOn = (
  domainStore: typeof OrganizationDomainStore.Service,
  organizationId: string,
  domain: string,
) =>
  domainStore
    .listByOrganization(organizationId)
    .pipe(Effect.map((claims) => claims.find((claim) => claim.domain === domain) ?? null));

/**
 * Refuse when another organization holds the verified claim on `domain`:
 * at most one claim per domain is verified. Asked only once ownership is
 * proved (a passed DNS check, or the operator's attestation), so a tenant
 * that does not control the domain never learns of another's claim.
 */
const requireNotVerifiedElsewhere = (
  domainStore: typeof OrganizationDomainStore.Service,
  organizationId: string,
  domain: string,
) =>
  domainStore.getVerifiedByDomain(domain).pipe(
    Effect.flatMap((holder) =>
      !Option.exists(holder, (claim) => claim.organizationId !== organizationId)
        ? Effect.void
        : Effect.fail(
            new OrganizationError({
              message: "That domain is already verified for another organization",
            }),
          ),
    ),
  );

/**
 * Load one of the organization's domain claims. Claims are addressed by id
 * *within* an organization: a claim belonging to another tenant answers
 * "not found" rather than confirming it exists.
 */
const getDomainOrFail = (
  domainStore: typeof OrganizationDomainStore.Service,
  organizationId: string,
  domainId: string,
) =>
  Effect.gen(function* () {
    const foundDomain = yield* domainStore.getById(domainId);
    if (Option.isNone(foundDomain) || foundDomain.value.organizationId !== organizationId) {
      return yield* new OrganizationError({ message: "Domain not found" });
    }

    const domain = foundDomain.value;
    return domain;
  });

const make = Effect.fnUntraced(function* () {
  const memberships = yield* MembershipService;
  const organizations = yield* OrganizationStore;
  const members = yield* MemberStore;
  const generateId = yield* idGenerator;
  const domainStoreOption = yield* Effect.serviceOption(OrganizationDomainStore);
  const domainVerifierOption = yield* Effect.serviceOption(DomainVerifier);

  /** Resolve the domain store, explaining its absence when it is not wired. */
  const requireDomainStore = Effect.fn("requireDomainStore")(function* () {
    if (Option.isNone(domainStoreOption)) {
      return yield* new OrganizationError({
        message: "Organization domains are not enabled: provide an OrganizationDomainStore layer",
      });
    }

    return domainStoreOption.value;
  });

  /** Whether the claim's domain publishes its token, through the ambient verifier. */
  const proveByDns = (claim: OrganizationDomain) =>
    Option.isNone(domainVerifierOption)
      ? Effect.fail(
          new OrganizationError({
            message: "DNS domain verification is not available: provide a DomainVerifier layer",
          }),
        )
      : domainVerifierOption.value.verify(claim.domain, claim.verificationToken ?? "");

  /**
   * Load a domain claim the actor may manage: domains must be enabled, the
   * actor must hold `domain:manage` in the organization, and the claim must
   * belong to it.
   */
  const getManagedDomain = (actorUserId: string, organizationId: string, domainId: string) =>
    Effect.gen(function* () {
      const domainStore = yield* requireDomainStore();
      yield* memberships.requirePermission(actorUserId, organizationId, "domain:manage");
      const domain = yield* getDomainOrFail(domainStore, organizationId, domainId);

      return { domainStore, domain };
    });

  return OrganizationDomainService.of({
    listDomains: Effect.fn("OrganizationDomainService.listDomains")(function* (
      actorUserId: string,
      organizationId: string,
    ) {
      const domainStore = yield* requireDomainStore();
      yield* memberships.requireMembership(actorUserId, organizationId);
      return yield* domainStore.listByOrganization(organizationId);
    }),

    addDomain: Effect.fn("OrganizationDomainService.addDomain")(function* (
      actorUserId: string,
      organizationId: string,
      input: AddOrganizationDomainInput,
    ) {
      const domainStore = yield* requireDomainStore();
      yield* memberships.requirePermission(actorUserId, organizationId, "domain:manage");
      yield* getOrganizationOrFail(organizations, organizationId);

      const domain = yield* validDomain(input.domain);
      // Only this organization's own claims are consulted: a refusal over
      // another tenant's claim would confirm it exists, and would let a
      // pending claim squat the domain.
      if ((yield* ownClaimOn(domainStore, organizationId, domain)) !== null) {
        return yield* new OrganizationError({
          message: "This organization has already claimed that domain",
        });
      }

      // A tenant's claim is always proved through DNS; `manual` attestation
      // is the operator's (`attestDomain`).
      const claim: OrganizationDomain = {
        id: yield* generateId(),
        organizationId,
        domain,
        verificationState: "pending",
        verificationStrategy: "dns",
        // The token is ours to mint: a client-chosen one would let a tenant
        // "prove" a domain with a record it had already published elsewhere.
        verificationToken: yield* generateId(),
        createdAt: yield* DateTime.now,
      };
      return yield* domainStore.create(claim);
    }),

    removeDomain: Effect.fn("OrganizationDomainService.removeDomain")(function* (
      actorUserId: string,
      organizationId: string,
      domainId: string,
    ) {
      const { domainStore, domain } = yield* getManagedDomain(
        actorUserId,
        organizationId,
        domainId,
      );
      yield* domainStore.delete(domain.id);
    }),

    verifyDomain: Effect.fn("OrganizationDomainService.verifyDomain")(function* (
      actorUserId: string,
      organizationId: string,
      domainId: string,
    ) {
      const { domainStore, domain } = yield* getManagedDomain(
        actorUserId,
        organizationId,
        domainId,
      );

      if (domain.verificationState === "verified") return domain;

      // `domain:manage` is never the proof: only the operator attests
      // a `manual` claim, through `attestDomain`.
      if (domain.verificationStrategy === "manual") {
        return yield* new OrganizationError({
          message: "A manual claim is attested by the application operator, not the organization",
        });
      }

      const proved = yield* proveByDns(domain);
      if (proved) {
        yield* requireNotVerifiedElsewhere(domainStore, organizationId, domain.domain);
      }
      const recorded = yield* domainStore.recordVerification(
        domain,
        proved
          ? { verificationState: "verified", verifiedAt: yield* DateTime.now }
          : { verificationState: "failed" },
      );

      // The claim changed while DNS answered (attested by the operator, or
      // checked by another call): what is stored stands, not this result.
      return Option.isSome(recorded)
        ? recorded.value
        : (yield* getManagedDomain(actorUserId, organizationId, domainId)).domain;
    }),

    attestDomain: Effect.fn("OrganizationDomainService.attestDomain")(function* (
      organizationId: string,
      input: string,
      options: AttestDomainOptions = {},
    ) {
      const domainStore = yield* requireDomainStore();
      yield* getOrganizationOrFail(organizations, organizationId);
      const domain = yield* validDomain(input);
      yield* requireNotVerifiedElsewhere(domainStore, organizationId, domain);

      const existing = yield* ownClaimOn(domainStore, organizationId, domain);
      if (existing?.verificationState === "verified") return existing;

      const now = yield* DateTime.now;
      // Built field by field, so a pending DNS claim's token does not
      // survive its attestation.
      const claim: OrganizationDomain = {
        id: existing?.id ?? (yield* generateId()),
        organizationId,
        domain,
        verificationState: "verified",
        verificationStrategy: "manual",
        createdAt: existing?.createdAt ?? now,
        verifiedAt: now,
        ...(options.attestedBy !== undefined && { attestedBy: options.attestedBy }),
      };
      return yield* existing === null ? domainStore.create(claim) : domainStore.update(claim);
    }),

    releaseDomain: Effect.fn("OrganizationDomainService.releaseDomain")(function* (
      organizationId: string,
      input: string,
    ) {
      const domainStore = yield* requireDomainStore();
      yield* getOrganizationOrFail(organizations, organizationId);
      const domain = yield* validDomain(input);
      const claim = yield* ownClaimOn(domainStore, organizationId, domain);
      if (claim === null) {
        return yield* new OrganizationError({
          message: "That organization holds no claim on that domain",
        });
      }
      yield* domainStore.delete(claim.id);

      return claim;
    }),

    listDomainClaims: Effect.fn("OrganizationDomainService.listDomainClaims")(function* (
      input: string,
    ) {
      const domainStore = yield* requireDomainStore();
      return yield* domainStore.listByDomain(yield* validDomain(input));
    }),

    getDomainById: Effect.fn("OrganizationDomainService.getDomainById")(function* (
      domainId: string,
    ) {
      const domainStore = yield* requireDomainStore();
      return yield* domainStore.getById(domainId);
    }),

    provisionJitMembership: Effect.fn("OrganizationDomainService.provisionJitMembership")(
      function* (userId: string, email: string) {
        if (Option.isNone(domainStoreOption)) return Option.none<Member>();

        // A malformed address has no domain and so leads nowhere.
        const emailDomainName = emailDomain(email);
        if (emailDomainName === "") return Option.none<Member>();
        const domain = yield* domainStoreOption.value.getVerifiedByDomain(emailDomainName);
        // Only a *verified* claim carries authority; a pending one is just a
        // request, and honoring it would let anyone absorb a domain by asking.
        if (Option.isNone(domain) || domain.value.verificationState !== "verified")
          return Option.none<Member>();

        const foundOrganization = yield* organizations.getOrganizationById(
          domain.value.organizationId,
        );
        if (Option.isNone(foundOrganization) || foundOrganization.value.jitProvisioning !== true)
          return Option.none<Member>();
        const organization = foundOrganization.value;

        const existing = yield* members.getMember(organization.id, userId);
        if (Option.isSome(existing)) return Option.none<Member>();

        yield* memberships.ensureCapacity(organization.id);

        return Option.some(
          yield* memberships.createMembership(organization.id, userId, defaultRoleOf(organization)),
        );
      },
    ),
  });
});

/**
 * The email domains an organization claims, their verification, and the
 * just-in-time memberships a verified one gives.
 *
 * @since 0.21.0
 * @category services
 */
export class OrganizationDomainService extends Context.Service<
  OrganizationDomainService,
  {
    /**
     * List an organization's claimed email domains. Any member may do so.
     */
    readonly listDomains: (
      actorUserId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<OrganizationDomain>, OrganizationError | Errors.AuthError>;

    /**
     * Claim an email domain for the organization. Requires the
     * `domain:manage` permission. The claim starts `pending` with the `dns`
     * strategy, and a random verification token is generated server-side to
     * publish as a TXT record. A domain this organization already claims is
     * refused; other organizations' claims are not consulted, so the answer
     * never reveals one (only one claim per domain becomes verified, see
     * {@link verifyDomain}).
     */
    readonly addDomain: (
      actorUserId: string,
      organizationId: string,
      input: AddOrganizationDomainInput,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * Release a domain claim. Requires the `domain:manage` permission.
     * Releasing an unknown id is refused (the id is scoped to the
     * organization, so a wrong one is a mistake, not a no-op).
     */
    readonly removeDomain: (
      actorUserId: string,
      organizationId: string,
      domainId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Attempt to verify a domain claim through DNS. Requires the
     * `domain:manage` permission, which is never itself the proof.
     *
     * Asks the ambient {@link DomainVerifier} whether the domain publishes the
     * claim's token; without that service the call fails. A failed DNS check
     * answers with the claim in state `"failed"` (retryable) rather than an
     * error - "the record is not there yet" is an outcome, not a fault. A
     * passed check is refused while another organization holds the verified
     * claim on the domain (only the domain's controller learns of it). An
     * unverified `manual` claim is refused: only the operator attests one
     * ({@link attestDomain}).
     */
    readonly verifyDomain: (
      actorUserId: string,
      organizationId: string,
      domainId: string,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * The application operator's attestation that `organizationId` controls
     * `domain`, made after checking ownership out of band. No actor and
     * no organization permission is involved: this is a server-side call for
     * the operator's own tooling, or the platform-admin endpoint
     * `POST /admin/organization-domains` (admin-gated). Never expose it
     * on a route an organization member can reach.
     *
     * Answers the organization's claim on the domain, now `verified` with the
     * `manual` strategy: its existing claim is attested in place (keeping its
     * id and dropping its DNS token), or a new one is created. The claim
     * records the attestation time as `verifiedAt` and `options.attestedBy`,
     * when given, as {@link OrganizationDomain.attestedBy}. A claim
     * already verified is answered unchanged, its attester included. Refused
     * for an unknown organization, an invalid domain, a domain another
     * organization holds verified (release that claim first with
     * {@link releaseDomain}), or when no {@link OrganizationDomainStore} is
     * configured.
     */
    readonly attestDomain: (
      organizationId: string,
      domain: string,
      options?: AttestDomainOptions,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * The application operator's release of `organizationId`'s claim on
     * `domain`, whatever its state, for disputes: releasing a verified
     * claim frees the domain for another organization to prove or be attested
     * for. Like {@link attestDomain}, a server-side call with no actor and no
     * organization permission, also reached through the platform-admin
     * endpoint `DELETE /admin/organization-domains/:id`; never expose it on a
     * route an organization member can reach (a tenant releases its own claim
     * with {@link removeDomain}).
     *
     * Answers the released claim. Refused for an unknown organization, an
     * invalid domain, a domain the organization holds no claim on, or when no
     * {@link OrganizationDomainStore} is configured.
     */
    readonly releaseDomain: (
      organizationId: string,
      domain: string,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * The application operator's lookup of every claim on `domain`, across
     * every organization and in any state, oldest first: what a dispute
     * needs to find the claim to {@link releaseDomain}. Like
     * {@link attestDomain}, a server-side call with no actor and no
     * organization permission, also reached through the platform-admin
     * endpoint `GET /admin/organization-domains?filter[domain]=`; never expose
     * it on a route an organization member can reach, since it reveals
     * other tenants' claims.
     *
     * Refused for an invalid domain, or when no
     * {@link OrganizationDomainStore} is configured.
     */
    readonly listDomainClaims: (
      domain: string,
    ) => Effect.Effect<ReadonlyArray<OrganizationDomain>, OrganizationError | Errors.AuthError>;

    /**
     * The domain claim with this id; `None` when there is none. No permission
     * is checked, as for {@link MembershipService.getMemberById}: the operation applied to it
     * (`removeDomain`, `verifyDomain`) decides. Fails with an
     * `OrganizationError` when no {@link OrganizationDomainStore} is
     * configured.
     */
    readonly getDomainById: (
      domainId: string,
    ) => Effect.Effect<Option.Option<OrganizationDomain>, OrganizationError | Errors.AuthError>;

    /**
     * Just-in-time membership for an SSO sign-in: if `email`'s domain is a
     * *verified* domain of an organization with `jitProvisioning` enabled and
     * the user is not a member yet, add them as an active member with that
     * organization's `defaultRole`.
     *
     * Answers the new membership, or `None` when nothing applies (no matching
     * domain, the claim is not verified, JIT is off, the user is already a
     * member, or no {@link OrganizationDomainStore} is configured). Only a
     * DNS-verified or operator-attested claim counts. Callers must only pass
     * addresses whose ownership has been proved - this is what turns a domain
     * claim into membership.
     */
    readonly provisionJitMembership: (
      userId: string,
      email: string,
    ) => Effect.Effect<Option.Option<Member>, OrganizationError | Errors.AuthError>;
  }
>()("@effect-auth/OrganizationDomainService") {
  /**
   * Construct a Layer providing this service.
   *
   * `OrganizationDomainStore` and `DomainVerifier` are read from the context
   * when present: without the store every domain operation refuses and
   * {@link provisionJitMembership} does nothing, and without the verifier no
   * claim is proved by DNS.
   *
   * @since 0.21.0
   */
  static readonly layer = Layer.effect(OrganizationDomainService, make()).pipe(
    Layer.provide(PlatformCrypto.layer),
  );
}
