/** The store contracts over the aggregates: a command per write, `Records` per read. */
import * as Arr from "effect/Array";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Aggregate from "@thomasfosterau/effect-domain/Aggregate";
import { AggregateNotFound, VersionConflict } from "@thomasfosterau/effect-domain/Errors";
import { Outbox } from "@thomasfosterau/effect-domain/Outbox";
import type * as Repository from "@thomasfosterau/effect-domain/Repository";
import * as Transaction from "@thomasfosterau/effect-domain/Transaction";
import { ApiKeyStore } from "../ApiKey.ts";
import * as Errors from "../Errors.ts";
import { OrganizationStore, type OrgRole } from "../Organization.ts";
import { PolicyStore } from "../PolicyStore.ts";
import type * as Types from "../Types.ts";
import { UserServiceStore } from "../User.ts";
import { UserStore } from "../UserStore.ts";
import { ApiKey, ApiKeyNotSpendable, EditApiKey, IssueApiKey, SpendApiKey } from "./ApiKey.ts";
import { ChangeMembership, Join, Membership } from "./Membership.ts";
import { DuplicateRecord, type Model } from "./Model.ts";
import {
  Invitation,
  Organization,
  OrganizationRole,
  Team,
  TeamMembership,
} from "./Organization.ts";
import { Policy, PolicyTemplate, TemplateLink } from "./Policy.ts";
import type * as Records from "./Records.ts";
import { ChangeAttributes, EditProfile, RegisterUser, ReplaceUser, User } from "./User.ts";

/**
 * What a backend provides for the aggregates named `Name`: one transaction and
 * outbox, and each aggregate's `Repository` and `Records`.
 *
 * @since 0.20.0
 * @category models
 */
export type Backend<Name extends string> =
  | Transaction.Transaction
  | Outbox
  | (Name extends string ? Repository.For<Name> | Records.For<Name> : never);

/** How many times a write re-decides after another writer moved the instance under it. */
const WRITE_RETRIES = 16;

const isVersionConflict = Schema.is(VersionConflict);

/** Run `work` in one transaction, deciding again from fresh state on a version conflict. */
const transact = <A, E, R>(work: Effect.Effect<A, E, R>) =>
  Transaction.atomically(work).pipe(
    Effect.retry({ times: WRITE_RETRIES, while: isVersionConflict }),
  );

/** Every failure the store contract does not model, as the `AuthError` it promises. */
const orAuthError = (operation: string) =>
  Effect.mapError(
    (cause: unknown) =>
      new Errors.AuthError({ message: `Store operation failed: ${operation}`, cause }),
  );

/**
 * A record that breaks its aggregate's schema. The schema issue is left out: it
 * quotes the record, which may hold a key's digest or a user's attributes.
 */
const invalidRecord = (aggregate: string) =>
  new Errors.AuthError({ message: `The ${aggregate} record does not match its schema` });

/** Execute the command `command` builds against instance `id`, and answer the state it left. */
const execute = <
  Name extends string,
  State extends { readonly id: string },
  Lookup extends keyof State,
  Event extends Aggregate.Tagged,
  Command extends Aggregate.Tagged,
  Rejection,
  Invalid,
>(
  model: Model<Name, State, Lookup, Event, Command, Rejection>,
  id: string,
  command: Effect.Effect<Command, Invalid>,
) =>
  Effect.flatMap(
    Effect.mapError(command, () => invalidRecord(model.aggregate.name)),
    (built) =>
      transact(Aggregate.execute(model.aggregate, id, built)).pipe(
        Effect.map(({ state }) => state),
      ),
  );

/** The instances `where` matches. */
const find = <
  Name extends string,
  State extends { readonly id: string },
  Lookup extends keyof State,
  Event extends Aggregate.Tagged,
  Command extends Aggregate.Tagged,
  Rejection,
>(
  model: Model<Name, State, Lookup, Event, Command, Rejection>,
  where: Records.Where<State, Lookup>,
) => Effect.flatMap(model.Records, (records) => records.find(where));

/**
 * Erase instance `id` and record `<Name>Deleted` in the outbox, in the
 * caller's transaction. Erasing an unknown id does nothing.
 */
const erase = Effect.fnUntraced(function* <
  Name extends string,
  State extends { readonly id: string },
  Lookup extends keyof State,
  Event extends Aggregate.Tagged,
  Command extends Aggregate.Tagged,
  Rejection,
>(model: Model<Name, State, Lookup, Event, Command, Rejection>, id: string) {
  const repository = yield* model.aggregate.Repository;
  const records = yield* model.Records;
  const outbox = yield* Outbox;
  const loaded = yield* repository.load(id);
  if (Option.isNone(loaded)) return;
  const { version } = loaded.value;
  yield* records.erase(id, version);
  const { name } = model.aggregate;
  const tag = `${name}Deleted`;
  yield* outbox.record({
    aggregate: name,
    id,
    version: version + 1n,
    events: [{ _tag: tag, payload: { _tag: tag } }],
  });
});

/** Erase every instance `where` matches, in the caller's transaction. */
const eraseWhere = <
  Name extends string,
  State extends { readonly id: string },
  Lookup extends keyof State,
  Event extends Aggregate.Tagged,
  Command extends Aggregate.Tagged,
  Rejection,
>(
  model: Model<Name, State, Lookup, Event, Command, Rejection>,
  where: Records.Where<State, Lookup>,
) =>
  Effect.flatMap(
    find(model, where),
    Effect.forEach(({ id }) => erase(model, id), { concurrency: 1, discard: true }),
  );

const isNotFound = Schema.is(AggregateNotFound);
const isNotSpendable = Schema.is(ApiKeyNotSpendable);
const isDuplicate = Schema.is(DuplicateRecord);

/** `None` for a command whose instance does not exist. */
const noneWhenMissing = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.asSome(effect).pipe(Effect.catchIf(isNotFound, () => Effect.succeedNone));

/**
 * Create a user, `RegisterUser`. The stores of the sign-in methods insert
 * their users through this.
 *
 * @since 0.20.0
 * @category stores
 */
export const registerUser = (user: Types.User) =>
  execute(User, user.id, RegisterUser.makeEffect({ user })).pipe(orAuthError("user.register"));

/**
 * `UserStore` and `UserServiceStore` over the user aggregate.
 *
 * @since 0.20.0
 * @category stores
 */
export const makeUserServiceStore = Effect.fnUntraced(function* () {
  const backend = yield* Effect.context<Backend<"User">>();
  const run = <A, E>(operation: string, effect: Effect.Effect<A, E, Backend<"User">>) =>
    effect.pipe(orAuthError(operation), Effect.provideContext(backend));
  return UserServiceStore.of({
    get: (id) => run("user.get", Effect.map(find(User, { id }), Arr.head)),
    update: (user) => run("user.update", execute(User, user.id, ReplaceUser.makeEffect({ user }))),
    updateProfile: (id, update) =>
      run("user.updateProfile", noneWhenMissing(execute(User, id, EditProfile.makeEffect(update)))),
    updateAttributes: (id, update) =>
      run(
        "user.updateAttributes",
        noneWhenMissing(execute(User, id, ChangeAttributes.makeEffect(update))),
      ),
    delete: (id) => run("user.delete", transact(erase(User, id))),
  });
});

/**
 * `ApiKeyStore` over the API key aggregate.
 *
 * @since 0.20.0
 * @category stores
 */
export const makeApiKeyStore = Effect.fnUntraced(function* () {
  const backend = yield* Effect.context<Backend<"ApiKey">>();
  const run = <A, E>(operation: string, effect: Effect.Effect<A, E, Backend<"ApiKey">>) =>
    effect.pipe(orAuthError(operation), Effect.provideContext(backend));
  return ApiKeyStore.of({
    create: (key) => run("apiKey.create", execute(ApiKey, key.id, IssueApiKey.makeEffect({ key }))),
    get: (id) => run("apiKey.get", Effect.map(find(ApiKey, { id }), Arr.head)),
    getByHash: (keyHash) =>
      run("apiKey.getByHash", Effect.map(find(ApiKey, { keyHash }), Arr.head)),
    update: (key) => run("apiKey.update", execute(ApiKey, key.id, EditApiKey.makeEffect({ key }))),
    recordUse: (id, use) =>
      run(
        "apiKey.recordUse",
        noneWhenMissing(execute(ApiKey, id, SpendApiKey.makeEffect(use))).pipe(
          Effect.catchIf(isNotSpendable, () => Effect.succeedNone),
        ),
      ),
    delete: (id) => run("apiKey.delete", transact(erase(ApiKey, id))),
    listByUserId: (userId) => run("apiKey.listByUserId", find(ApiKey, { userId })),
    deleteByUserId: (userId) =>
      run("apiKey.deleteByUserId", transact(eraseWhere(ApiKey, { userId }))),
  });
});

/** The aggregates an organization is made of. */
type OrganizationBackend = Backend<
  "Organization" | "Membership" | "Invitation" | "Team" | "TeamMembership" | "OrganizationRole"
>;

/** Erase a team with its memberships first, so an interrupted batch leaves a team a retry finishes. */
const eraseTeam = (id: string) =>
  Effect.andThen(eraseWhere(TeamMembership, { teamId: id }), erase(Team, id));

const eraseOrganization = Effect.fnUntraced(function* (id: string) {
  const teams = yield* find(Team, { organizationId: id });
  yield* Effect.forEach(teams, (team) => eraseTeam(team.id), { concurrency: 1, discard: true });
  yield* eraseWhere(OrganizationRole, { organizationId: id });
  yield* eraseWhere(Invitation, { organizationId: id });
  yield* eraseWhere(Membership, { organizationId: id });
  yield* erase(Organization, id);
});

/** The teams of `organizationId` that `userId` belongs to. */
const teamsForMember = Effect.fnUntraced(function* (organizationId: string, userId: string) {
  const joined = yield* find(TeamMembership, { userId });
  const teams = yield* find(Team, { organizationId });
  return Arr.filter(teams, (team) => Arr.some(joined, ({ teamId }) => teamId === team.id));
});

/** Define a role, or redefine it under the id it already has. */
const upsertRole = (orgRole: OrgRole) =>
  Effect.gen(function* () {
    const { organizationId, role } = orgRole;
    const held = Arr.head(yield* find(OrganizationRole, { organizationId, role }));
    return yield* Option.match(held, {
      onNone: () => execute(OrganizationRole, orgRole.id, OrganizationRole.create(orgRole)),
      onSome: ({ id }) =>
        execute(OrganizationRole, id, OrganizationRole.replace({ ...orgRole, id })),
    });
    // Another writer defined it between the read and the create: redefine that one.
  }).pipe(Effect.retry({ times: 1, while: isDuplicate }));

/**
 * `OrganizationStore` over the organization, membership, invitation, team,
 * team membership and custom role aggregates. Deleting an organization or a
 * team erases what is beneath it in the same transaction.
 *
 * @since 0.20.0
 * @category stores
 */
export const makeOrganizationStore = Effect.fnUntraced(function* () {
  const backend = yield* Effect.context<OrganizationBackend>();
  const run = <A, E>(operation: string, effect: Effect.Effect<A, E, OrganizationBackend>) =>
    effect.pipe(orAuthError(`organization.${operation}`), Effect.provideContext(backend));
  return OrganizationStore.of({
    createOrganization: (organization) =>
      run("create", execute(Organization, organization.id, Organization.create(organization))),
    getOrganizationById: (id) => run("get", Effect.map(find(Organization, { id }), Arr.head)),
    getOrganizationBySlug: (slug) =>
      run("getBySlug", Effect.map(find(Organization, { slug }), Arr.head)),
    updateOrganization: (organization) =>
      run("update", execute(Organization, organization.id, Organization.replace(organization))),
    deleteOrganization: (id) => run("delete", transact(eraseOrganization(id))),

    createMember: (member) =>
      run("createMember", execute(Membership, member.id, Join.makeEffect({ member }))),
    getMember: (organizationId, userId) =>
      run("getMember", Effect.map(find(Membership, { organizationId, userId }), Arr.head)),
    getMemberById: (id) => run("getMemberById", Effect.map(find(Membership, { id }), Arr.head)),
    updateMember: (member) =>
      run("updateMember", execute(Membership, member.id, ChangeMembership.makeEffect({ member }))),
    deleteMember: (id) => run("deleteMember", transact(erase(Membership, id))),
    listMembersByOrganization: (organizationId) =>
      run("listMembersByOrganization", find(Membership, { organizationId })),
    listMembersByUser: (userId) => run("listMembersByUser", find(Membership, { userId })),
    countMembersByOrganization: (organizationId) =>
      run(
        "countMembersByOrganization",
        Effect.map(find(Membership, { organizationId }), Arr.length),
      ),

    createInvitation: (invitation) =>
      run("createInvitation", execute(Invitation, invitation.id, Invitation.create(invitation))),
    getInvitation: (id) => run("getInvitation", Effect.map(find(Invitation, { id }), Arr.head)),
    updateInvitation: (invitation) =>
      run("updateInvitation", execute(Invitation, invitation.id, Invitation.replace(invitation))),
    listInvitationsByOrganization: (organizationId) =>
      run("listInvitationsByOrganization", find(Invitation, { organizationId })),
    listInvitationsByEmail: (email) => run("listInvitationsByEmail", find(Invitation, { email })),

    createTeam: (team) => run("createTeam", execute(Team, team.id, Team.create(team))),
    getTeam: (id) => run("getTeam", Effect.map(find(Team, { id }), Arr.head)),
    updateTeam: (team) =>
      run("updateTeam", noneWhenMissing(execute(Team, team.id, Team.replace(team)))),
    deleteTeam: (id) => run("deleteTeam", transact(eraseTeam(id))),
    listTeams: (organizationId) => run("listTeams", find(Team, { organizationId })),

    addTeamMember: (teamMember) =>
      run(
        "addTeamMember",
        execute(TeamMembership, teamMember.id, TeamMembership.create(teamMember)),
      ),
    getTeamMemberById: (id) =>
      run("getTeamMemberById", Effect.map(find(TeamMembership, { id }), Arr.head)),
    removeTeamMember: (teamId, userId) =>
      run("removeTeamMember", transact(eraseWhere(TeamMembership, { teamId, userId }))),
    listTeamMembers: (teamId) => run("listTeamMembers", find(TeamMembership, { teamId })),
    listTeamsForMember: (organizationId, userId) =>
      run("listTeamsForMember", teamsForMember(organizationId, userId)),

    upsertOrgRole: (orgRole) => run("upsertOrgRole", upsertRole(orgRole)),
    getOrgRole: (organizationId, role) =>
      run("getOrgRole", Effect.map(find(OrganizationRole, { organizationId, role }), Arr.head)),
    getOrgRoleById: (id) =>
      run("getOrgRoleById", Effect.map(find(OrganizationRole, { id }), Arr.head)),
    listOrgRoles: (organizationId) =>
      run("listOrgRoles", find(OrganizationRole, { organizationId })),
    deleteOrgRole: (organizationId, role) =>
      run("deleteOrgRole", transact(eraseWhere(OrganizationRole, { organizationId, role }))),
  });
});

/**
 * `PolicyStore` over the policy, template and link aggregates. A condition
 * past `Condition.isWithinBounds` breaks the command's schema, so it is
 * refused on write.
 *
 * @since 0.20.0
 * @category stores
 */
export const makePolicyStore = Effect.fnUntraced(function* () {
  type PolicyBackend = Backend<"Policy" | "PolicyTemplate" | "TemplateLink">;
  const backend = yield* Effect.context<PolicyBackend>();
  const run = <A, E>(operation: string, effect: Effect.Effect<A, E, PolicyBackend>) =>
    effect.pipe(orAuthError(`policy.${operation}`), Effect.provideContext(backend));
  return PolicyStore.of({
    getPolicy: (id) => run("get", Effect.map(find(Policy, { id }), Arr.head)),
    listPolicies: run("list", find(Policy, {})),
    createPolicy: (policy) => run("create", execute(Policy, policy.id, Policy.create(policy))),
    updatePolicy: (policy) =>
      run("update", noneWhenMissing(execute(Policy, policy.id, Policy.replace(policy)))),
    deletePolicy: (id) => run("delete", transact(erase(Policy, id))),

    getTemplate: (id) => run("getTemplate", Effect.map(find(PolicyTemplate, { id }), Arr.head)),
    listTemplates: run("listTemplates", find(PolicyTemplate, {})),
    createTemplate: (template) =>
      run("createTemplate", execute(PolicyTemplate, template.id, PolicyTemplate.create(template))),
    updateTemplate: (template) =>
      run(
        "updateTemplate",
        noneWhenMissing(execute(PolicyTemplate, template.id, PolicyTemplate.replace(template))),
      ),
    deleteTemplate: (id) =>
      run(
        "deleteTemplate",
        transact(
          Effect.andThen(eraseWhere(TemplateLink, { templateId: id }), erase(PolicyTemplate, id)),
        ),
      ),

    listLinks: (templateId) =>
      run("listLinks", find(TemplateLink, templateId === undefined ? {} : { templateId })),
    getLink: (id) => run("getLink", Effect.map(find(TemplateLink, { id }), Arr.head)),
    createLink: (link) =>
      run("createLink", execute(TemplateLink, link.id, TemplateLink.create(link))),
    deleteLink: (id) => run("deleteLink", transact(erase(TemplateLink, id))),
  });
});

/**
 * Every store the aggregates back, over one backend.
 *
 * @since 0.20.0
 * @category layers
 */
export const layer = Layer.mergeAll(
  Layer.effectContext(
    Effect.map(makeUserServiceStore(), (users) =>
      Context.make(UserServiceStore, users).pipe(Context.add(UserStore, { get: users.get })),
    ),
  ),
  Layer.effect(ApiKeyStore, makeApiKeyStore()),
  Layer.effect(OrganizationStore, makeOrganizationStore()),
  Layer.effect(PolicyStore, makePolicyStore()),
);
