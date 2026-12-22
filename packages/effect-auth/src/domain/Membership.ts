import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Aggregate from "@thomasfosterau/effect-domain/Aggregate";
import * as Decision from "@thomasfosterau/effect-domain/Decision";
import { isActiveMember, type Member } from "../Organization.ts";
import * as Model from "./Model.ts";

const MemberState: Schema.Codec<Member, unknown> = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  userId: Schema.String,
  role: Schema.String,
  status: Schema.optionalKey(Schema.Literals(["active", "inactive"])),
  previousRole: Schema.optionalKey(Schema.String),
  createdAt: Schema.DateTimeUtc,
});

/** Add a user to an organization. */
export class Join extends Schema.TaggedClass<Join, { readonly brand: unique symbol }>()("Join", {
  member: MemberState,
}) {}

/** Write a membership's role and status. Its organization and user never change. */
export class ChangeMembership extends Schema.TaggedClass<
  ChangeMembership,
  { readonly brand: unique symbol }
>()("ChangeMembership", { member: MemberState }) {}

/** A user joined an organization. */
export class MemberJoined extends Schema.TaggedClass<
  MemberJoined,
  { readonly brand: unique symbol }
>()("MemberJoined", {
  organizationId: Schema.String,
  userId: Schema.String,
  role: Schema.String,
}) {}

/** A member's role changed. */
export class MemberRoleChanged extends Schema.TaggedClass<
  MemberRoleChanged,
  { readonly brand: unique symbol }
>()("MemberRoleChanged", { from: Schema.String, to: Schema.String }) {}

/** A member was deactivated. */
export class MemberDeactivated extends Schema.TaggedClass<
  MemberDeactivated,
  { readonly brand: unique symbol }
>()("MemberDeactivated", {}) {}

/** A deactivated member was reactivated. */
export class MemberReactivated extends Schema.TaggedClass<
  MemberReactivated,
  { readonly brand: unique symbol }
>()("MemberReactivated", {}) {}

/** A change moved a membership to another organization or user. */
export class MembershipMoved extends Schema.TaggedError<
  MembershipMoved,
  { readonly brand: unique symbol }
>()("MembershipMoved", { message: Schema.String }) {}

const changes = (from: Member, to: Member) => [
  ...(from.role === to.role ? [] : [new MemberRoleChanged({ from: from.role, to: to.role })]),
  ...(isActiveMember(from) === isActiveMember(to)
    ? []
    : [isActiveMember(to) ? new MemberReactivated() : new MemberDeactivated()]),
];

const unique = { "Membership.organization_user": ["organizationId", "userId"] } as const;

const aggregate = Aggregate.make("Membership", {
  id: Schema.String,
  state: MemberState,
  events: [MemberJoined, MemberRoleChanged, MemberDeactivated, MemberReactivated],
})
  .creates(Join, ({ member }) =>
    Effect.succeed(
      Decision.accept(member, [
        new MemberJoined({
          organizationId: member.organizationId,
          userId: member.userId,
          role: member.role,
        }),
      ]),
    ),
  )
  .handles(ChangeMembership, (current, { member }) =>
    current.organizationId === member.organizationId && current.userId === member.userId
      ? Effect.succeed(Decision.accept(member, changes(current, member)))
      : Effect.fail(
          new MembershipMoved({ message: "A membership keeps its organization and its user" }),
        ),
  );

/** The membership aggregate: one user in one organization. */
export const Membership = Model.make(Model.withUnique(aggregate, unique), {
  lookups: ["id", "organizationId", "userId"],
  unique,
});
