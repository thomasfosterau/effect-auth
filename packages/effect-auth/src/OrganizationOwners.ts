/** Who can still administer an organization: the one reading every last-owner safeguard shares. */
import * as Array from "effect/Array";

interface Membership {
  readonly role: string;
  readonly status?: "active" | "inactive";
}

/**
 * Whether a membership counts for authorization: `status` absent (the
 * historical shape) or `"active"`.
 */
export const isActiveMember = (member: Pick<Membership, "status">): boolean =>
  member.status !== "inactive";

/** The members who hold `ownerRole` and can act: an inactive owner is not one. */
export const activeOwners = <M extends Membership>(
  members: ReadonlyArray<M>,
  ownerRole: string,
): ReadonlyArray<M> =>
  Array.filter(members, (member) => member.role === ownerRole && isActiveMember(member));
