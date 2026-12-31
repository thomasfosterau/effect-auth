/**
 * RFC 9493 subject identifiers to users. Email addresses and phone numbers
 * match verified identifiers only, provider subjects only a linked account;
 * anything else names nobody.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import type { AuthError } from "../Errors.ts";
import {
  type Identifier,
  type IdentifierStore,
  type IdentifierType,
  lookupIdentifier,
} from "../Identifier.ts";
import * as Normalize from "../Normalize.ts";
import type { ComplexSubject, SimpleSubject, SubjectIdentifier } from "./SecurityEvent.ts";

type SingleSubject = Exclude<SimpleSubject, { readonly format: "aliases" }>;

/** The users a subject identifier can name, and how. */
export interface SubjectScope {
  readonly identifiers: typeof IdentifierStore.Service;
  readonly emailPolicy: "normalize" | "strict";
  /** Whether an address may be matched at all, by its domain. */
  readonly acceptsEmail: (email: string) => boolean;
  /** The users an `iss_sub` names. */
  readonly byIssuerSubject: (
    issuer: string,
    subject: string,
  ) => Effect.Effect<ReadonlyArray<string>, AuthError>;
  /** The users an `opaque` id names. */
  readonly byOpaqueId: (id: string) => Effect.Effect<ReadonlyArray<string>, AuthError>;
}

const noUsers: ReadonlyArray<string> = [];
const nobody = Effect.succeed(noUsers);

/** Split a complex subject from the ones that are a single thing. */
export const isComplex = (subject: SubjectIdentifier): subject is ComplexSubject =>
  subject.format === "complex";

const verifiedOwner = (
  scope: SubjectScope,
  type: IdentifierType,
  value: string,
): Effect.Effect<ReadonlyArray<string>, AuthError> =>
  Effect.map(lookupIdentifier(scope.identifiers, type, value), (found) =>
    Array.map(
      Option.toArray(Option.filter(found, (identifier: Identifier) => identifier.verified)),
      (identifier) => identifier.userId,
    ),
  );

const singleSubjectUsers = (
  scope: SubjectScope,
  subject: SingleSubject,
): Effect.Effect<ReadonlyArray<string>, AuthError> =>
  Match.value(subject).pipe(
    Match.when({ format: "email" }, ({ email }) =>
      Normalize.parseEmail(email, scope.emailPolicy).pipe(
        Effect.option,
        Effect.map(Option.filter(scope.acceptsEmail)),
        Effect.flatMap(
          Option.match({
            onNone: () => nobody,
            onSome: (address) => verifiedOwner(scope, "email", address),
          }),
        ),
      ),
    ),
    Match.when({ format: "phone_number" }, ({ phone_number }) =>
      Option.match(Normalize.normalizePhoneNumber(phone_number), {
        onNone: () => nobody,
        onSome: (phone) => verifiedOwner(scope, "phone", phone),
      }),
    ),
    Match.when({ format: "iss_sub" }, ({ iss, sub }) => scope.byIssuerSubject(iss, sub)),
    Match.when({ format: "opaque" }, ({ id }) => scope.byOpaqueId(id)),
    Match.orElse(() => nobody),
  );

/**
 * The users `subject` names: none for a format that names no account here.
 * `aliases` names the one user every alias that resolves agrees on, and
 * nobody when two of them disagree.
 */
export const subjectUsers = (
  scope: SubjectScope,
  subject: SimpleSubject,
): Effect.Effect<ReadonlyArray<string>, AuthError> => {
  if (subject.format !== "aliases") {
    return Effect.map(singleSubjectUsers(scope, subject), Array.dedupe);
  }
  return Effect.map(
    Effect.forEach(subject.identifiers, (alias) => singleSubjectUsers(scope, alias), {
      concurrency: 1,
    }),
    (users) => {
      const distinct = Array.dedupe(Array.flatten(users));
      return distinct.length === 1 ? distinct : noUsers;
    },
  );
};
