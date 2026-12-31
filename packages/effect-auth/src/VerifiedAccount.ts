/**
 * The enrolment gate: a credential is attached only to an account that holds
 * a verified identifier, so nothing a squatter enrols survives the owner's
 * first proof by sitting outside its sweep.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Errors from "./Errors.ts";
import { IdentifierStore } from "./Identifier.ts";

/** Refuses `userId` with `UnverifiedAccountError` unless it holds a verified identifier. */
export type VerifiedAccountGate = (
  userId: string,
) => Effect.Effect<void, Errors.UnverifiedAccountError | Errors.AuthError>;

/**
 * The gate over the `IdentifierStore` in the context. Without one the app has
 * no addresses to prove, and the gate lets every account through.
 */
export const verifiedAccountGate: Effect.Effect<VerifiedAccountGate> = Effect.map(
  Effect.serviceOption(IdentifierStore),
  Option.match({
    onNone: (): VerifiedAccountGate => () => Effect.void,
    onSome:
      (identifiers): VerifiedAccountGate =>
      (userId) =>
        Effect.flatMap(identifiers.listByUser(userId), (held) =>
          Array.some(held, (identifier) => identifier.verified)
            ? Effect.void
            : Effect.fail(
                new Errors.UnverifiedAccountError({
                  message: "Verify your email address before adding a sign-in method",
                }),
              ),
        ),
  }),
);
