/**
 * How a sign-in's {@link SsoSession} follows it: from the SSO callback to the
 * session, through a second-factor challenge when there is one. Apart from
 * `Sso.ts` so the second-factor services can use it without a cycle.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type { SecondFactorChallenge } from "./email/EmailPassword.ts";
import type { AuthError } from "./Errors.ts";
import { SessionService } from "./SessionService.ts";
import { type SsoSession, SsoSessionStore } from "./SsoSession.ts";
import { tokenHasher } from "./TokenHash.ts";
import type * as Types from "./Types.ts";

const CHALLENGE_PREFIX = "challenge:";

/** Whether the record is a sign-in still waiting for its second factor. */
export const awaitsSecondFactor = (link: SsoSession): boolean =>
  link.id.startsWith(CHALLENGE_PREFIX);

/**
 * The links over the `SsoSessionStore` in context where the caller's layer is
 * built, else where a method runs, so a store given either way counts.
 */
export const ssoSessionLinks = Effect.fn("SsoSessionLinks.make")(function* () {
  const built = yield* Effect.serviceOption(SsoSessionStore);
  const digest = yield* tokenHasher;
  const sessions = yield* SessionService;
  const store: Effect.Effect<Option.Option<typeof SsoSessionStore.Service>> = Option.isSome(built)
    ? Effect.succeed(built)
    : Effect.serviceOption(SsoSessionStore);

  const challengeId = (token: string) =>
    Effect.map(digest(token), (hash) => `${CHALLENGE_PREFIX}${hash}`);

  /**
   * Write the link of a session just created. One that can't be written ends
   * the session: the identity provider could never end it.
   */
  const toSession = (link: Omit<SsoSession, "id">, session: Types.Session) =>
    Effect.flatMap(store, (found) =>
      Option.match(found, {
        onNone: () => Effect.void,
        onSome: (present) =>
          present
            .record({ ...link, id: session.id })
            .pipe(Effect.tapError(() => sessions.revokeSessionById(session.userId, session.id))),
      }),
    );

  return {
    store,
    toSession,

    /** Write the link of a sign-in that owes a second factor. */
    toChallenge: (link: Omit<SsoSession, "id">, challenge: SecondFactorChallenge) =>
      Effect.flatMap(store, (found) =>
        Option.match(found, {
          onNone: () => Effect.void,
          onSome: (present) =>
            Effect.flatMap(challengeId(challenge.token), (id) => present.record({ ...link, id })),
        }),
      ),

    /** Take the link of a challenge just redeemed; `None` for one no SSO sign-in began. */
    fromChallenge: (token: string): Effect.Effect<Option.Option<SsoSession>, AuthError> =>
      Effect.flatMap(store, (found) =>
        Option.match(found, {
          onNone: () => Effect.succeedNone,
          onSome: (present) => Effect.flatMap(challengeId(token), present.take),
        }),
      ),
  };
});
