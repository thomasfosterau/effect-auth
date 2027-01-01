/**
 * Binding the library's own sessions to a key the client holds (RFC 9449
 * DPoP), so a stolen bearer token is useless without the key.
 *
 * A request carrying a `DPoP` proof has the proof checked and its `jti`
 * spent ({@link verifyDpopProof}); the proof key's thumbprint is then the
 * request's {@link PresentedDpopKey}. `SessionService.createSession` stamps
 * that thumbprint on a session it issues (`Types.DPOP_JKT_ATTRIBUTE`), and
 * `validateSession` accepts a bound session only when the request presents a
 * proof by the same key. `Http.make` does both for every request under its
 * `sessionDpop` option; a host serving the HTTP groups another way provides
 * {@link PresentedDpopKey} itself, and without it a bound session never
 * validates.
 *
 * @since 0.13.0
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Dpop from "./OidcDpop.ts";
import type { OidcJwtReplayStore } from "./OidcProvider.ts";
import * as Errors from "./Errors.ts";
import { hashToken } from "./TokenHash.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { DPOP_JKT_ATTRIBUTE, type Session } from "./Types.ts";

/**
 * The key of a DPoP proof the current request carried, after
 * {@link verifyDpopProof} accepted it: its thumbprint, and, when the request
 * presented a session token under the `DPoP` scheme (which the proof's `ath`
 * was checked against), every id that token may be stored under (its digests);
 * empty otherwise.
 *
 * @since 0.13.0
 * @category models
 */
export interface PresentedKey {
  readonly thumbprint: string;
  readonly sessionIds: ReadonlyArray<string>;
}

/**
 * The {@link PresentedKey} of the current request; `None` for a request
 * without a proof.
 *
 * @since 0.13.0
 * @category references
 */
export const PresentedDpopKey: Context.Reference<Option.Option<PresentedKey>> = Context.Reference<
  Option.Option<PresentedKey>
>("@effect-auth/SessionBinding/PresentedDpopKey", { defaultValue: () => Option.none() });

/**
 * A DPoP proof that was refused (RFC 9449 §7.1 `invalid_dpop_proof`).
 *
 * @since 0.13.0
 * @category errors
 */
export class DpopProofError extends Schema.TaggedError<
  DpopProofError,
  { readonly brand: unique symbol }
>()("DpopProofError", {
  message: Schema.String,
}) {}

/**
 * What a session request's proof must name: the request's method and its
 * URL (whose query and fragment are ignored), and, when it presents a session token
 * under the `DPoP` scheme, that token (whose hash the proof's `ath` carries).
 *
 * @since 0.13.0
 * @category models
 */
export interface DpopRequest {
  readonly proof: string;
  readonly method: string;
  readonly url: string;
  readonly accessToken?: string;
}

/**
 * Check a DPoP proof (RFC 9449 §4.3) and spend its `jti` in `replayStore`,
 * answering the thumbprint of its key.
 *
 * @since 0.13.0
 * @category verification
 */
export const verifyDpopProof = (
  replayStore: typeof OidcJwtReplayStore.Service,
  request: DpopRequest,
): Effect.Effect<string, DpopProofError | Errors.AuthError> =>
  Effect.gen(function* () {
    const checked = yield* Dpop.checkProof(request.proof, {
      method: request.method,
      url: request.url,
      now: yield* Clock.currentTimeMillis,
      ...(request.accessToken !== undefined && { accessToken: request.accessToken }),
    });
    if ("failure" in checked) return yield* new DpopProofError({ message: checked.failure });
    const fresh = yield* replayStore.claim({
      key: yield* hashToken(`session-dpop:${checked.jkt}:${checked.jti}`).pipe(
        PlatformCrypto.provide,
      ),
      expiresAt: DateTime.makeUnsafe(checked.expiresAt),
    });
    if (!fresh) return yield* new DpopProofError({ message: "DPoP proof was already used" });

    return checked.jkt;
  });

/**
 * The key `session` is bound to, or `None` for an unbound session.
 *
 * @since 0.13.0
 * @category getters
 */
export const boundKey = (session: Session): Option.Option<string> =>
  Option.liftPredicate(session.attributes[DPOP_JKT_ATTRIBUTE], Predicate.isString);

/**
 * Succeed for an unbound session, or for a bound one when the request's
 * {@link PresentedDpopKey} is the key it is bound to and was proved over this
 * session's own token (presented as `Authorization: DPoP`, never a cookie or
 * `Bearer`); otherwise fail with `SessionNotFoundError`, as for a token
 * nobody issued.
 *
 * @since 0.13.0
 * @category verification
 */
export const requirePresentedKey = (
  session: Session,
): Effect.Effect<void, Errors.SessionNotFoundError> =>
  Effect.gen(function* () {
    const bound = boundKey(session);
    if (Option.isNone(bound)) return yield* Effect.void;
    const presented = yield* PresentedDpopKey;
    if (
      Option.exists(
        presented,
        (key) => key.thumbprint === bound.value && Array.contains(key.sessionIds, session.id),
      )
    ) {
      return yield* Effect.void;
    }
    return yield* new Errors.SessionNotFoundError({
      message: "This session needs a DPoP proof by the key it is bound to",
      sessionId: session.id,
    });
  });
