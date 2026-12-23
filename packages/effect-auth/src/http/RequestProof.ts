/**
 * The key a request's DPoP proof or bound cookie proves, checked once before any handler runs.
 *
 * @internal
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as SessionBinding from "../SessionBinding.ts";
import * as DeviceBoundSession from "../DeviceBoundSession.ts";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import { HttpServerRequest, HttpServerResponse } from "effect/http";
import { RootSecret } from "../RootSecret.ts";
import { OidcJwtReplayStore } from "../OidcProvider.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { sessionIds } from "./RequestSession.ts";

/** The session a request's bound cookie names, when it verifies now. */
export const presentedBoundCookie = (value?: string): Effect.Effect<Option.Option<string>> =>
  Effect.gen(function* () {
    const rootSecret = yield* Effect.serviceOption(RootSecret);
    if (value === undefined || Option.isNone(rootSecret)) return Option.none();
    return yield* DeviceBoundSession.verifyBoundCookie(value, yield* Clock.currentTimeMillis).pipe(
      Effect.provideService(RootSecret, rootSecret.value),
      PlatformCrypto.provide,
    );
  });

/**
 * The URL the request was made to, as `Http.make`'s handler received it
 * (before the mount prefix is stripped): what a DPoP proof's `htu` names.
 */
export const PublicRequestUrl: Context.Reference<Option.Option<string>> = Context.Reference<
  Option.Option<string>
>("@effect-auth/http/PublicRequestUrl", { defaultValue: () => Option.none() });

/** `401` (presenting a token) or `400` (issuing one) for a refused DPoP proof (RFC 9449 §7.1). */
const dpopRefusal = (message: string, presenting: boolean): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe(
    { message },
    {
      status: presenting ? 401 : 400,
      headers: { "www-authenticate": 'DPoP error="invalid_dpop_proof"' },
    },
  );

/**
 * The key of the request's DPoP proof, checked and spent, or the response
 * refusing it. A request without a proof presents no key, unless it sends a
 * token under the `DPoP` scheme, which needs one. `make` refuses to start
 * without an `OidcJwtReplayStore` ({@link sessionDpopError}).
 */
export const presentedDpopKey = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<
  Result.Result<Option.Option<SessionBinding.PresentedKey>, HttpServerResponse.HttpServerResponse>
> =>
  Effect.gen(function* () {
    const proof = request.headers["dpop"];
    const authorization = request.headers["authorization"];
    const presented =
      authorization !== undefined && authorization.startsWith("DPoP ")
        ? Option.some(authorization.slice("DPoP ".length).trim())
        : Option.none<string>();
    const presenting = Option.isSome(presented);
    if (proof === undefined) {
      return presenting
        ? Result.fail(dpopRefusal("A DPoP-bound token needs a DPoP proof", true))
        : Result.succeed(Option.none<SessionBinding.PresentedKey>());
    }
    // One proof only (RFC 9449 §4.3); a compact JWS has no comma.
    if (proof.includes(",")) {
      return Result.fail(dpopRefusal("A request carries one DPoP proof", presenting));
    }
    const replayStore = yield* Effect.serviceOption(OidcJwtReplayStore);
    if (Option.isNone(replayStore)) {
      return Result.fail(dpopRefusal("DPoP is not enabled", presenting));
    }
    const url = Option.orElse(yield* PublicRequestUrl, () =>
      Option.map(HttpServerRequest.toURL(request), (parsed) => parsed.href),
    );
    if (Option.isNone(url)) {
      return Result.fail(dpopRefusal("The request URL is unknown", presenting));
    }
    return yield* SessionBinding.verifyDpopProof(replayStore.value, {
      proof,
      method: request.method,
      url: url.value,
      ...(Option.isSome(presented) && { accessToken: presented.value }),
    }).pipe(
      Effect.zipWith(
        Option.match(presented, {
          onNone: () => Effect.succeed<ReadonlyArray<string>>([]),
          onSome: sessionIds,
        }),
        (thumbprint, ids) => Result.succeed(Option.some({ thumbprint, sessionIds: ids })),
      ),
      Effect.catchTags({
        DpopProofError: (error) =>
          Effect.succeed(Result.fail(dpopRefusal(error.message, presenting))),
        AuthError: (error) =>
          Effect.logError("[effect-auth] spending a DPoP proof failed", error).pipe(
            Effect.as(
              Result.fail(
                HttpServerResponse.jsonUnsafe(
                  { message: "Internal server error" },
                  { status: 500 },
                ),
              ),
            ),
          ),
      }),
    );
  });
