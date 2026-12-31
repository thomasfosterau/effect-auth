/**
 * The Shared Signals Framework endpoints, served on the `ssf` group with the
 * wire format SSF 1.0 and RFC 8935 fix.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Struct from "effect/Struct";
import { HttpEffect, type HttpServerRequest, HttpServerResponse } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import type { AuthError } from "../Errors.ts";
import { type SsfError, SsfReceiver } from "../sharedsignals/Receiver.ts";
import { type SsfStreamError, SsfTransmitter } from "../sharedsignals/Transmitter.ts";
import { bearerToken } from "./Bearer.ts";
import { noStore } from "./CacheControl.ts";
import { internalServerError } from "./Failures.ts";
import { AuthApi } from "./HttpApi.ts";
import * as S from "./HttpApiSchema.ts";

const requireTransmitter = Effect.flatMap(
  Effect.serviceOption(SsfTransmitter),
  Option.match({
    onNone: () =>
      Effect.fail(new S.NotFound({ message: "The Shared Signals transmitter is not enabled" })),
    onSome: Effect.succeed,
  }),
);

/** The transmitter and the receiver whose bearer token the request carries. */
const requireStreamReceiver = Effect.fn("requireStreamReceiver")(function* (
  request: HttpServerRequest.HttpServerRequest,
) {
  const transmitter = yield* requireTransmitter;
  yield* noStore;
  const token = bearerToken(request);
  const receiver = Option.isSome(token)
    ? yield* transmitter.authenticate(token.value)
    : Option.none();
  if (Option.isNone(receiver)) {
    return yield* new S.Unauthorized({ message: "Missing or unknown receiver token" });
  }

  return { transmitter, receiver: receiver.value };
});

type StreamFailure = S.BadRequest | S.NotFound | S.TooManyRequests | S.InternalServerError;

/** A stream call's refusals as the statuses SSF 1.0 §8.1 gives them. */
const streamFailures = <A, R>(
  self: Effect.Effect<A, SsfStreamError | AuthError, R>,
): Effect.Effect<A, StreamFailure, R> =>
  Effect.catchTags(self, {
    SsfStreamError: (error): Effect.Effect<never, StreamFailure> => {
      const body = { message: error.message, code: error.code };
      return Match.value(error.code).pipe(
        Match.when("stream_not_found", () => Effect.fail(new S.NotFound(body))),
        Match.when("too_many_requests", () => Effect.fail(new S.TooManyRequests(body))),
        Match.orElse(() => Effect.fail(new S.BadRequest(body))),
      );
    },
    AuthError: internalServerError,
  });

/** A refused SET as RFC 8935 §2.3 answers it, its description in English. */
const refuseDelivery = (error: SsfError) =>
  Effect.logWarning("[effect-auth] shared signals event refused", error).pipe(
    Effect.andThen(
      HttpEffect.appendPreResponseHandler((_request, response) =>
        Effect.succeed(HttpServerResponse.setHeader(response, "content-language", "en")),
      ),
    ),
    Effect.andThen(
      Effect.fail(new S.SsfDeliveryError({ err: error.code, description: error.message })),
    ),
  );

/** Layer implementing the `ssf` group handlers. */
export const ssfGroupLayer = HttpApiBuilder.group(AuthApi, "ssf", (handlers) =>
  handlers
    .handle("ssfConfiguration", () =>
      Effect.map(requireTransmitter, (transmitter) => transmitter.configuration),
    )
    .handle("ssfCreateStream", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        return yield* transmitter.createStream(receiver, payload).pipe(
          Effect.catchIf(
            (error) => error.code === "stream_limit_reached",
            (error) => Effect.fail(new S.Conflict({ message: error.message, code: error.code })),
            streamFailures,
          ),
        );
      }),
    )
    .handle("ssfReadStreams", ({ query, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        return yield* query.stream_id === undefined
          ? streamFailures(transmitter.listStreams(receiver))
          : streamFailures(transmitter.getStream(receiver, query.stream_id));
      }),
    )
    .handle("ssfUpdateStream", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        return yield* transmitter
          .updateStream(receiver, payload.stream_id, Struct.omit(payload, ["stream_id"]))
          .pipe(streamFailures);
      }),
    )
    .handle("ssfReplaceStream", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        return yield* transmitter
          .replaceStream(receiver, payload.stream_id, Struct.omit(payload, ["stream_id"]))
          .pipe(streamFailures);
      }),
    )
    .handle("ssfDeleteStream", ({ query, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        yield* transmitter.deleteStream(receiver, query.stream_id).pipe(streamFailures);
      }),
    )
    .handle("ssfReadStatus", ({ query, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        return yield* transmitter.getStatus(receiver, query.stream_id).pipe(streamFailures);
      }),
    )
    .handle("ssfUpdateStatus", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        return yield* transmitter.setStatus(receiver, payload).pipe(streamFailures);
      }),
    )
    .handle("ssfAddSubject", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        yield* transmitter
          .addSubject(receiver, payload.stream_id, payload.subject)
          .pipe(streamFailures);
      }),
    )
    .handle("ssfRemoveSubject", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        yield* transmitter
          .removeSubject(receiver, payload.stream_id, payload.subject)
          .pipe(streamFailures);
      }),
    )
    .handle("ssfVerifyStream", ({ payload, request }) =>
      Effect.gen(function* () {
        const { transmitter, receiver } = yield* requireStreamReceiver(request);
        yield* transmitter
          .requestVerification(receiver, payload.stream_id, payload.state)
          .pipe(streamFailures);
      }),
    )
    .handle("ssfReceiveEvent", ({ payload, request }) =>
      Effect.gen(function* () {
        const receiver = yield* Effect.serviceOption(SsfReceiver);
        if (Option.isNone(receiver)) {
          return yield* new S.NotFound({ message: "The Shared Signals receiver is not enabled" });
        }
        yield* noStore;
        return yield* receiver.value
          .receive(payload, request.headers["authorization"])
          .pipe(Effect.catchTags({ SsfError: refuseDelivery, AuthError: internalServerError }));
      }),
    ),
);
