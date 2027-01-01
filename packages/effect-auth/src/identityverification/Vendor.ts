/** What the vendor clients share: one JSON call each way, and the webhook body. */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import type { HttpClient, HttpClientRequest } from "effect/http";
import * as Errors from "../Errors.ts";
import * as OutboundHttp from "../OutboundHttp.ts";
import { IdentityVerificationError } from "./Provider.ts";

/** A vendor's field that may be missing or `null`. */
export const nullish = <S extends Schema.Top>(schema: S) =>
  Schema.optionalKey(Schema.NullOr(schema));

type Call<A> = (
  request: HttpClientRequest.HttpClientRequest,
) => Effect.Effect<A, Errors.AuthError, HttpClient.HttpClient>;

/** The two ways to send a request to a vendor. */
export interface VendorCalls<A> {
  readonly optional: Call<Option.Option<A>>;
  readonly required: Call<A>;
}

const failed = (message: string, cause?: unknown) =>
  new Errors.AuthError({ message, ...(cause !== undefined && { cause }) });

/**
 * Send requests to `vendor` and decode its answers. `optional` answers `None`
 * to a `404`; every other failure is an `AuthError` that quotes nothing of the
 * answer, which can hold personal data.
 */
export const callVendor = <A, I>(
  vendor: string,
  schema: Schema.Codec<A, I>,
  authorize: (request: HttpClientRequest.HttpClientRequest) => HttpClientRequest.HttpClientRequest,
): VendorCalls<A> => {
  const decode = Schema.decodeUnknownEffect(Schema.fromJsonString(schema));
  const send = (request: HttpClientRequest.HttpClientRequest) =>
    OutboundHttp.sendWith(authorize(request)).pipe(
      Effect.mapError((cause) => failed(`${vendor} could not be reached`, cause)),
    );
  const read = (response: OutboundHttp.Response) =>
    OutboundHttp.isOk(response)
      ? decode(response.body).pipe(
          // The schema error would quote the answer.
          Effect.mapError(() => failed(`${vendor} answered an unexpected body`)),
        )
      : Effect.andThen(
          Effect.logWarning(`${vendor} answered ${response.status}`),
          Effect.fail(failed(`${vendor} refused the request (${response.status})`)),
        );
  return {
    required: (request) => Effect.flatMap(send(request), read),
    optional: (request) =>
      Effect.flatMap(send(request), (response) =>
        response.status === 404 ? Effect.succeedNone : Effect.asSome(read(response)),
      ),
  };
};

/** Parse an authenticated webhook body. */
export const decodeEvent = <A, I>(schema: Schema.Codec<A, I>) => {
  const decode = Schema.decodeUnknownEffect(Schema.fromJsonString(schema));
  return (body: string) =>
    decode(body).pipe(
      Effect.mapError(
        () =>
          new IdentityVerificationError({
            reason: "webhook-payload",
            message: "Webhook body is not an event",
          }),
      ),
    );
};
