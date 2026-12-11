/**
 * The bearer token a request presents in `Authorization: Bearer`.
 *
 * @internal
 */
import * as Option from "effect/Option";
import { HttpServerRequest } from "effect/http";

/** The `Authorization: Bearer` value of a request, if any. */
export const bearerToken = (
  request: HttpServerRequest.HttpServerRequest,
): Option.Option<string> => {
  const auth = request.headers["authorization"];
  return auth !== undefined && auth.startsWith("Bearer ")
    ? Option.some(auth.slice(7))
    : Option.none();
};
