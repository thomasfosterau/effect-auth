/**
 * Session geo-binding: refuses a session presented from another country than
 * the one it was issued in, a practical brake on a stolen cookie that
 * binding to an address would make unusable on mobile networks.
 *
 * @module plugins/session-geo-binding
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { clientContextOf, CurrentClientRequest, normalizeCountry } from "../ClientContext.ts";
import * as Errors from "../Errors.ts";
import * as Hooks from "../Hooks.ts";
import * as Obs from "../Observability.ts";

/** Options for {@link SessionGeoBindingPlugin}. */
export interface SessionGeoBindingOptions {
  /**
   * Refuse a session that recorded a country when the request has none, as
   * a request that reached the app around the proxy setting it would. Off by
   * default, so a gap in the country source never signs everyone out.
   */
  readonly refuseUnknownCountry?: boolean;
}

/**
 * Compares the country a session was issued in (`ClientContext`) with the
 * current request's on every validation (`afterValidateSession`), and refuses
 * the session with `SessionLocationChangedError` (`401` over HTTP) when they
 * differ. A session that recorded no country is let through. Needs
 * `Http.make`'s `clientGeo`, which records the country at sign-in and
 * describes each request. A session served from the cookie cache is not
 * validated, so it is not checked until the cache entry expires.
 *
 * Spans and metrics carry the outcome only, never a country.
 *
 * @since 0.13.0
 */
export const SessionGeoBindingPlugin = (options: SessionGeoBindingOptions = {}) =>
  Hooks.makePlugin(
    Effect.succeed({
      afterValidateSession: Hooks.Hooks.tap(({ session }) =>
        Effect.gen(function* () {
          const issued = clientContextOf(session).country;
          if (issued === undefined) return yield* Obs.recordSessionBinding("unrecorded");
          const request = yield* CurrentClientRequest;
          const current = Option.flatMap(Option.fromNullishOr(request.country), normalizeCountry);
          if (Option.isNone(current) && options.refuseUnknownCountry !== true) {
            return yield* Obs.recordSessionBinding("unknown");
          }
          if (Option.contains(current, issued)) return yield* Obs.recordSessionBinding("match");
          yield* Obs.recordSessionBinding("changed");
          return yield* new Errors.SessionLocationChangedError({
            message: "Session presented from another location",
          });
        }),
      ),
    }),
  );
