/**
 * Where a session was issued from, recorded coarsely: the browser and OS
 * family, a keyed digest of the /24 or /64 network and the country, each when
 * known. `SessionService.createSession` stamps it from the request the HTTP
 * tier describes in {@link CurrentClientRequest}, so the session list can say
 * "Firefox on macOS" and a plugin can notice a session moving
 * (`SessionGeoBindingPlugin`). Raw addresses and full user agents are never
 * stored.
 *
 * @since 0.13.0
 * @module ClientContext
 */
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { networkPrefix } from "./ClientIP.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as RootSecret from "./RootSecret.ts";
import type * as Types from "./Types.ts";
import { CLIENT_CONTEXT_ATTRIBUTE } from "./Types.ts";

export { CLIENT_CONTEXT_ATTRIBUTE };

/**
 * What the current request says about its client, as the HTTP tier read it:
 * the `User-Agent` header, the resolved address (`ClientIP`) and the country
 * a `ClientGeo` source gave. Only {@link summarize} reads it, and only its
 * summary is stored.
 *
 * @since 0.13.0
 */
export interface ClientRequest {
  readonly userAgent?: string;
  readonly address?: string;
  readonly country?: string;
}

/**
 * The client of the request being served. `Http.make` provides it per
 * request; outside a request it is empty, so a session minted by a job
 * records no context.
 *
 * @since 0.13.0
 */
export const CurrentClientRequest: Context.Reference<ClientRequest> =
  Context.Reference<ClientRequest>("@effect-auth/ClientContext/CurrentClientRequest", {
    defaultValue: () => ({}),
  });

/**
 * The stored summary, under the session's `clientContext` attribute. Every
 * member is optional: a request without a user agent, an address or a
 * country source records what it has.
 *
 * @since 0.13.0
 */
export const ClientContext = Schema.Struct({
  /** The browser and OS family, such as `"Firefox on macOS"`. */
  userAgent: Schema.optionalKey(Schema.String),
  /** The base64url HMAC of the /24 or /64 network (`RootSecret.networkHasher`). */
  network: Schema.optionalKey(Schema.String),
  /** The ISO 3166-1 alpha-2 country, upper case. */
  country: Schema.optionalKey(Schema.String),
});

/**
 * @since 0.13.0
 */
export type ClientContext = typeof ClientContext.Type;

const decodeClientContext = Schema.decodeUnknownOption(ClientContext);

/**
 * The context `session` was issued with; empty for a session issued outside
 * a request or before the context was recorded.
 *
 * @since 0.13.0
 */
export const clientContextOf = (session: Types.Session): ClientContext =>
  Option.getOrElse(decodeClientContext(session.attributes[CLIENT_CONTEXT_ATTRIBUTE]), () => ({}));

/** Only this much of a `User-Agent` is read, so a long header costs nothing. */
const USER_AGENT_PREFIX = 512;

const BROWSERS: ReadonlyArray<readonly [marker: string, family: string]> = [
  ["Edg/", "Edge"],
  ["EdgiOS/", "Edge"],
  ["OPR/", "Opera"],
  ["SamsungBrowser/", "Samsung Internet"],
  ["Firefox/", "Firefox"],
  ["FxiOS/", "Firefox"],
  ["CriOS/", "Chrome"],
  ["Chrome/", "Chrome"],
  ["Safari/", "Safari"],
];

const SYSTEMS: ReadonlyArray<readonly [marker: string, family: string]> = [
  ["Windows NT", "Windows"],
  ["iPhone", "iOS"],
  ["iPad", "iPadOS"],
  ["Android", "Android"],
  ["CrOS", "ChromeOS"],
  ["Mac OS X", "macOS"],
  ["Linux", "Linux"],
];

const familyIn = (
  agent: string,
  table: ReadonlyArray<readonly [string, string]>,
): Option.Option<string> =>
  Option.map(
    Option.fromNullishOr(table.find(([marker]) => agent.includes(marker))),
    ([, family]) => family,
  );

/**
 * The browser and OS family of a `User-Agent`, such as `"Firefox on macOS"`,
 * or whichever of the two is known. Versions and everything else are
 * dropped. A plain substring scan: no regular expression meets the header.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import * as Option from "effect/Option"
 * import { userAgentFamily } from "@thomasfosterau/effect-auth/ClientContext"
 *
 * assert.deepEqual(
 *   userAgentFamily(
 *     "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:133.0) Gecko/20100101 Firefox/133.0",
 *   ),
 *   Option.some("Firefox on macOS"),
 * )
 * assert.deepEqual(userAgentFamily("curl/8.7.1"), Option.none())
 * ```
 *
 * @since 0.13.0
 */
export const userAgentFamily = (userAgent: string): Option.Option<string> => {
  const agent = userAgent.slice(0, USER_AGENT_PREFIX);
  const browser = familyIn(agent, BROWSERS);
  const system = familyIn(agent, SYSTEMS);
  return Option.isSome(browser) && Option.isSome(system)
    ? Option.some(`${browser.value} on ${system.value}`)
    : Option.orElse(browser, () => system);
};

const countryCode = /^[A-Z][A-Z0-9]$/;

/**
 * A country a `ClientGeo` source gave, as two upper-case characters, or
 * `None` for anything else and for `XX`, the "unknown" Cloudflare sends.
 *
 * @since 0.13.0
 */
export const normalizeCountry = (raw: string): Option.Option<string> => {
  const code = raw.trim().toUpperCase();
  return countryCode.test(code) && code !== "XX" ? Option.some(code) : Option.none();
};

/**
 * The function that turns a request's {@link ClientRequest} into the summary
 * a session stores, `None` when nothing about the client is known. The
 * network is recorded only when a `RootSecret` is in context where it is
 * built, since it is keyed with it.
 *
 * @since 0.13.0
 */
export const summarizer: Effect.Effect<
  (request: ClientRequest) => Effect.Effect<Option.Option<ClientContext>>
> = Effect.serviceOption(RootSecret.RootSecret).pipe(
  Effect.flatMap(
    Option.match({
      onNone: () => Effect.succeedNone,
      onSome: (rootSecret) =>
        RootSecret.networkHasher.pipe(
          Effect.provideService(RootSecret.RootSecret, rootSecret),
          PlatformCrypto.provide,
          Effect.asSome,
        ),
    }),
  ),
  Effect.map((hasher) => (request: ClientRequest) => summarize(request, hasher)),
);

const summarize = Effect.fnUntraced(function* (
  request: ClientRequest,
  hasher: Option.Option<(network: string) => Effect.Effect<string>>,
) {
  const prefix = Option.flatMap(Option.fromNullishOr(request.address), networkPrefix);
  const network =
    Option.isSome(hasher) && Option.isSome(prefix)
      ? Option.some(yield* hasher.value(prefix.value))
      : Option.none<string>();

  const userAgent = Option.flatMap(Option.fromNullishOr(request.userAgent), userAgentFamily);
  const country = Option.flatMap(Option.fromNullishOr(request.country), normalizeCountry);
  if (Option.isNone(userAgent) && Option.isNone(network) && Option.isNone(country)) {
    return Option.none<ClientContext>();
  }
  const summary: ClientContext = {
    ...(Option.isSome(userAgent) && { userAgent: userAgent.value }),
    ...(Option.isSome(network) && { network: network.value }),
    ...(Option.isSome(country) && { country: country.value }),
  };
  return Option.some(summary);
});

/**
 * What a `ClientGeo` source reads: the request's headers and the platform's
 * own request object (`source`; a Workers `Request`, with its `cf`).
 *
 * @since 0.13.0
 */
export interface GeoRequest {
  readonly headers: Readonly<Record<string, string>>;
  readonly source: unknown;
}

/**
 * Where the country of a request comes from: `Http.make`'s `clientGeo`.
 * Only a value the platform or a trusted proxy sets will do; a header the
 * browser can send is the client's own claim.
 *
 * @since 0.13.0
 */
export type ClientGeo = (request: GeoRequest) => Option.Option<string>;

/**
 * The country Cloudflare sets on a Workers request (`request.cf.country`).
 *
 * @since 0.13.0
 */
export const cloudflareCountry: ClientGeo = (request) => {
  const { source } = request;
  if (!Predicate.hasProperty(source, "cf") || !Predicate.hasProperty(source.cf, "country"))
    return Option.none();
  const { country } = source.cf;
  return Predicate.isString(country) ? Option.some(country) : Option.none();
};

/**
 * The country a trusted proxy writes into a header, such as Cloudflare's
 * `cf-ipcountry` or a load balancer's own. Use it only behind a proxy that
 * overwrites the header on every request.
 *
 * @since 0.13.0
 */
export const countryHeader =
  (name: string): ClientGeo =>
  (request) =>
    Option.fromNullishOr(request.headers[name.toLowerCase()]);
