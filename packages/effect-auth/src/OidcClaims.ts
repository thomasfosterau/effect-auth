/**
 * The OIDC `claims` request parameter (OIDC Core §5.5) and the subject each
 * client sees (§8). Internal to `OidcProvider.ts`.
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import type { Mac } from "effect/crypto";
import { hmacWith } from "./Cipher.ts";
import { definedKeys } from "./DefinedKeys.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import type * as Types from "./Types.ts";

const ClaimRequest = Schema.NullOr(
  Schema.Struct({
    essential: Schema.optionalKey(Schema.Boolean),
    value: Schema.optionalKey(Schema.Json),
    values: Schema.optionalKey(Schema.Array(Schema.Json)),
  }),
);
const ClaimRequests = Schema.Record(Schema.String, ClaimRequest);
type ClaimRequests = typeof ClaimRequests.Type;

const decodeClaims = Schema.decodeOption(
  Schema.fromJsonString(
    Schema.Struct({
      userinfo: Schema.optionalKey(Schema.NullOr(ClaimRequests)),
      id_token: Schema.optionalKey(Schema.NullOr(ClaimRequests)),
    }),
  ),
);

/** The `profile` claims an application may map (OIDC Core §5.4); `updated_at` is the user's own. */
export interface ProfileClaims {
  readonly name?: string;
  readonly family_name?: string;
  readonly given_name?: string;
  readonly middle_name?: string;
  readonly nickname?: string;
  readonly preferred_username?: string;
  readonly profile?: string;
  readonly picture?: string;
  readonly website?: string;
  readonly gender?: string;
  readonly birthdate?: string;
  readonly zoneinfo?: string;
  readonly locale?: string;
}

/** The {@link ProfileClaims} no `User` field holds. */
export const MAPPED_PROFILE_CLAIMS = [
  "family_name",
  "given_name",
  "middle_name",
  "nickname",
  "preferred_username",
  "profile",
  "website",
  "gender",
  "birthdate",
  "zoneinfo",
  "locale",
] as const satisfies ReadonlyArray<keyof ProfileClaims>;

/** The scope whose consent covers each claim about the user. */
const CLAIM_SCOPES: Record.ReadonlyRecord<string, string> = {
  ...Record.fromIterableWith(
    ["name", "picture", "updated_at", ...MAPPED_PROFILE_CLAIMS],
    (claim) => [claim, "profile"],
  ),
  email: "email",
  email_verified: "email",
};

/** The scopes that cover `claims`, for consent. */
export const scopesOfClaims = (claims: ReadonlyArray<string>): ReadonlyArray<string> =>
  Array.dedupe(Array.getSomes(claims.map((claim) => Record.get(CLAIM_SCOPES, claim))));

/** A `claims` parameter as the provider acts on it. */
export interface RequestedClaims {
  /** Claims about the user to add to userinfo and to the ID token. */
  readonly userinfo: ReadonlyArray<string>;
  readonly idToken: ReadonlyArray<string>;
  /** The one user the client accepts, by `sub`. */
  readonly subject: Option.Option<Schema.Json>;
  /** The `acr` values the client insists on; empty when it does not. */
  readonly essentialAcr: ReadonlyArray<string>;
}

export const noClaims: RequestedClaims = {
  userinfo: [],
  idToken: [],
  subject: Option.none(),
  essentialAcr: [],
};

const acceptedValues = (requests: ClaimRequests, claim: string): ReadonlyArray<Schema.Json> =>
  Option.match(Record.get(requests, claim), {
    onNone: () => [],
    onSome: (request) => [
      ...(request?.value === undefined ? [] : [request.value]),
      ...(request?.values ?? []),
    ],
  });

const supportedClaims = (requests: ClaimRequests, mayAsk: (scope: string) => boolean) =>
  Record.keys(requests).filter((claim) => Option.exists(Record.get(CLAIM_SCOPES, claim), mayAsk));

/**
 * Read a `claims` parameter, or `None` when it is malformed. A claim the
 * provider does not support, or whose scope `mayAsk` refuses, is left out, as
 * §5.5.1 has it: even an essential claim is not an error.
 */
export const parseClaims = (
  parameter: string,
  mayAsk: (scope: string) => boolean,
): Option.Option<RequestedClaims> =>
  Option.map(decodeClaims(parameter), (decoded) => {
    const idToken = decoded.id_token ?? {};
    const essentialAcr = Option.exists(
      Record.get(idToken, "acr"),
      (request) => request?.essential === true,
    );
    return {
      userinfo: supportedClaims(decoded.userinfo ?? {}, mayAsk),
      idToken: supportedClaims(idToken, mayAsk),
      subject: Array.head(acceptedValues(idToken, "sub")),
      essentialAcr: essentialAcr
        ? acceptedValues(idToken, "acr").filter(Schema.is(Schema.String))
        : [],
    };
  });

const isLoopback = (host: string): boolean =>
  host === "localhost" || host === "[::1]" || /^127(\.\d+){3}$/.test(host);

/**
 * The sector a client's pairwise subjects belong to (§8.1): the host of its
 * `sector_identifier_uri`, else the one https host its redirect URIs share.
 * Any other client is a sector of its own: a loopback address or a private-use
 * scheme names no one, and would put unrelated applications together.
 */
export const sectorOf = (client: {
  readonly clientId: string;
  readonly redirectUris: ReadonlyArray<string>;
  readonly sectorIdentifierUri?: string;
}): string => {
  if (client.sectorIdentifierUri !== undefined) {
    return `host:${new URL(client.sectorIdentifierUri).host}`;
  }
  const hosts = Array.dedupe(
    client.redirectUris.map((uri) => {
      const url = new URL(uri);
      return url.protocol === "https:" && !isLoopback(url.hostname) ? url.host : "";
    }),
  );
  const [host = ""] = hosts;
  return hosts.length === 1 && host !== "" ? `host:${host}` : `client:${client.clientId}`;
};

/**
 * The subject `userId` has in `sector`: an HMAC-SHA384, whatever the crypto
 * profile, since a subject that changed would be another user to the client.
 */
export const pairwiseSubject = (key: Mac.Key, sector: string, userId: string) =>
  hmacWith(key, `${sector}\n${userId}`).pipe(Effect.map(Base64Url.encode));

const decodeRedirectUris = Schema.decodeUnknownEffect(Schema.Array(Schema.String));

/** The redirect URIs a `sector_identifier_uri` document lists, or `None` when it can't be read. */
export const fetchSectorRedirectUris = (outbound: OutboundHttp.Outbound, url: string) =>
  Effect.gen(function* () {
    const response = yield* OutboundHttp.send(
      outbound.client,
      OutboundHttp.getJson(url),
      outbound.limits,
      outbound.urlPolicy,
    );
    if (!OutboundHttp.isOk(response)) {
      yield* OutboundHttp.logUpstreamFailure("sector_identifier_uri request failed", response);
      return Option.none<ReadonlyArray<string>>();
    }

    return Option.some(
      yield* OutboundHttp.parseJson(response.body).pipe(Effect.flatMap(decodeRedirectUris)),
    );
  }).pipe(Effect.catch(() => Effect.succeedNone));

/** The claims a grant records, when the request asked for any. */
export const grantedClaims = ({ idToken, userinfo }: RequestedClaims) =>
  Array.isReadonlyArrayEmpty([...idToken, ...userinfo]) ? {} : { claims: { idToken, userinfo } };

/** Whether a claim goes out: its scope was granted, or it was asked for by name. */
export const releasedBy =
  (scopes: ReadonlyArray<string>, requested: ReadonlyArray<string>) =>
  (claim: string, scope: string): boolean =>
    scopes.includes(scope) || requested.includes(claim);

/** The `profile` claims among `claims` that `releases` lets out. */
const releaseProfile = (
  claims: Record.ReadonlyRecord<string, string | number>,
  releases: ReturnType<typeof releasedBy>,
): Record<string, string | number> =>
  Record.filter(
    claims,
    (_, claim) =>
      Option.contains(Record.get(CLAIM_SCOPES, claim), "profile") && releases(claim, "profile"),
  );

/**
 * The user's released `profile` claims: their own fields under what the
 * application maps. A mapped key that is no `profile` claim is dropped, so a
 * mapping never sets `sub` or `email`.
 */
export const profileClaimsOf = (
  user: Types.User,
  mapped: ProfileClaims,
  releases: ReturnType<typeof releasedBy>,
): Record<string, string | number> =>
  releaseProfile(
    {
      ...definedKeys({ name: user.name, picture: user.image }),
      ...definedKeys({ ...mapped }),
      updated_at: Math.floor(DateTime.toEpochMillis(user.updatedAt) / 1000),
    },
    releases,
  );
