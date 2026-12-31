/**
 * Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
 * a client whose `client_id` is an https URL serving its own metadata, which
 * MCP 2026-07-28 prefers to dynamic registration. Internal to the OIDC provider.
 */
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import type * as Types from "./Types.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import { definedKeys } from "./DefinedKeys.ts";

/**
 * Whether `clientId` names a metadata document: an https URL with a path,
 * no credentials, no fragment and no dot segments, written in its canonical
 * form (so the document's `client_id` can be compared as a string).
 */
export const isMetadataDocumentUrl = (clientId: string): boolean => {
  const parsed = Option.liftThrowable((id: string) => new URL(id))(clientId);
  if (Option.isNone(parsed)) return false;
  const url = parsed.value;
  return (
    url.protocol === "https:" &&
    url.pathname !== "/" &&
    url.username === "" &&
    url.password === "" &&
    url.hash === "" &&
    !clientId.includes("#") &&
    // The URL parser resolves `.` and `..`, so a URL that had them, or any
    // other non-canonical spelling, no longer equals its own `href`.
    url.href === clientId
  );
};

/** The `token_endpoint_auth_method`s a metadata document may name: no shared secret. */
const SECRETLESS_AUTH_METHODS = ["none", "private_key_jwt"] as const;

/** The members of a metadata document the provider reads; others are ignored. */
const MetadataDocument = Schema.Struct({
  client_id: Schema.String,
  redirect_uris: Schema.Array(Schema.String),
  client_name: Schema.optional(Schema.String),
  client_uri: Schema.optional(Schema.String),
  logo_uri: Schema.optional(Schema.String),
  token_endpoint_auth_method: Schema.optional(Schema.String),
  grant_types: Schema.optional(Schema.Array(Schema.String)),
  response_types: Schema.optional(Schema.Array(Schema.String)),
  scope: Schema.optional(Schema.String),
  jwks: Schema.optional(Schema.Record(Schema.String, Schema.Json)),
  jwks_uri: Schema.optional(Schema.String),
  application_type: Schema.optional(Schema.String),
  post_logout_redirect_uris: Schema.optional(Schema.Array(Schema.String)),
  backchannel_logout_uri: Schema.optional(Schema.String),
  frontchannel_logout_uri: Schema.optional(Schema.String),
  frontchannel_logout_session_required: Schema.optional(Schema.Boolean),
  client_secret: Schema.optional(Schema.Unknown),
  client_secret_expires_at: Schema.optional(Schema.Unknown),
});
const decodeDocument = Schema.decodeUnknownEffect(MetadataDocument);

/** A fetched document, as registration metadata, with how long it may be cached. */
export interface FetchedDocument {
  readonly clientId: string;
  readonly redirectUris: readonly string[];
  readonly clientName: string;
  readonly tokenEndpointAuthMethod: (typeof SECRETLESS_AUTH_METHODS)[number];
  readonly grantTypes?: readonly string[];
  readonly responseTypes?: readonly string[];
  readonly scope?: string;
  readonly jwks?: Types.JsonObject;
  readonly jwksUri?: string;
  /** OIDC Dynamic Client Registration §2 `application_type`, unchecked. */
  readonly applicationType?: string;
  readonly postLogoutRedirectUris?: readonly string[];
  readonly backchannelLogoutUri?: string;
  readonly frontchannelLogoutUri?: string;
  readonly frontchannelLogoutSessionRequired?: boolean;
  /** `logo_uri` and `client_uri`, when they are https URLs, for the consent page. */
  readonly display: Types.JsonObject;
  readonly maxAge: Duration.Duration;
}

/** How long to cache a document, read from its `Cache-Control`. */
export const cacheLifetime = (
  cacheControl: Option.Option<string>,
  options: { readonly defaultMaxAge: Duration.Duration; readonly maxAge: Duration.Duration },
): Duration.Duration => {
  if (Option.isNone(cacheControl)) return Duration.min(options.defaultMaxAge, options.maxAge);
  const directives = cacheControl.value
    .split(",")
    .map((part) => String.toLowerCase(String.trim(part)));
  if (directives.some((directive) => directive === "no-store" || directive === "no-cache"))
    return Duration.zero;
  const maxAge = directives.find((directive) => directive.startsWith("max-age="));
  const seconds = maxAge === undefined ? Number.NaN : Number(maxAge.slice("max-age=".length));
  const lifetime =
    Number.isSafeInteger(seconds) && seconds >= 0
      ? Duration.seconds(seconds)
      : options.defaultMaxAge;
  return Duration.min(lifetime, options.maxAge);
};

const isHttpsUrl = (value: string): boolean =>
  Option.exists(
    Option.liftThrowable((text: string) => new URL(text))(value),
    (url) => url.protocol === "https:",
  );

/** Why a document was refused, for the log; the client sees only an unknown client. */
export class MetadataDocumentError extends Schema.TaggedError<
  MetadataDocumentError,
  { readonly brand: unique symbol }
>()("MetadataDocumentError", {
  message: Schema.String,
}) {}

const refuse = (message: string) => new MetadataDocumentError({ message });

/** Refuse a response that is not a `200` `application/json` body. */
const checkResponse = (
  response: OutboundHttp.Response,
): Effect.Effect<void, MetadataDocumentError> => {
  if (response.status !== 200) return Effect.fail(refuse(`Answered ${response.status}`));
  const essence = String.toLowerCase(
    String.trim((response.headers["content-type"] ?? "").split(";")[0] ?? ""),
  );
  return essence === "application/json"
    ? Effect.void
    : Effect.fail(refuse("Content-Type is not application/json"));
};

/** The document's own checks: it names `clientId`, holds no secret, and needs none. */
const checkDocument = (
  document: typeof MetadataDocument.Type,
  clientId: string,
): Effect.Effect<(typeof SECRETLESS_AUTH_METHODS)[number], MetadataDocumentError> => {
  if (document.client_id !== clientId) {
    return Effect.fail(refuse("client_id does not match the document's URL"));
  }
  if (document.client_secret !== undefined || document.client_secret_expires_at !== undefined) {
    return Effect.fail(refuse("A metadata document must not hold a client secret"));
  }
  const method = document.token_endpoint_auth_method ?? "none";
  return Effect.fromOption(
    Option.fromUndefinedOr(SECRETLESS_AUTH_METHODS.find((message) => message === method)),
    () => refuse(`Unsupported token_endpoint_auth_method: ${method}`),
  );
};

/** `logo_uri` and `client_uri`, kept only when they are https URLs. */
const displayFields = (document: typeof MetadataDocument.Type): Types.JsonObject =>
  definedKeys({
    logo_uri: httpsOnly(Option.fromUndefinedOr(document.logo_uri)),
    client_uri: httpsOnly(Option.fromUndefinedOr(document.client_uri)),
  });

const httpsOnly = (value: Option.Option<string>) =>
  Option.getOrUndefined(Option.filter(value, isHttpsUrl));

/**
 * Fetch and check the document at `clientId`: a `200` with an
 * `application/json` body within `maxBytes`, whose `client_id` is exactly
 * `clientId`, which names redirect URIs and holds no shared secret.
 */
export const fetchDocument = (
  outbound: OutboundHttp.Outbound,
  clientId: string,
  options: {
    readonly maxBytes: number;
    readonly defaultMaxAge: Duration.Duration;
    readonly maxAge: Duration.Duration;
  },
): Effect.Effect<FetchedDocument, MetadataDocumentError> =>
  Effect.gen(function* () {
    const limits = {
      ...outbound.limits,
      maxBodyBytes: Math.min(outbound.limits.maxBodyBytes, options.maxBytes),
    };
    const response = yield* OutboundHttp.send(
      outbound.client,
      OutboundHttp.getJson(clientId),
      limits,
      outbound.urlPolicy,
    ).pipe(Effect.mapError((error) => refuse(`Fetch failed: ${error.reason}`)));
    yield* checkResponse(response);
    const document = yield* OutboundHttp.parseJson(response.body).pipe(
      Effect.flatMap(decodeDocument),
      Effect.mapError(() => refuse("Not a client metadata document")),
    );
    const authMethod = yield* checkDocument(document, clientId);

    return {
      clientId,
      redirectUris: document.redirect_uris,
      clientName: document.client_name ?? new URL(clientId).host,
      tokenEndpointAuthMethod: authMethod,
      ...definedKeys({
        grantTypes: document.grant_types,
        responseTypes: document.response_types,
        scope: document.scope,
        jwks: document.jwks,
        jwksUri: document.jwks_uri,
        applicationType: document.application_type,
        postLogoutRedirectUris: document.post_logout_redirect_uris,
        backchannelLogoutUri: document.backchannel_logout_uri,
        frontchannelLogoutUri: document.frontchannel_logout_uri,
        frontchannelLogoutSessionRequired: document.frontchannel_logout_session_required,
      }),
      display: displayFields(document),
      maxAge: cacheLifetime(Option.fromUndefinedOr(response.headers["cache-control"]), options),
    } satisfies FetchedDocument;
  });
