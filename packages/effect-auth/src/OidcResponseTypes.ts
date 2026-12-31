/**
 * What the OIDC provider's authorization endpoint answers with, and how it
 * reaches the client: OAuth 2.0 Multiple Response Types, OIDC Core §3.2 and
 * §3.3, and Form Post Response Mode. `OidcProvider` re-exports the public part.
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { definedKeys } from "./DefinedKeys.ts";
import type { AlgorithmClaims } from "./Jwt.ts";
import type { OidcAuthorizationParameters } from "./OidcPushedRequest.ts";
import { buildRedirect } from "./OidcUrls.ts";

/**
 * Every `response_type` the provider implements: `code`, and the implicit and
 * hybrid ones `OidcProviderConfig.legacyResponseTypes` turns on.
 *
 * @since 0.20.0
 */
export const OIDC_RESPONSE_TYPES = [
  "code",
  "id_token",
  "id_token token",
  "code id_token",
  "code token",
  "code id_token token",
] as const;
/**
 * One of {@link OIDC_RESPONSE_TYPES}.
 *
 * @since 0.20.0
 */
export type OidcResponseType = (typeof OIDC_RESPONSE_TYPES)[number];

/**
 * Every `response_mode` the provider implements.
 *
 * @since 0.20.0
 */
export const OIDC_RESPONSE_MODES = ["query", "fragment", "form_post"] as const;
/**
 * One of {@link OIDC_RESPONSE_MODES}.
 *
 * @since 0.20.0
 */
export type OidcResponseMode = (typeof OIDC_RESPONSE_MODES)[number];

/**
 * An authorization response for the browser to post to the client (OAuth 2.0
 * Form Post Response Mode): `fields` as a form to `action`.
 *
 * @since 0.20.0
 */
export interface OidcFormPost {
  readonly action: string;
  readonly fields: Readonly<Record<string, string>>;
}

/** An authorization response on its way to the client. */
export interface Delivery {
  readonly redirectTo: string;
  readonly formPost?: OidcFormPost;
}

/** What the provider's configuration turns on. */
export interface Support {
  readonly legacy: boolean;
  readonly formPost: boolean;
}

const VALUES = ["code", "id_token", "token"];

/** `value` as one of {@link OIDC_RESPONSE_TYPES}, whatever order its words come in. */
export const parseResponseType = (value: string): Option.Option<OidcResponseType> => {
  const words = value.split(" ");
  const canonical = Array.filter(VALUES, (word) => Array.contains(words, word));
  return words.length === canonical.length
    ? Array.findFirst(OIDC_RESPONSE_TYPES, (type) => type === canonical.join(" "))
    : Option.none();
};

/** What `type` has the authorization endpoint hand over. */
export const issuedBy = (type: OidcResponseType) => {
  const words = type.split(" ");
  return {
    code: Array.contains(words, "code"),
    idToken: Array.contains(words, "id_token"),
    accessToken: Array.contains(words, "token"),
  };
};

/** Whether `type` hands over a token, and not a code alone. */
export const isLegacy = (type: OidcResponseType): boolean => type !== "code";

/** The response types a provider with `support` answers. */
export const supportedTypes = (support: Support): ReadonlyArray<OidcResponseType> =>
  Array.filter(OIDC_RESPONSE_TYPES, (type) => support.legacy || !isLegacy(type));

/** The response modes a provider with `support` answers in. */
export const supportedModes = (support: Support): ReadonlyArray<OidcResponseMode> =>
  Array.filter(
    OIDC_RESPONSE_MODES,
    (mode) =>
      mode === "query" ||
      (mode === "fragment" && support.legacy) ||
      (mode === "form_post" && support.formPost),
  );

/** The type `request` asks for, when the provider and the client's registration allow it. */
export const allowedType = (
  support: Support,
  registered: ReadonlyArray<string>,
  request: Pick<OidcAuthorizationParameters, "responseType">,
): Option.Option<OidcResponseType> =>
  Option.filter(
    parseResponseType(request.responseType),
    (type) =>
      Array.contains(supportedTypes(support), type) &&
      Array.some(registered, (entry) => Option.contains(parseResponseType(entry), type)),
  );

type ModeRequest = Pick<OidcAuthorizationParameters, "responseType" | "responseMode">;

/** Whether `request` asks for more than a code, in words the provider may not know. */
const asksForTokens = (request: ModeRequest) =>
  Array.some(request.responseType.split(" "), (word) => word === "token" || word === "id_token");

/** The mode `request` names, unless it is unknown, off, or would put a token in a query. */
const requestedMode = (support: Support, request: ModeRequest) =>
  Array.findFirst(
    supportedModes(support),
    (mode) => mode === request.responseMode && !(mode === "query" && asksForTokens(request)),
  );

/** Whether `request` names a response mode the provider can't answer it in. */
export const refusesMode = (support: Support, request: ModeRequest): boolean =>
  request.responseMode !== undefined && Option.isNone(requestedMode(support, request));

/**
 * The mode `request` is answered in, an error included: the one it names when
 * that is allowed, else its response type's default.
 */
export const modeOf = (support: Support, request: ModeRequest): OidcResponseMode =>
  Option.getOrElse(requestedMode(support, request), () =>
    support.legacy && asksForTokens(request) ? "fragment" : "query",
  );

const decodeModeClaim = Schema.decodeUnknownOption(
  Schema.fromJsonString(Schema.Struct({ response_mode: Schema.String })),
);

/** The `response_mode` a request object names. */
const objectMode = (requestObject: string): Option.Option<string> =>
  Array.get(requestObject.split("."), 1).pipe(
    Option.flatMap((payload) => Result.getSuccess(Base64Url.decodeString(payload))),
    Option.flatMap(decodeModeClaim),
    Option.map((claims) => claims.response_mode),
  );

/**
 * `request`, with the mode its request object names when it names none itself.
 * The provider refuses such an object unverified and otherwise unread, but the
 * client hears of the refusal only in the mode it listens in.
 */
export const withObjectMode = (
  request: ModeRequest & { readonly request?: string },
): ModeRequest => ({
  responseType: request.responseType,
  ...definedKeys({
    responseMode:
      request.responseMode ??
      Option.getOrUndefined(Option.flatMap(Option.fromUndefinedOr(request.request), objectMode)),
  }),
});

/** Send `params` to `redirectUri` in `mode`. */
export const deliver = (
  mode: OidcResponseMode,
  redirectUri: string,
  params: Readonly<Record<string, string>>,
): Delivery => {
  if (mode === "form_post") {
    return { redirectTo: redirectUri, formPost: { action: redirectUri, fields: params } };
  }
  if (mode === "query") return { redirectTo: buildRedirect(redirectUri, params) };
  // `%20`, not `+`: a client that only percent-decodes its fragment reads it too.
  const fragment = Array.map(
    Record.toEntries(params),
    ([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`,
  ).join("&");
  return { redirectTo: `${redirectUri}#${fragment}` };
};

/** `delivery` with one more parameter, wherever it carries the others. */
export const withParameter = (delivery: Delivery, name: string, value: string): Delivery => {
  const { formPost, redirectTo } = delivery;
  if (formPost !== undefined) {
    return { redirectTo, formPost: { ...formPost, fields: { ...formPost.fields, [name]: value } } };
  }
  // A redirect URI has no fragment, so one here is the response's own.
  return {
    redirectTo: redirectTo.includes("#")
      ? `${redirectTo}&${encodeURIComponent(name)}=${encodeURIComponent(value)}`
      : buildRedirect(redirectTo, { [name]: value }),
  };
};

/** The hash in a JWS algorithm; for EdDSA, the SHA-512 that Ed25519 uses. */
const hashOf = (algorithm: string) => {
  if (algorithm.endsWith("256")) return Digest.sha256;
  return algorithm.endsWith("384") ? Digest.sha384 : Digest.sha512;
};

/**
 * The claims that bind an ID token to what is handed over beside it: each is
 * the left half of the value's hash (OIDC Core §3.2.2.9 and §3.3.2.11).
 */
export const bindingClaims =
  (
    digest: Digest.Digest["Service"],
    beside: { readonly code: Option.Option<string>; readonly accessToken: Option.Option<string> },
  ): AlgorithmClaims =>
  (algorithm) => {
    const halfHash = (value: string) =>
      Effect.map(digest.digest(hashOf(algorithm), new TextEncoder().encode(value)), (bytes) =>
        Base64Url.encode(bytes.subarray(0, bytes.length / 2)),
      );
    return Effect.all(
      Record.getSomes({
        at_hash: Option.map(beside.accessToken, halfHash),
        c_hash: Option.map(beside.code, halfHash),
      }),
      { concurrency: 1 },
    );
  };
