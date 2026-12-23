/**
 * Vanilla auth client over the HTTP API: plain `fetch` and Promises, one
 * method per endpoint, with absence spelled `Option` (`effect/Option`, its one
 * runtime import). It holds no session state and announces session changes to
 * `onSessionChange`; the session Atoms are in `./client/atoms`. It imports only
 * wire types from `http/`, which erase.
 *
 * @module client
 */
import * as Option from "effect/Option";
import type * as Http from "../http/index.ts";
import type { ToOneRelationship } from "./Wire.ts";

/** A non-2xx response from the auth server. */
export class AuthClientError extends Error {
  override readonly name = "AuthClientError";
  readonly status: number;
  /** The server's stable error `code` (`REAUTHENTICATION_REQUIRED`, …), when it sent one. */
  readonly code: Option.Option<string>;

  constructor(status: number, message: string, code: Option.Option<string> = Option.none()) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/**
 * Whether `error` is the server asking the user to prove who they are again
 * (`403`, code `REAUTHENTICATION_REQUIRED`): call `reauthenticate`, then
 * retry the call that failed.
 */
export const isReauthenticationRequired = (error: unknown): boolean =>
  error instanceof AuthClientError &&
  error.status === 403 &&
  Option.contains(error.code, "REAUTHENTICATION_REQUIRED");

/**
 * A pending second-factor challenge could not be continued: either the
 * authentication result carried none (`reason: "missing"`), or the challenge
 * has expired client-side before the code was submitted (`reason: "expired"`).
 *
 * The expiry check is a local courtesy — the server enforces expiry too — so a
 * UI can tell the user to sign in again without spending a round trip.
 */
export class SecondFactorChallengeError extends Error {
  override readonly name = "SecondFactorChallengeError";
  readonly reason: "missing" | "expired";

  constructor(reason: "missing" | "expired", message: string) {
    super(message);
    this.reason = reason;
  }
}

/**
 * What a sign-in, sign-up or email verification resolves with.
 *
 * `user` is present when the call issued a session. Without one, either
 * `secondFactor` is the challenge to redeem (see
 * {@link AuthClient.multiFactor}'s `continueChallenge`), or
 * `needsEmailVerification` is `true` and the address must be verified first. A
 * sign-up under the server's `antiEnumeration` mode always resolves without a
 * `user`, for a fresh address and a held one alike.
 */
export interface AuthResult {
  readonly user?: Http.UserView;
  readonly needsEmailVerification: boolean;
  readonly secondFactor?: Http.SecondFactorChallengeView;
}

/**
 * A pending second-factor challenge with the verify calls pre-bound to its
 * token. Obtained from {@link AuthClient.multiFactor}'s `continueChallenge`.
 */
export interface SecondFactorContinuation {
  /** The challenge token carried by `AuthResult.secondFactor`. */
  readonly token: string;
  /** Challenge expiry, epoch millis. */
  readonly expiresAt: number;
  /** `true` once {@link expiresAt} has passed on this device's clock. */
  readonly isExpired: () => boolean;
  /**
   * Redeem the challenge with a TOTP code. Rejects with a
   * {@link SecondFactorChallengeError} (`reason: "expired"`) without issuing a
   * request when the challenge has already expired.
   */
  readonly verifyTotp: (code: string) => Promise<AuthResult>;
  /** Redeem the challenge with a single-use backup code. */
  readonly verifyBackupCode: (code: string) => Promise<AuthResult>;
}

/**
 * An observer of session-changing calls, registered with
 * `AuthClient.onSessionChange`. A returned promise is awaited: the call that
 * changed the session resolves only once every observer has settled
 * (refetched, typically), so `await client.signIn(...)` is followed by an
 * up-to-date session. A rejection is ignored; it never fails the call.
 */
export type SessionChangeListener = () => void | Promise<void>;

/** Options for {@link createAuthClient}: the base URL, a `fetch` override and extra headers. */
export interface AuthClientOptions {
  /**
   * Base URL the auth handler is mounted at, e.g.
   * `"https://app.example.com/api/auth"` or `"/api/auth"` (same origin).
   */
  readonly baseUrl: string;
  /** Custom `fetch` (tests, SSR, mounting the handler in-process). */
  readonly fetch?: typeof globalThis.fetch;
  /** Extra headers attached to every request. */
  readonly headers?: Record<string, string>;
  /**
   * The WebAuthn ceremonies the passkey calls run, default the browser's
   * `navigator.credentials` (tests pass `makeSoftAuthenticator()` from
   * `./client/testing`).
   */
  readonly credentials?: PasskeyCredentials;
  /** The browser's FedCM prompt, default `navigator.credentials` (tests pass their own). */
  readonly fedCmPrompt?: FedCmPrompt;
  /**
   * What {@link AuthClient.digitalCredentials} asks for a wallet credential,
   * default the browser's Digital Credentials API (tests pass their own).
   */
  readonly wallet?: WalletCredentials;
}

/** A wallet's answer, as the browser's `DigitalCredential` carries it. */
export interface WalletAnswer {
  readonly protocol: string;
  /** An object, or its JSON text in some browsers. */
  readonly data: unknown;
}

/**
 * The Digital Credentials API's one call, as `navigator.credentials.get({ digital })`
 * runs it. `None` is a prompt that produced no credential; a refusal rejects
 * with the browser's `DOMException`.
 */
export interface WalletCredentials {
  readonly get: (options: {
    readonly requests: Http.Resources.DigitalCredentialRequest["attributes"]["requests"];
    readonly signal?: AbortSignal;
  }) => Promise<Option.Option<WalletAnswer>>;
}

/**
 * A wallet prompt that could not run: the browser has no Digital Credentials
 * API (`reason: "unsupported"`), or the prompt ended without a credential the
 * server can read (`reason: "no-credential"`).
 */
export class WalletError extends Error {
  override readonly name = "WalletError";
  readonly reason: "unsupported" | "no-credential";

  constructor(reason: "unsupported" | "no-credential", message: string) {
    super(message);
    this.reason = reason;
  }
}

/** Options for asking a wallet for a credential. */
export interface WalletPromptOptions {
  /** The name of the request policy, configured on the server. */
  readonly request: string;
  /** Abort the prompt, as when the page moves on. */
  readonly signal?: AbortSignal;
}

/** The parts of a new `PublicKeyCredential` a registration sends to the server. */
export interface PasskeyAttestation {
  readonly rawId: ArrayBuffer;
  readonly response: {
    readonly attestationObject: ArrayBuffer;
    readonly clientDataJSON: ArrayBuffer;
  };
  /**
   * The client's extension results. Only `prf.enabled` is sent to the server,
   * never a PRF output.
   */
  readonly getClientExtensionResults?: () => AuthenticationExtensionsClientOutputs;
  /** The browser's own base64url form, used instead of encoding the fields above. */
  readonly toJSON?: () => PasskeyAttestationJson;
}

/** A {@link PasskeyAttestation}'s fields, base64url, as `PublicKeyCredential.toJSON()` writes them. */
export interface PasskeyAttestationJson {
  readonly id: string;
  readonly response: { readonly attestationObject: string; readonly clientDataJSON: string };
}

/** The parts of an asserted `PublicKeyCredential` a sign-in sends to the server. */
export interface PasskeyAssertion {
  readonly rawId: ArrayBuffer;
  readonly response: {
    readonly authenticatorData: ArrayBuffer;
    readonly clientDataJSON: ArrayBuffer;
    readonly signature: ArrayBuffer;
  };
  /** The browser's own base64url form, used instead of encoding the fields above. */
  readonly toJSON?: () => PasskeyAssertionJson;
}

/** A {@link PasskeyAssertion}'s fields, base64url, as `PublicKeyCredential.toJSON()` writes them. */
export interface PasskeyAssertionJson {
  readonly id: string;
  readonly response: {
    readonly authenticatorData: string;
    readonly clientDataJSON: string;
    readonly signature: string;
  };
}

/**
 * The two WebAuthn ceremonies, as `navigator.credentials` runs them. `None`
 * is a ceremony that produced no credential; a refusal (the user dismissing
 * the prompt) rejects with the browser's `DOMException`.
 */
export interface PasskeyCredentials {
  readonly create: (options: {
    readonly publicKey: PublicKeyCredentialCreationOptions;
    /** `"conditional"` creates the passkey without a prompt, or refuses. */
    readonly mediation?: CredentialMediationRequirement;
    readonly signal?: AbortSignal;
  }) => Promise<Option.Option<PasskeyAttestation>>;
  readonly get: (options: {
    readonly publicKey: PublicKeyCredentialRequestOptions;
    readonly mediation?: CredentialMediationRequirement;
    readonly signal?: AbortSignal;
  }) => Promise<Option.Option<PasskeyAssertion>>;
}

/**
 * A passkey ceremony that could not run: the browser has no WebAuthn
 * (`reason: "unsupported"`), or it ended without a credential
 * (`reason: "no-credential"`).
 */
export class PasskeyError extends Error {
  override readonly name = "PasskeyError";
  readonly reason: "unsupported" | "no-credential";

  constructor(reason: "unsupported" | "no-credential", message: string) {
    super(message);
    this.reason = reason;
  }
}

/** Options for a passkey sign-in. */
export interface PasskeySignInOptions {
  /**
   * `"conditional"` offers the passkeys in the browser's autofill on an
   * input with `autocomplete="username webauthn"`, and waits until one is
   * picked; check {@link AuthClient.passkeys}' `isConditionalMediationAvailable`
   * first. Default: a modal prompt.
   */
  readonly mediation?: CredentialMediationRequirement;
  /** Abort the ceremony, as when the page moves on. */
  readonly signal?: AbortSignal;
  readonly rememberMe?: boolean;
}

/** An identity provider as `navigator.credentials.get({ identity })` takes it. */
export interface FedCmIdentityProvider {
  readonly configURL: string;
  readonly clientId: string;
  /** Read by browsers that predate `params.nonce`. */
  readonly nonce: string;
  readonly params: Http.FedCmProviderView["params"] & { readonly nonce: string };
  readonly fields?: ReadonlyArray<string>;
  readonly loginHint?: string;
  readonly domainHint?: string;
}

/** What {@link FedCmPrompt} is asked: `navigator.credentials.get()`'s options for FedCM. */
export interface FedCmPromptOptions {
  readonly identity: {
    readonly providers: ReadonlyArray<FedCmIdentityProvider>;
    readonly mode: "active" | "passive";
    readonly context?: "signin" | "signup" | "use" | "continue";
  };
  readonly mediation?: CredentialMediationRequirement;
  readonly signal?: AbortSignal;
}

/** The parts of an `IdentityCredential` a sign-in uses. */
export interface FedCmCredential {
  readonly token: string;
  /** Which provider the user picked; browsers that offer only one may leave it out. */
  readonly configURL?: string;
}

/**
 * The browser's FedCM prompt. `None` when it ended without a credential; a
 * refusal (the user closing it, no signed-in account) rejects with the
 * browser's `DOMException`.
 */
export type FedCmPrompt = (options: FedCmPromptOptions) => Promise<Option.Option<FedCmCredential>>;

/**
 * A FedCM sign-in that could not run: the browser has no FedCM and there was
 * no redirect to fall back to (`reason: "unsupported"`), the server offers no
 * provider asked for (`reason: "no-provider"`), or the prompt ended without a
 * credential (`reason: "no-credential"`).
 */
export class FedCmClientError extends Error {
  override readonly name = "FedCmClientError";
  readonly reason: "unsupported" | "no-provider" | "no-credential";

  constructor(reason: "unsupported" | "no-provider" | "no-credential", message: string) {
    super(message);
    this.reason = reason;
  }
}

/** Options for a FedCM sign-in. */
export interface FedCmSignInOptions {
  /** The providers to offer, by id, default every one the server configured. An active prompt takes one. */
  readonly providers?: ReadonlyArray<string>;
  /**
   * `"active"` (the default) answers a click on a sign-in button, and falls
   * back to the provider's redirect in a browser without FedCM. `"passive"`
   * offers the sign-in as the page loads, and never navigates.
   */
  readonly mode?: "active" | "passive";
  /** The wording of the prompt's title. */
  readonly context?: "signin" | "signup" | "use" | "continue";
  /** Offer only the account with this `login_hints` entry. */
  readonly loginHint?: string;
  /** Offer only accounts with this `domain_hints` entry. */
  readonly domainHint?: string;
  /** `"required"` after a sign-out, so the user is asked again. */
  readonly mediation?: CredentialMediationRequirement;
  readonly signal?: AbortSignal;
  readonly rememberMe?: boolean;
  /** How the fallback leaves the page, default `window.location.assign`. */
  readonly navigate?: (url: string) => void;
}

/** A finished FedCM sign-in, or the navigation that replaces it. */
export type FedCmSignInResult =
  | { readonly type: "signed-in"; readonly result: AuthResult }
  | { readonly type: "redirecting"; readonly url: string };

/** Internals exposed to plugins during {@link AuthClientPlugin.install}. */
export interface AuthClientPluginContext {
  /** Issue a raw HTTP request to the auth server. */
  readonly request: <T>(method: string, path: string, body?: unknown) => Promise<T>;
  /**
   * Issue a session-changing request, then notify the session observers
   * (`AuthClient.onSessionChange`) and wait for them to settle.
   */
  readonly mutating: <T>(run: () => Promise<T>) => Promise<T>;
}

/**
 * A plugin that adds typed methods to an auth client.
 *
 * ```ts skip-type-checking
 * const myPlugin = definePlugin((ctx) => ({
 *   myMethod: () => ctx.request<MyView>("GET", "/my-endpoint"),
 * }));
 * const client = createAuthClient({ baseUrl: "/api/auth" }).extend(myPlugin);
 * await client.myMethod();
 * ```
 */
export interface AuthClientPlugin<TExtension extends object> {
  readonly install: (context: AuthClientPluginContext) => TExtension;
}

/**
 * Create a strongly-typed plugin from an install function.
 *
 * @example
 * ```ts
 * import { definePlugin } from "@thomasfosterau/effect-auth/client";
 *
 * const reportPlugin = definePlugin((ctx) => ({
 *   fileReport: (title: string) =>
 *     ctx.request("POST", "/reports", { title }),
 * }));
 * ```
 */
export const definePlugin = <TExtension extends object>(
  install: (context: AuthClientPluginContext) => TExtension,
): AuthClientPlugin<TExtension> => ({ install });

/**
 * `true` when the response carries a JSON body.
 *
 * Compares the *essence* of `content-type` — the media type with its
 * parameters (`; charset=utf-8`) stripped — against `application/json` and
 * against the structured `+json` suffix (`application/problem+json`,
 * `application/vnd.example+json`, ...). A substring test would wrongly accept
 * `text/plain; note=application/json` and reject `application/problem+json`.
 */
const isJson = (response: Response): boolean => {
  const [mediaType = ""] = (response.headers.get("content-type") ?? "").split(";");
  const essence = mediaType.trim().toLowerCase();
  return essence === "application/json" || essence.endsWith("+json");
};

// --- JSON:API wire shapes ------------------------------------------------------
//
// The resource groups (`sessions`, `identifiers`, `users`) answer JSON:API
// documents. The client keeps its view types and maps the documents onto
// them here, so callers see the same shapes as before.

const JSON_API = "application/vnd.api+json";

interface WireResource<A> {
  readonly type: string;
  readonly id: string;
  readonly attributes: A;
  readonly relationships?: {
    readonly [name: string]: ToOneRelationship;
  };
}

interface WireUser {
  readonly name?: string;
  readonly image?: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly attributes: Http.Attributes;
}

interface WireSession {
  readonly expiresAt: number;
  readonly createdAt: number;
  readonly lastActivityAt: number;
  readonly attributes: Http.Attributes;
}

interface WireIdentifier {
  readonly kind: Http.IdentifierView["type"];
  readonly value: string;
  readonly verified: boolean;
  readonly verifiedAt?: number;
  readonly createdAt: number;
}

interface WireDeviceSession extends WireSession {
  readonly active: boolean;
}

type WireDeviceAuthorization = Omit<Http.DeviceAuthorizationView, "id">;

type WireOrganization = Omit<Http.OrganizationView, "id">;

type WireMember = Omit<Http.MemberView, "id" | "organizationId" | "userId">;

type WireInvitation = Omit<Http.InvitationView, "id" | "organizationId" | "inviterId">;

/** A claim's attributes: its `attestedBy` travels as the `attester` relationship. */
type WireDomain = Omit<Http.OrganizationDomainView, "id" | "organizationId" | "attestedBy">;

type WireOrgRole = Omit<Http.OrgRoleView, "id" | "organizationId">;

type WireTeam = Omit<Http.TeamView, "id" | "organizationId">;

type WireTeamMember = Omit<Http.TeamMemberView, "id" | "teamId" | "userId">;

type WireApiKey = Omit<Http.ApiKeyView, "id" | "userId">;

type WirePasskey = Omit<Http.PasskeyView, "id" | "userId">;

type WireWalletLink = Omit<Http.DigitalCredentialLinkView, "id" | "userId">;

/** A `passkey-registrations` or `passkey-sign-ins` ceremony's options. */
interface WireCeremony<Options> {
  readonly publicKey: Options;
  readonly expiresAt: string;
}

/** A `digital-credential-requests`: what to show the wallet. */
type WireWalletRequest = Pick<Http.Resources.DigitalCredentialRequest["attributes"], "requests">;

/** What `GET /passkeys` answers: `meta` carries what the browser's Signal API needs. */
interface PasskeyCollectionDocument extends CollectionDocument<WirePasskey> {
  readonly meta: {
    readonly relyingPartyId: string;
    readonly user: { readonly id: string; readonly name: string; readonly displayName: string };
  };
}

/** An OIDC client's attributes: JSON:API reserves `type`, so it travels as `clientType`. */
type WireOAuthClient = Omit<Http.OidcClientView, "clientId" | "type"> & {
  readonly clientType: Http.OidcClientView["type"];
};

/** `Omit` over each member of a union, so a discriminated union stays one. */
type OmitEach<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

type WireSsoProvider = OmitEach<Http.SsoProviderView, "id" | "organizationId">;

interface DataDocument<A> {
  readonly data: WireResource<A>;
  readonly included?: ReadonlyArray<WireResource<WireUser>>;
}

/** What `PATCH /invitations/:id` answers; an acceptance carries the new membership in `meta`. */
interface InvitationTransitionDocument extends DataDocument<WireInvitation> {
  readonly meta?: { readonly membership?: WireResource<WireMember> };
}

interface CollectionDocument<A> {
  readonly data: ReadonlyArray<WireResource<A>>;
  readonly included?: ReadonlyArray<WireResource<WireUser>>;
}

/**
 * What `POST /sessions`, `POST /users` and the verifications answer: `201`
 * with the session (its user included), or `202` with a second-factor
 * challenge or no primary data. Sessions and challenges both carry
 * `expiresAt`.
 */
interface SignInDocument {
  readonly data?: WireResource<{ readonly expiresAt: number }>;
  readonly included?: ReadonlyArray<WireResource<WireUser>>;
  readonly meta?: { readonly needsEmailVerification?: boolean };
}

const userView = (resource: WireResource<WireUser>): Http.UserView => ({
  id: resource.id,
  ...resource.attributes,
});

/** Bytes as unpadded base64url, the encoding every WebAuthn field travels in. */
const toBase64Url = (bytes: ArrayBuffer | Uint8Array): string =>
  btoa(Array.from(new Uint8Array(bytes), (byte) => String.fromCharCode(byte)).join(""))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

const fromBase64Url = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (char) =>
    char.charCodeAt(0),
  );

const TRANSPORTS: ReadonlySet<string> = new Set([
  "ble",
  "hybrid",
  "internal",
  "nfc",
  "smart-card",
  "usb",
]);

const isTransport = (transport: string): transport is AuthenticatorTransport =>
  TRANSPORTS.has(transport);

const descriptor = (credential: Http.PasskeyDescriptor): PublicKeyCredentialDescriptor => ({
  type: credential.type,
  id: fromBase64Url(credential.id),
  ...(credential.transports !== undefined && {
    transports: credential.transports.filter(isTransport),
  }),
});

/** Whether this browser's `PublicKeyCredential` has the static method `name`. */
const hasStatic = (
  name:
    | "getClientCapabilities"
    | "isConditionalMediationAvailable"
    | "parseCreationOptionsFromJSON"
    | "parseRequestOptionsFromJSON"
    | "signalAllAcceptedCredentials"
    | "signalCurrentUserDetails"
    | "signalUnknownCredential",
): boolean =>
  typeof PublicKeyCredential !== "undefined" && typeof PublicKeyCredential[name] === "function";

/** A descriptor for the browser's own parser, which takes mutable arrays. */
const descriptorJson = ({
  type,
  id,
  transports,
}: Http.PasskeyDescriptor): PublicKeyCredentialDescriptorJSON => ({
  type,
  id,
  ...(transports !== undefined && { transports: [...transports] }),
});

const creationOptions = (
  options: Http.PasskeyCreationOptions,
): PublicKeyCredentialCreationOptions =>
  hasStatic("parseCreationOptionsFromJSON")
    ? PublicKeyCredential.parseCreationOptionsFromJSON({
        ...options,
        pubKeyCredParams: [...options.pubKeyCredParams],
        excludeCredentials: options.excludeCredentials.map(descriptorJson),
        extensions: { ...options.extensions },
        hints: [...(options.hints ?? [])],
      })
    : decodedCreationOptions(options);

/** {@link creationOptions} without the browser's own parser. */
const decodedCreationOptions = (
  options: Http.PasskeyCreationOptions,
): PublicKeyCredentialCreationOptions => ({
  challenge: fromBase64Url(options.challenge),
  rp: options.rp,
  user: { ...options.user, id: fromBase64Url(options.user.id) },
  pubKeyCredParams: [...options.pubKeyCredParams],
  excludeCredentials: options.excludeCredentials.map(descriptor),
  authenticatorSelection: options.authenticatorSelection,
  attestation: options.attestation,
  timeout: options.timeout,
  ...(options.extensions !== undefined && { extensions: options.extensions }),
  ...(options.hints !== undefined && { hints: [...options.hints] }),
});

const requestOptions = (options: Http.PasskeyRequestOptions): PublicKeyCredentialRequestOptions =>
  hasStatic("parseRequestOptionsFromJSON")
    ? PublicKeyCredential.parseRequestOptionsFromJSON({
        ...options,
        allowCredentials: options.allowCredentials.map(descriptorJson),
        hints: [...(options.hints ?? [])],
      })
    : decodedRequestOptions(options);

/** {@link requestOptions} without the browser's own parser. */
const decodedRequestOptions = (
  options: Http.PasskeyRequestOptions,
): PublicKeyCredentialRequestOptions => ({
  challenge: fromBase64Url(options.challenge),
  rpId: options.rpId,
  userVerification: options.userVerification,
  timeout: options.timeout,
  allowCredentials: options.allowCredentials.map(descriptor),
  ...(options.hints !== undefined && { hints: [...options.hints] }),
});

/** The attestation's own `toJSON()` form, where the browser has it. */
const attestationJson = (credential: PublicKeyCredential): Pick<PasskeyAttestation, "toJSON"> => {
  if (typeof credential.toJSON !== "function") return {};
  const { id, response } = credential.toJSON();
  return "attestationObject" in response ? { toJSON: () => ({ id, response }) } : {};
};

/** The assertion's own `toJSON()` form, where the browser has it. */
const assertionJson = (credential: PublicKeyCredential): Pick<PasskeyAssertion, "toJSON"> => {
  if (typeof credential.toJSON !== "function") return {};
  const { id, response } = credential.toJSON();
  return "signature" in response ? { toJSON: () => ({ id, response }) } : {};
};

/** `navigator.credentials`, when this runtime has WebAuthn. */
const browserCredentials = (): Option.Option<PasskeyCredentials> =>
  typeof navigator === "undefined" ||
  navigator.credentials === undefined ||
  typeof PublicKeyCredential === "undefined"
    ? Option.none()
    : Option.some({
        create: async (options) => {
          const credential = await navigator.credentials.create(options);
          return credential instanceof PublicKeyCredential &&
            credential.response instanceof AuthenticatorAttestationResponse
            ? Option.some({
                rawId: credential.rawId,
                response: credential.response,
                getClientExtensionResults: () => credential.getClientExtensionResults(),
                ...attestationJson(credential),
              })
            : Option.none();
        },
        get: async (options) => {
          const credential = await navigator.credentials.get(options);
          return credential instanceof PublicKeyCredential &&
            credential.response instanceof AuthenticatorAssertionResponse
            ? Option.some({
                rawId: credential.rawId,
                response: credential.response,
                ...assertionJson(credential),
              })
            : Option.none();
        },
      });

/**
 * Pass a response's `Set-Login` on to the browser, which reads the header itself
 * only on a document. Best effort: a browser without the Login Status API has
 * no FedCM to tell either.
 */
const applyLoginStatus = (response: Response): void => {
  const status = response.headers.get("set-login");
  if (status === null || typeof navigator === "undefined" || !("login" in navigator)) return;
  // SAFETY: the Login Status API, which TypeScript's DOM library does not declare yet.
  const login = navigator.login as { setStatus: (status: string) => Promise<void> | void };
  Promise.resolve(login.setStatus(status)).catch(() => undefined);
};

/** `navigator.credentials`' FedCM prompt, when this browser has one. */
const browserFedCmPrompt = (): Option.Option<FedCmPrompt> =>
  typeof navigator === "undefined" ||
  navigator.credentials === undefined ||
  !("IdentityCredential" in globalThis)
    ? Option.none()
    : Option.some(async (options) => {
        const credential = await navigator.credentials.get(options);
        if (credential === null || !("token" in credential)) return Option.none();
        const { token } = credential;
        const configURL = "configURL" in credential ? credential.configURL : undefined;
        return typeof token === "string"
          ? Option.some({ token, ...(typeof configURL === "string" && { configURL }) })
          : Option.none();
      });

/** `providers` cut to the ones asked for by id, in the server's order. */
const offeredProviders = (
  providers: ReadonlyArray<Http.FedCmProviderView>,
  ids?: ReadonlyArray<string>,
): ReadonlyArray<Http.FedCmProviderView> => {
  const offered =
    ids === undefined ? providers : providers.filter((provider) => ids.includes(provider.id));
  if (offered.length === 0) {
    throw new FedCmClientError("no-provider", "No such FedCM provider is configured");
  }
  return offered;
};

/** The prompt's options for `providers` and the server's `nonce`. */
const fedCmPromptOptions = (
  providers: ReadonlyArray<Http.FedCmProviderView>,
  nonce: string,
  { context, domainHint, loginHint, mediation, mode = "active", signal }: FedCmSignInOptions,
): FedCmPromptOptions => ({
  identity: {
    providers: providers.map(({ clientId, configUrl, fields, params }) => ({
      configURL: configUrl,
      clientId,
      nonce,
      params: { ...params, nonce },
      ...(fields !== undefined && { fields }),
      ...(loginHint !== undefined && { loginHint }),
      ...(domainHint !== undefined && { domainHint }),
    })),
    mode,
    ...(context !== undefined && { context }),
  },
  ...(mediation !== undefined && { mediation }),
  ...(signal !== undefined && { signal }),
});

/** Send a browser without FedCM through the first provider's redirect, when a click asked to sign in. */
const redirectInstead = (
  providers: ReadonlyArray<Http.FedCmProviderView>,
  { mode = "active", navigate = (url) => window.location.assign(url) }: FedCmSignInOptions,
): FedCmSignInResult => {
  const url = providers.find((provider) => provider.redirectUrl !== undefined)?.redirectUrl;
  if (mode === "passive" || url === undefined) {
    throw new FedCmClientError("unsupported", "This browser does not support FedCM");
  }
  navigate(url);
  return { type: "redirecting", url };
};

/** `navigator.credentials` over the Digital Credentials API, when this browser has it. */
const browserWallet = (): Option.Option<WalletCredentials> =>
  typeof navigator === "undefined" ||
  navigator.credentials === undefined ||
  !("DigitalCredential" in globalThis)
    ? Option.none()
    : Option.some({
        get: async ({ requests, signal }) => {
          // TypeScript's DOM library has no `digital` member yet.
          const options: CredentialRequestOptions & { readonly digital: unknown } = {
            digital: { requests },
            mediation: "required",
            ...(signal !== undefined && { signal }),
          };
          const credential = await navigator.credentials.get(options);
          return credential !== null &&
            "protocol" in credential &&
            typeof credential.protocol === "string" &&
            "data" in credential
            ? Option.some({ protocol: credential.protocol, data: credential.data })
            : Option.none();
        },
      });

/** The encrypted response in a wallet's answer, the one part every protocol sends. */
const walletResponse = ({ protocol, data }: WalletAnswer) => {
  const answer: unknown = typeof data === "string" ? parseJson(data) : data;
  return typeof answer === "object" &&
    answer !== null &&
    "response" in answer &&
    typeof answer.response === "string"
    ? Option.some({ protocol, data: { response: answer.response } })
    : Option.none();
};

/** `text` parsed as JSON, `undefined` when it is not. */
const parseJson = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

/** A ceremony's credential, or a {@link PasskeyError} when it produced none. */
const ceremonyResult = <A>(result: Option.Option<A>): A =>
  Option.getOrThrowWith(
    result,
    () => new PasskeyError("no-credential", "The passkey prompt ended without a credential"),
  );

/** The attestation as `POST /passkeys` takes it. */
const attestationInput = (credential: PasskeyAttestation) => {
  const { id, response } = credential.toJSON?.() ?? {
    id: toBase64Url(credential.rawId),
    response: {
      attestationObject: toBase64Url(credential.response.attestationObject),
      clientDataJSON: toBase64Url(credential.response.clientDataJSON),
    },
  };
  const prfEnabled = credential.getClientExtensionResults?.().prf?.enabled;
  // Field by field: `toJSON()` also carries the extension results, PRF outputs among them.
  return {
    id,
    attestationObject: response.attestationObject,
    clientDataJSON: response.clientDataJSON,
    ...(prfEnabled !== undefined && { prfEnabled }),
  };
};

/** The assertion as a `passkey` sign-in credential takes it. */
const assertionInput = (credential: PasskeyAssertion) => {
  const { id, response } = credential.toJSON?.() ?? {
    id: toBase64Url(credential.rawId),
    response: {
      authenticatorData: toBase64Url(credential.response.authenticatorData),
      clientDataJSON: toBase64Url(credential.response.clientDataJSON),
      signature: toBase64Url(credential.response.signature),
    },
  };
  return {
    id,
    authenticatorData: response.authenticatorData,
    clientDataJSON: response.clientDataJSON,
    signature: response.signature,
  };
};

/**
 * How a browser declines to create a passkey without a prompt: its conditions
 * were not met, the authenticator already holds one, it cannot make this
 * kind, or the call was aborted.
 */
const DECLINED_UPGRADE: ReadonlySet<string> = new Set([
  "AbortError",
  "ConstraintError",
  "InvalidStateError",
  "NotAllowedError",
  "NotSupportedError",
]);

const isDeclinedUpgrade = (error: unknown): boolean =>
  error instanceof DOMException && DECLINED_UPGRADE.has(error.name);

/** Whether the server refused a sign-in because it holds no such passkey. */
const isUnknownPasskey = (error: unknown): boolean =>
  error instanceof AuthClientError && Option.contains(error.code, "PASSKEY_UNKNOWN");

/** Run a call whose failure is not the caller's: a hint to the password manager. */
const bestEffort = (run: () => Promise<void>): Promise<void> => run().catch(() => undefined);

/** The browser's WebAuthn capabilities by name; empty when it cannot say. */
const clientCapabilities = async (): Promise<Record<string, boolean>> =>
  hasStatic("getClientCapabilities") ? PublicKeyCredential.getClientCapabilities() : {};

const passkeyView = (resource: WireResource<WirePasskey>): Http.PasskeyView => ({
  id: resource.id,
  userId: related(resource, "user"),
  ...resource.attributes,
});

const walletLinkView = (
  resource: WireResource<WireWalletLink>,
): Http.DigitalCredentialLinkView => ({
  id: resource.id,
  userId: related(resource, "user"),
  ...resource.attributes,
});

const sessionView = (resource: WireResource<WireSession>): Http.SessionView => ({
  id: resource.id,
  userId: resource.relationships?.user?.data?.id ?? "",
  ...resource.attributes,
});

/** The id a resource's to-one relationship `name` links to (`""` when absent). */
const related = (resource: WireResource<unknown>, name: string): string =>
  Option.getOrElse(linked(resource, name), () => "");

/** The id a to-one relationship links to; `None` when it is absent or links to nothing. */
const linked = (resource: WireResource<unknown>, name: string): Option.Option<string> =>
  Option.fromNullishOr(resource.relationships?.[name]?.data?.id);

const organizationView = ({
  id,
  attributes,
}: WireResource<WireOrganization>): Http.OrganizationView => ({
  id,
  ...attributes,
});

const memberView = (resource: WireResource<WireMember>): Http.MemberView => ({
  id: resource.id,
  organizationId: related(resource, "organization"),
  userId: related(resource, "user"),
  ...resource.attributes,
});

const invitationView = (resource: WireResource<WireInvitation>): Http.InvitationView => ({
  id: resource.id,
  organizationId: related(resource, "organization"),
  inviterId: related(resource, "inviter"),
  ...resource.attributes,
});

/** A resource that belongs to one organization, with its `organizationId` back in place. */
const organizationOwned = <A>(
  resource: WireResource<A>,
): A & { readonly id: string; readonly organizationId: string } => ({
  id: resource.id,
  organizationId: related(resource, "organization"),
  ...resource.attributes,
});

/** A domain claim, its `attester` relationship (when it links anyone) as `attestedBy`. */
const domainView = (resource: WireResource<WireDomain>): Http.OrganizationDomainView => {
  return {
    ...organizationOwned(resource),
    ...Option.match(linked(resource, "attester"), {
      onNone: () => ({}),
      onSome: (attestedBy) => ({ attestedBy }),
    }),
  };
};

const teamMemberView = (resource: WireResource<WireTeamMember>): Http.TeamMemberView => ({
  id: resource.id,
  teamId: related(resource, "team"),
  userId: related(resource, "user"),
  ...resource.attributes,
});

/** The user `userId` names, from a document's `included` (an error when it is missing). */
const includedUser = (document: DataDocument<unknown>, userId: string): Http.UserView => {
  const user = document.included?.find((resource) => resource.id === userId);
  if (user === undefined) {
    throw new AuthClientError(0, `The ${document.data.type} document did not include its user`);
  }
  return userView(user);
};

/** The `admin-users` item path of user `userId`. */
const adminUserPath = (userId: string): string => `/admin/users/${encodeURIComponent(userId)}`;

/** A to-one relationship naming user `userId`. */
const userLinkage = (userId: string) => ({ data: { type: "users", id: userId } });

const apiKeyView = (resource: WireResource<WireApiKey>): Http.ApiKeyView => ({
  id: resource.id,
  userId: related(resource, "user"),
  ...resource.attributes,
});

const oauthClientView = ({
  id,
  attributes,
}: WireResource<WireOAuthClient>): Http.OidcClientView => {
  const { clientType, ...rest } = attributes;
  return { clientId: id, type: clientType, ...rest };
};

const ssoProviderView = (resource: WireResource<WireSsoProvider>): Http.SsoProviderView => {
  return {
    id: resource.id,
    ...resource.attributes,
    ...Option.match(linked(resource, "organization"), {
      onNone: () => ({}),
      onSome: (organizationId) => ({ organizationId }),
    }),
  };
};

/** A `device-sessions` resource with its included user, as the session-with-user view. */
const deviceSessionView = (
  resource: WireResource<WireDeviceSession>,
  users: ReadonlyArray<WireResource<WireUser>>,
): ReadonlyArray<Http.SessionWithUserView> => {
  const { active: _active, ...attributes } = resource.attributes;
  const userId = related(resource, "user");
  const user = users.find((candidate) => candidate.id === userId);
  return user === undefined
    ? []
    : [{ session: { id: resource.id, userId, ...attributes }, user: userView(user) }];
};

const identifierView = ({ id, attributes }: WireResource<WireIdentifier>): Http.IdentifierView => {
  const { kind, ...rest } = attributes;
  return { id, type: kind, ...rest };
};

/** The {@link AuthResult} of a sign-in answer (`None` for a bodiless `204` / `202`). */
const authResult = (answer: Option.Option<SignInDocument>): AuthResult => {
  if (Option.isNone(answer)) return { needsEmailVerification: false };
  const document = answer.value;
  const needsEmailVerification = document.meta?.needsEmailVerification ?? false;
  const data = document.data;
  if (data === undefined) return { needsEmailVerification };
  if (data.type === "second-factor-challenges") {
    return {
      needsEmailVerification,
      secondFactor: { token: data.id, expiresAt: data.attributes.expiresAt },
    };
  }
  const user = document.included?.find((resource) => resource.type === "users");
  return { ...(user !== undefined && { user: userView(user) }), needsEmailVerification };
};

/** The message of an error body: a JSON:API error document's first `detail`, or `{ message }`. */
const errorMessage = (body: unknown): Option.Option<string> => {
  if (typeof body !== "object" || body === null) return Option.none();
  if ("errors" in body && Array.isArray(body.errors)) {
    const first: unknown = body.errors[0];
    return typeof first === "object" &&
      first !== null &&
      "detail" in first &&
      typeof first.detail === "string"
      ? Option.some(first.detail)
      : Option.none();
  }
  if ("message" in body && typeof body.message === "string") return Option.some(body.message);
  // An OAuth error object (RFC 6749 §5.2), as the RFC tier answers.
  return "error" in body && typeof body.error === "string"
    ? Option.some(body.error)
    : Option.none();
};

/** The `code` member of `value`, when it is an object holding a string one. */
const codeOf = (value: unknown): Option.Option<string> =>
  typeof value === "object" && value !== null && "code" in value && typeof value.code === "string"
    ? Option.some(value.code)
    : Option.none();

/**
 * The stable domain code of the first JSON:API error object
 * (`REAUTHENTICATION_REQUIRED`, …), which the server sends in its `meta`;
 * else the object's own `code`, the status's generic one.
 */
const errorCode = (body: unknown): Option.Option<string> => {
  if (typeof body !== "object" || body === null || !("errors" in body)) return Option.none();
  if (!Array.isArray(body.errors)) return Option.none();
  const first: unknown = body.errors[0];
  return Option.orElse(
    codeOf(typeof first === "object" && first !== null && "meta" in first ? first.meta : undefined),
    () => codeOf(first),
  );
};

/** The auth client: typed methods over the contract, plus session-change notification. */
export interface AuthClient {
  /**
   * Observe session-changing calls (sign-in / up / out, second-factor
   * redemption, impersonation, switching the active organization, ...).
   * `listener` runs after each such call succeeds, and the call resolves only
   * once the listener's promise settles. Returns the function that removes it.
   *
   * The client keeps no session state of its own: the session Atoms in
   * `@thomasfosterau/effect-auth/client/atoms` register here while they are
   * observed and refetch on each notification, so a call nobody observes
   * costs no session round trip.
   */
  readonly onSessionChange: (listener: SessionChangeListener) => () => void;
  /**
   * Notify the session observers as a session-changing call would, and wait
   * for them to settle: the refetch for a change this client did not make
   * (a sign-out on the server, a form posted outside it).
   */
  readonly invalidateSession: () => Promise<void>;

  readonly signUp: (payload: Http.SignUpPayload) => Promise<AuthResult>;
  readonly signIn: (payload: Http.SignInPayload) => Promise<AuthResult>;
  readonly signOut: () => Promise<void>;
  /** Guest sign-in — creates an anonymous user + session. 404 when unconfigured. */
  readonly signInAnonymous: () => Promise<AuthResult>;
  /**
   * Sign in with the smartcard certificate the browser presented to the
   * TLS-terminating proxy, which forwards it; `404` unless the server mounted
   * `ClientCertificateSignInService`.
   */
  readonly signInClientCertificate: (options?: {
    readonly rememberMe?: boolean;
  }) => Promise<AuthResult>;
  /** Username + password sign-in. 404 when unconfigured. */
  readonly signInUsername: (payload: Http.UsernameSignInPayload) => Promise<AuthResult>;
  /** The session and its user; `None` when not authenticated (401). */
  readonly getSession: () => Promise<Option.Option<Http.SessionWithUserView>>;
  readonly sendVerificationEmail: (payload: { email: string }) => Promise<Http.StatusResponse>;
  /**
   * Redeem a verification link's token, or, on a server whose
   * `AuthLifecycleService` sends codes, the address and its code.
   */
  readonly verifyEmail: (
    payload: { token: string } | { email: string; code: string },
  ) => Promise<AuthResult>;
  readonly passwordResetRequest: (payload: {
    email: string;
    /** A captcha token, for a server running `CaptchaPlugin` with the `"sendCode"` endpoint. */
    readonly captchaToken?: string;
  }) => Promise<Http.StatusResponse>;
  readonly passwordResetConfirm: (payload: {
    token: string;
    newPassword: string;
  }) => Promise<Http.StatusResponse>;
  readonly changePassword: (payload: Http.ChangePasswordPayload) => Promise<void>;
  readonly updateUser: (payload: Http.UpdateUserPayload) => Promise<Http.UserView>;
  readonly listSessions: () => Promise<readonly Http.SessionView[]>;
  readonly revokeSession: (sessionId: string) => Promise<void>;
  readonly revokeOtherSessions: () => Promise<void>;
  /** Fetch a signed JWT for the current session. 404 when unconfigured. */
  readonly jwtToken: () => Promise<Http.JwtTokenView>;
  /** The JWKS that verifies {@link jwtToken}'s tokens. 404 when unconfigured. */
  readonly jwks: () => Promise<Http.JwksView>;

  /**
   * The signed-in user's login handles (email / username / phone). The server
   * refuses to delete the last one (400) so an account is never orphaned.
   */
  readonly identifiers: {
    readonly list: () => Promise<Http.IdentifierListView>;
    readonly delete: (identifierId: string) => Promise<void>;
  };

  /**
   * Prove who you are again (`POST /reauthentications`) with a password, a
   * TOTP code, an email code or a wallet credential
   * ({@link AuthClient.digitalCredentials}), so the session may make a sensitive change
   * (a passkey, an API key, signing out other sessions) for the next few
   * minutes. Call it when one of those rejects with status `403` and code
   * `REAUTHENTICATION_REQUIRED`, then retry. A wrong proof rejects with
   * `400`. 404 when unconfigured.
   */
  readonly reauthenticate: (payload: Http.ReauthenticationPayload) => Promise<Http.StatusResponse>;

  /** Verification-gated email change. 404 when unconfigured. */
  readonly changeEmail: {
    readonly request: (payload: Http.ChangeEmailRequestPayload) => Promise<Http.StatusResponse>;
    readonly confirm: (payload: Http.ChangeEmailConfirmPayload) => Promise<Http.StatusResponse>;
  };

  /** Self-service account deletion. 404 when unconfigured. */
  readonly deleteUser: {
    readonly request: () => Promise<Http.StatusResponse>;
    readonly confirm: (payload: Http.DeleteUserConfirmPayload) => Promise<Http.StatusResponse>;
  };

  /**
   * Multi-account management (several accounts per device), over
   * `/device-sessions`. 404 when unconfigured. Each listed session's `id` is
   * its stored id (the hash of its token, never the token), and `setActive` /
   * `revoke` take that id.
   */
  readonly multiSession: {
    readonly list: () => Promise<Http.MultiSessionListView>;
    readonly setActive: (payload: Http.MultiSessionActionPayload) => Promise<Http.StatusResponse>;
    readonly revoke: (payload: Http.MultiSessionActionPayload) => Promise<Http.StatusResponse>;
  };

  /** Magic links. `send` takes the captcha token the captcha plugin checks. */
  readonly magicLink: {
    readonly send: (payload: {
      email: string;
      readonly captchaToken?: string;
    }) => Promise<Http.StatusResponse>;
    readonly verify: (payload: { token: string }) => Promise<AuthResult>;
  };

  /** Email one-time passcodes. `send` takes the captcha token the captcha plugin checks. */
  readonly emailOtp: {
    readonly send: (payload: {
      email: string;
      purpose: Http.EmailOtpPurpose;
      readonly captchaToken?: string;
    }) => Promise<Http.StatusResponse>;
    readonly signIn: (payload: { email: string; otp: string }) => Promise<AuthResult>;
  };

  /**
   * SMS one-time passcodes. 404 when unconfigured. `send` takes the captcha
   * token the captcha plugin checks.
   */
  readonly phoneOtp: {
    readonly send: (payload: {
      phoneNumber: string;
      purpose: Http.PhoneOtpPurpose;
      readonly captchaToken?: string;
    }) => Promise<Http.StatusResponse>;
    readonly signIn: (payload: { phoneNumber: string; otp: string }) => Promise<AuthResult>;
  };

  /** Google One Tap. 404 when unconfigured. */
  readonly googleOneTap: {
    /** Server-generated nonce to hand to Google's One Tap prompt. */
    readonly nonce: () => Promise<Http.GoogleOneTapNonceView>;
    readonly signIn: (payload: Http.GoogleOneTapPayload) => Promise<AuthResult>;
  };

  /**
   * Sign-in through the browser's FedCM prompt. 404 when the server configures
   * no FedCM provider. After a sign-out, call
   * `navigator.credentials.preventSilentAccess()` so the browser asks again.
   */
  readonly fedCm: {
    /** Whether this browser has FedCM; without it `signIn` falls back to a redirect. */
    readonly isSupported: () => boolean;
    readonly signIn: (options?: FedCmSignInOptions) => Promise<FedCmSignInResult>;
  };

  /**
   * Device authorization grant (RFC 8628). `code`/`token` are called by the
   * input-constrained device with its registered `client_id`, in RFC 8628's
   * wire format; a refusal rejects with the RFC error code (`invalid_client`,
   * `authorization_pending`, `slow_down`, ...) as the `AuthClientError`'s
   * message. `lookup`/`approve`/`deny` are called by the signed-in user on the verification page,
   * which shows the client and scopes `lookup` answers before the user
   * decides. 404 when unconfigured.
   */
  readonly device: {
    readonly code: (payload: Http.DeviceCodePayload) => Promise<Http.DeviceCodeView>;
    /**
     * Poll for the token response, whose `access_token` is a session token to
     * send as `Authorization: Bearer`. 400 `authorization_pending` while the
     * user has not decided yet. Sets no cookie, so it notifies no session
     * observer.
     */
    readonly token: (payload: Http.DeviceTokenPayload) => Promise<Http.DeviceTokenView>;
    /** The pending request a user code names: the client and the scopes it asks for. */
    readonly lookup: (payload: Http.DeviceUserCodePayload) => Promise<Http.DeviceAuthorizationView>;
    readonly approve: (
      payload: Http.DeviceUserCodePayload,
    ) => Promise<Http.DeviceAuthorizationView>;
    readonly deny: (payload: Http.DeviceUserCodePayload) => Promise<Http.DeviceAuthorizationView>;
  };

  readonly multiFactor: {
    readonly enable: (payload: { password: string }) => Promise<Http.MultiFactorEnableView>;
    readonly confirm: (payload: { code: string }) => Promise<Http.StatusResponse>;
    readonly disable: (payload: { password: string }) => Promise<Http.StatusResponse>;
    readonly regenerateBackupCodes: (payload: {
      password: string;
    }) => Promise<Http.BackupCodesView>;
    readonly verifyTotp: (payload: { token: string; code: string }) => Promise<AuthResult>;
    readonly verifyBackupCode: (payload: { token: string; code: string }) => Promise<AuthResult>;
    /**
     * Bind a pending challenge so the caller only needs to pass the code.
     *
     * ```ts skip-type-checking
     * const result = await client.signIn({ email, password });
     * if (result.secondFactor) {
     *   await client.multiFactor.challenge(result.secondFactor).verifyTotp(code);
     * }
     * ```
     */
    readonly challenge: (challenge: Http.SecondFactorChallengeView) => SecondFactorContinuation;
    /**
     * Carry a gated sign-in straight into the second-factor step: takes the
     * `AuthResult` a sign-in returned and hands back the verify calls bound
     * to its challenge.
     *
     * ```ts skip-type-checking
     * const result = await client.signIn({ email, password });
     * if (result.secondFactor) {
     *   const challenge = client.multiFactor.continueChallenge(result);
     *   await challenge.verifyTotp(codeFromUser); // session issued
     * }
     * ```
     *
     * Throws a {@link SecondFactorChallengeError} with `reason: "missing"`
     * when the result carries no challenge (the user is already signed in),
     * and the verify calls reject with `reason: "expired"` once the challenge
     * window has passed.
     */
    readonly continueChallenge: (result: AuthResult) => SecondFactorContinuation;
  };

  /**
   * Organizations: orgs, members (including deactivation), invitations,
   * claimed email domains, teams and per-organization roles. Every call is
   * session-authenticated; 404 when the module is absent and 403 when the
   * actor's role lacks the required permission.
   */
  readonly organization: {
    readonly create: (payload: Http.CreateOrganizationPayload) => Promise<Http.OrganizationView>;
    /** Organizations the signed-in user is a member of. */
    readonly list: () => Promise<Http.OrganizationListView>;
    /** One organization together with its members. */
    readonly get: (organizationId: string) => Promise<Http.FullOrganizationView>;
    readonly update: (
      organizationId: string,
      payload: Http.UpdateOrganizationPayload,
    ) => Promise<Http.OrganizationView>;
    readonly delete: (organizationId: string) => Promise<void>;
    /** Record the active organization on the session (`null` clears it). */
    readonly setActive: (
      payload: Http.SetActiveOrganizationPayload,
    ) => Promise<Http.StatusResponse>;

    /** Omit `role` to use the organization's default role. */
    readonly addMember: (
      organizationId: string,
      payload: Http.AddMemberPayload,
    ) => Promise<Http.MemberView>;
    /** Change a membership's role; `memberId` is the membership's own `id`. */
    readonly updateMemberRole: (
      memberId: string,
      payload: Http.UpdateMemberRolePayload,
    ) => Promise<Http.MemberView>;
    /**
     * Remove a membership by its own `id`. Removing your own membership leaves
     * the organization and needs no permission; the last owner cannot leave.
     */
    readonly removeMember: (memberId: string) => Promise<void>;
    /**
     * Suspend a membership without deleting it: the row (and the member's
     * role, restored on reactivation) survives, but every permission check in
     * the organization now denies them. Application sessions are left alone -
     * the server exposes an `onMemberDeactivated` hook for apps that want to
     * end them.
     */
    readonly deactivateMember: (memberId: string) => Promise<Http.MemberView>;
    readonly reactivateMember: (memberId: string) => Promise<Http.MemberView>;
    /** Set the role members added without one receive (owner-only). */
    readonly setDefaultRole: (
      organizationId: string,
      payload: Http.SetDefaultRolePayload,
    ) => Promise<Http.OrganizationView>;

    readonly invite: (
      organizationId: string,
      payload: Http.InviteMemberPayload,
    ) => Promise<Http.InvitationView>;
    readonly listInvitations: (organizationId: string) => Promise<Http.InvitationListView>;
    /**
     * The signed-in user's own pending, unexpired invitations
     * (`GET /invitations`): those addressed to their verified email
     * addresses, which {@link acceptInvitation} and {@link rejectInvitation}
     * answer by id without a token. Rejects with a `401` when signed out.
     */
    readonly listMyInvitations: () => Promise<Http.InvitationListView>;
    /**
     * Accept an invitation addressed to the signed-in user's email, with the
     * secret `token` the invitation email's link carried. Omit the token to
     * accept by id when the user's matching email is verified, as an
     * in-app "pending invitations" list does.
     */
    readonly acceptInvitation: (invitationId: string, token?: string) => Promise<Http.MemberView>;
    /**
     * Decline an invitation, with the secret `token` its email carried, or
     * by id alone when the user's matching email is verified.
     */
    readonly rejectInvitation: (
      invitationId: string,
      token?: string,
    ) => Promise<Http.InvitationView>;
    readonly cancelInvitation: (invitationId: string) => Promise<Http.InvitationView>;
    /** Re-send a pending invitation: same id, a fresh token and expiry, delivered again. */
    readonly resendInvitation: (invitationId: string) => Promise<Http.InvitationView>;

    /** Email domains the organization has claimed, and their verification state. */
    readonly listDomains: (organizationId: string) => Promise<Http.OrganizationDomainListView>;
    /**
     * Claim a domain, always proved through DNS: the answer carries the
     * `verificationToken` to publish as a TXT record. Only the operator
     * attests a domain manually ({@link AuthClient.admin.attestDomain}).
     */
    readonly addDomain: (
      organizationId: string,
      payload: Http.AddOrganizationDomainPayload,
    ) => Promise<Http.OrganizationDomainView>;
    /** Release a claim; `domainId` is the claim's own `id`. */
    readonly removeDomain: (domainId: string) => Promise<void>;
    /**
     * Run the DNS check. A claim whose record is not published yet comes back
     * in state `"failed"` - retry once it is.
     */
    readonly verifyDomain: (domainId: string) => Promise<Http.OrganizationDomainView>;

    /**
     * Define a role for one organization. A role it already defines is
     * refused with `409`: change it with {@link updateRole}.
     */
    readonly createRole: (
      organizationId: string,
      payload: Http.CreateOrgRolePayload,
    ) => Promise<Http.OrgRoleView>;
    readonly listRoles: (organizationId: string) => Promise<Http.OrgRoleListView>;
    /** Replace a role definition's permissions; `roleId` is the definition's own `id`. */
    readonly updateRole: (
      roleId: string,
      payload: Http.UpsertOrgRolePayload,
    ) => Promise<Http.OrgRoleView>;
    readonly deleteRole: (roleId: string) => Promise<void>;

    readonly createTeam: (
      organizationId: string,
      payload: Http.CreateTeamPayload,
    ) => Promise<Http.TeamView>;
    readonly listTeams: (organizationId: string) => Promise<Http.TeamListView>;
    /** The teams a membership's user belongs to; `memberId` is the membership's own `id`. */
    readonly listTeamsForMember: (memberId: string) => Promise<Http.TeamListView>;
    readonly updateTeam: (
      teamId: string,
      payload: Http.UpdateTeamPayload,
    ) => Promise<Http.TeamView>;
    readonly deleteTeam: (teamId: string) => Promise<void>;
    readonly addTeamMember: (
      teamId: string,
      payload: Http.AddTeamMemberPayload,
    ) => Promise<Http.TeamMemberView>;
    readonly listTeamMembers: (teamId: string) => Promise<Http.TeamMemberListView>;
    /** Remove a team membership; `teamMemberId` is its own `id` (from `addTeamMember` or `listTeamMembers`). */
    readonly removeTeamMember: (teamMemberId: string) => Promise<void>;
  };

  /** API keys owned by the signed-in user. 404 when unconfigured. */
  readonly apiKeys: {
    /** The plaintext key is returned exactly once — show it, then discard. */
    readonly create: (payload: Http.ApiKeyCreatePayload) => Promise<Http.ApiKeyCreatedView>;
    readonly list: () => Promise<Http.ApiKeyListView>;
    readonly update: (keyId: string, payload: Http.ApiKeyUpdatePayload) => Promise<Http.ApiKeyView>;
    readonly delete: (keyId: string) => Promise<void>;
  };

  /**
   * Passkeys (WebAuthn). 404 when the server mounts no `WebAuthnService`
   * (`signIn` also needs `PasskeySignInService`). Registering or removing
   * one needs a recent sign-in: on a `403` that
   * {@link isReauthenticationRequired} recognises, `reauthenticate` and retry.
   */
  readonly passkeys: {
    /** The signed-in user's passkeys. */
    readonly list: () => Promise<readonly Http.PasskeyView[]>;
    /**
     * Create a passkey on this device for the signed-in user: asks the server
     * for the options, runs `navigator.credentials.create()`, and sends the
     * result back. The password manager is then brought up to date
     * ({@link syncWithAuthenticator}), so one the server refused is not offered.
     */
    readonly register: (options?: {
      readonly name?: string;
      readonly signal?: AbortSignal;
    }) => Promise<Http.PasskeyView>;
    readonly rename: (passkeyId: string, name: string) => Promise<Http.PasskeyView>;
    /** Remove a passkey, and tell the password manager ({@link syncWithAuthenticator}). */
    readonly delete: (passkeyId: string) => Promise<void>;
    /**
     * Give a user who just signed in with a password a passkey without a
     * prompt (`mediation: "conditional"` on `create`), when the browser
     * supports it and their password manager agrees. `None`, with nothing
     * shown, when the browser lacks the feature or declines; rejects only when
     * the server refuses. Needs a recent sign-in, as `register` does. Abort a
     * pending `signIn({ mediation: "conditional" })` first.
     */
    readonly upgrade: (options?: {
      readonly signal?: AbortSignal;
    }) => Promise<Option.Option<Http.PasskeyView>>;
    /**
     * Tell the user's password manager which passkeys the server still accepts
     * and the user's current name, so it stops offering removed ones
     * (`PublicKeyCredential.signalAllAcceptedCredentials` and
     * `signalCurrentUserDetails`). `register`, `upgrade` and `delete` call it;
     * call it too after the user changes their name or address. Makes no
     * request in a browser without these methods, and rejects only when
     * reading the passkeys fails.
     */
    readonly syncWithAuthenticator: () => Promise<void>;
    /**
     * What the browser's WebAuthn supports, by capability name
     * (`conditionalCreate`, `hybridTransport`, `relatedOrigins`, …); empty when
     * the browser has no `getClientCapabilities()`.
     */
    readonly capabilities: () => Promise<Record<string, boolean>>;
    /**
     * Sign in with a passkey: runs `navigator.credentials.get()` over the
     * server's challenge, then `POST /sessions`. Resolves like
     * {@link AuthClient.signIn}, with a second-factor challenge when the
     * server still asks for one. When the server no longer holds the passkey,
     * the password manager is told to stop offering it
     * (`PublicKeyCredential.signalUnknownCredential`).
     */
    readonly signIn: (options?: PasskeySignInOptions) => Promise<AuthResult>;
    /** Whether the browser can offer passkeys in autofill (`mediation: "conditional"`). */
    readonly isConditionalMediationAvailable: () => Promise<boolean>;
  };

  /**
   * Wallet credentials (a mobile driving licence, an SD-JWT VC) through the
   * browser's Digital Credentials API. 404 when the server mounts no
   * `WalletSignInService`. Each call asks the server for a request under a
   * policy it names, shows the wallet, and sends the encrypted answer back;
   * one the server refuses rejects with an {@link AuthClientError}.
   */
  readonly digitalCredentials: {
    /** Whether this browser has the Digital Credentials API. */
    readonly isSupported: () => boolean;
    /**
     * Sign in with a linked credential. Resolves like {@link AuthClient.signIn},
     * with a second-factor challenge when the account has one enrolled.
     */
    readonly signIn: (
      options: WalletPromptOptions & { readonly rememberMe?: boolean },
    ) => Promise<AuthResult>;
    /**
     * Link a credential to the signed-in user's account. Needs a recent
     * sign-in, as registering a passkey does; `409` when another account
     * holds the credential.
     */
    readonly link: (options: WalletPromptOptions) => Promise<Http.DigitalCredentialLinkView>;
    /** {@link AuthClient.reauthenticate} with a credential the account can sign in with. */
    readonly reauthenticate: (options: WalletPromptOptions) => Promise<Http.StatusResponse>;
    /** The signed-in user's linked credentials, which carry no claim. */
    readonly list: () => Promise<readonly Http.DigitalCredentialLinkView[]>;
    /** Unlink a credential. Needs a recent sign-in, as {@link link} does. */
    readonly delete: (linkId: string) => Promise<void>;
  };

  /** Administration. The actor must satisfy the server's `isAdmin`; 403 otherwise. */
  readonly admin: {
    readonly listUsers: (payload: Http.AdminListUsersPayload) => Promise<Http.AdminUserListView>;
    readonly setRole: (payload: Http.AdminSetRolePayload) => Promise<Http.UserView>;
    readonly banUser: (payload: Http.AdminBanUserPayload) => Promise<Http.UserView>;
    /** Lift the ban; resolves once it is gone (the user is not returned). */
    readonly unbanUser: (payload: Http.AdminUserActionPayload) => Promise<void>;
    readonly removeUser: (payload: Http.AdminUserActionPayload) => Promise<void>;
    readonly revokeSessions: (payload: Http.AdminUserActionPayload) => Promise<Http.StatusResponse>;
    /** Assume another user's identity — swaps the session cookie. */
    readonly impersonate: (payload: Http.AdminUserActionPayload) => Promise<Http.AuthSuccess>;
    readonly stopImpersonating: () => Promise<Http.StatusResponse>;
    /**
     * Attest, as the operator and after checking ownership out of band, that
     * an organization controls a domain (`POST /admin/organization-domains`);
     * resolves with its claim, `verified` with the `manual` strategy and the
     * signed-in admin as its `attestedBy`.
     */
    readonly attestDomain: (
      payload: Http.AdminAttestDomainPayload,
    ) => Promise<Http.OrganizationDomainView>;
    /**
     * Release, as the operator, any organization's claim on a domain, whatever
     * its state (`DELETE /admin/organization-domains/:id`): `domainId`
     * is the claim's own `id`. Resolves once it is gone.
     */
    readonly releaseDomain: (domainId: string) => Promise<void>;
    /**
     * Every organization's claim on `domain`, in any state, oldest first, each
     * with its `attestedBy` (`GET /admin/organization-domains?filter[domain]=`):
     * how the operator finds the claim to {@link releaseDomain} in a dispute.
     */
    readonly lookupDomain: (domain: string) => Promise<Http.OrganizationDomainListView>;
  };

  /** Enterprise SSO (this server as an OIDC/SAML relying party). */
  readonly sso: {
    /** Register a connection (admin-gated). */
    readonly register: (payload: Http.SsoRegisterPayload) => Promise<Http.SsoProviderView>;
    /**
     * Rotate a connection's credentials: an OIDC `clientSecret`, or a SAML
     * connection's whole `idpCertificates` set (admin-gated).
     */
    readonly update: (
      providerId: string,
      attributes: Http.SsoUpdateAttributes,
    ) => Promise<Http.SsoProviderView>;
    /** Remove a connection, so it signs nobody in again (admin-gated). */
    readonly remove: (providerId: string) => Promise<void>;
    /** Resolve the IdP authorization URL to redirect the browser to. */
    readonly signIn: (payload: Http.SsoSignInPayload) => Promise<Http.SsoUrlView>;
    /** Complete the callback and issue a session. */
    readonly callback: (payload: Http.SsoCallbackPayload) => Promise<Http.AuthSuccess>;
  };

  /**
   * OIDC provider surfaces a first-party app drives: client management
   * (admin-gated) and the consent page's decision. The protocol endpoints
   * themselves (`/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`,
   * discovery) are for OAuth clients, not this SDK.
   */
  readonly oidc: {
    readonly registerClient: (
      payload: Http.OidcRegisterClientPayload,
    ) => Promise<Http.OidcClientCreatedView>;
    readonly listClients: () => Promise<Http.OidcClientListView>;
    readonly updateClient: (
      clientId: string,
      payload: Http.OidcClientUpdatePayload,
    ) => Promise<Http.OidcClientView>;
    readonly deleteClient: (clientId: string) => Promise<void>;
    /** Post the consent decision; the response carries the redirect URL. */
    readonly consent: (payload: Http.OidcConsentPayload) => Promise<Http.OidcRedirectView>;
  };

  /** Extend this client with a plugin's typed methods. */
  readonly extend: <TExtension extends object>(
    plugin: AuthClientPlugin<TExtension>,
  ) => AuthClient & TExtension;
}

/** A `device-authorizations` document as its view. */
const deviceAuthorizationView = ({
  data,
}: DataDocument<WireDeviceAuthorization>): Http.DeviceAuthorizationView => ({
  id: data.id,
  ...data.attributes,
});

/**
 * Create an auth client for an effect-auth server.
 *
 * ```ts skip-type-checking
 * const client = createAuthClient({ baseUrl: "/api/auth" });
 * const { user } = await client.signIn({ email, password });
 * ```
 *
 * The session, as Atoms over this client, is `makeSessionAtoms(client)` from
 * `@thomasfosterau/effect-auth/client/atoms`.
 */
export const createAuthClient = (options: AuthClientOptions): AuthClient => {
  const baseUrl = options.baseUrl.replace(/\/$/, "");
  // Bind lazily so tests can swap `globalThis.fetch` after client creation.
  const doFetch: typeof globalThis.fetch =
    options.fetch ?? ((...args) => globalThis.fetch(...args));

  /** One request; `None` for a `204` or a body that is not JSON. */
  const exchange = async <T>(
    method: string,
    path: string,
    body: unknown,
    mediaType: Option.Option<string>,
  ): Promise<Option.Option<T>> => {
    const response = await doFetch(`${baseUrl}${path}`, {
      method,
      credentials: "include",
      headers: {
        ...Option.match(mediaType, { onNone: () => ({}), onSome: (accept) => ({ accept }) }),
        ...(body !== undefined && {
          "content-type": Option.getOrElse(mediaType, () => "application/json"),
        }),
        ...options.headers,
      },
      ...(body !== undefined && { body: JSON.stringify(body) }),
    });
    applyLoginStatus(response);
    if (!response.ok) {
      let message = response.statusText || `HTTP ${response.status}`;
      let code = Option.none<string>();
      if (isJson(response)) {
        // A body that fails to parse leaves the status text as the message.
        const parsed: unknown = await response.json().catch(() => null);
        message = Option.getOrElse(errorMessage(parsed), () => message);
        code = errorCode(parsed);
      }
      throw new AuthClientError(response.status, message, code);
    }
    if (response.status === 204 || !isJson(response)) return Option.none();
    // SAFETY: each call site names as `T` the success type the HTTP contract
    // declares for that endpoint, which is what the server encodes.
    return Option.some((await response.json()) as T);
  };

  const send = <T>(
    method: string,
    path: string,
    body: unknown,
    mediaType: Option.Option<string>,
  ): Promise<T> =>
    exchange<T>(method, path, body, mediaType).then(
      // SAFETY: endpoints that answer 204 or a non-JSON body are requested
      // with `T = void`, so `undefined` is their success value.
      (answer) => Option.getOrUndefined(answer) as T,
    );

  const request = <T>(method: string, path: string, body?: unknown): Promise<T> =>
    send<T>(method, path, body, Option.none());

  /** A request to a JSON:API resource group: `application/vnd.api+json` both ways. */
  const jsonApi = <T>(method: string, path: string, body?: unknown): Promise<T> =>
    send<T>(method, path, body, Option.some(JSON_API));

  /**
   * A sign-in request, whose answer may be a bodiless `204` / `202`: `None`
   * then, else the document.
   */
  const signInRequest = (method: string, path: string, body: unknown): Promise<AuthResult> =>
    exchange<SignInDocument>(method, path, body, Option.some(JSON_API)).then(authResult);

  // --- Session observers -----------------------------------------------------

  const sessionListeners = new Set<SessionChangeListener>();

  const getSession = (): Promise<Option.Option<Http.SessionWithUserView>> =>
    jsonApi<DataDocument<WireSession>>("GET", "/sessions/current?include=user").then(
      (document) => {
        const session = sessionView(document.data);
        return Option.some({ session, user: includedUser(document, session.userId) });
      },
      (error) => {
        if (error instanceof AuthClientError && error.status === 401) return Option.none();
        throw error;
      },
    );

  /** Run every session observer and wait for all of them; a rejection is not the caller's. */
  const notifySessionChange = async (): Promise<void> => {
    await Promise.allSettled([...sessionListeners].map(async (listener) => listener()));
  };

  /**
   * Run a session-changing call, then notify the session observers. With none
   * registered (nothing observes the session) no refetch happens at all.
   */
  const mutating = async <T>(run: () => Promise<T>): Promise<T> => {
    const result = await run();
    await notifySessionChange();
    return result;
  };

  const pluginContext: AuthClientPluginContext = { request, mutating };

  /** The FedCM prompt, when this runtime has one. */
  const fedCmPrompt = (): Option.Option<FedCmPrompt> =>
    Option.orElse(Option.fromUndefinedOr(options.fedCmPrompt), browserFedCmPrompt);

  /** The WebAuthn ceremonies, or a {@link PasskeyError} when this runtime has none. */
  const passkeyCredentials = (): PasskeyCredentials =>
    Option.getOrThrowWith(
      Option.orElse(Option.fromUndefinedOr(options.credentials), browserCredentials),
      () => new PasskeyError("unsupported", "This browser does not support passkeys"),
    );

  const walletCredentials = () =>
    Option.orElse(Option.fromUndefinedOr(options.wallet), browserWallet);

  /** Ask the wallet under a server policy; what it answered, with the state it answers. */
  const presentWallet = async (
    purpose: "sign-in" | "link" | "reauthenticate",
    { request: policy, signal }: WalletPromptOptions,
  ) => {
    const wallet = Option.getOrThrowWith(
      walletCredentials(),
      () => new WalletError("unsupported", "This browser cannot ask a wallet for a credential"),
    );
    const { data } = await jsonApi<DataDocument<WireWalletRequest>>(
      "POST",
      "/digital-credential-requests",
      { data: { type: "digital-credential-requests", attributes: { request: policy, purpose } } },
    );
    const answer = await wallet.get({
      requests: data.attributes.requests,
      ...(signal !== undefined && { signal }),
    });
    const response = Option.getOrThrowWith(
      Option.flatMap(answer, walletResponse),
      () => new WalletError("no-credential", "The wallet prompt ended without a credential"),
    );
    return { state: data.id, response };
  };

  /** `POST /reauthentications`, which moves the session's last proof. */
  const reauthenticate = (payload: Http.ReauthenticationPayload): Promise<Http.StatusResponse> =>
    mutating(() =>
      jsonApi<void>("POST", "/reauthentications", {
        data: { type: "reauthentications", attributes: payload },
      }).then(() => ({ status: true })),
    );

  const listPasskeys = (): Promise<PasskeyCollectionDocument> =>
    jsonApi<PasskeyCollectionDocument>("GET", "/passkeys");

  /** Tell the password manager the user's accepted passkeys and current name. */
  const syncWithAuthenticator = async (): Promise<void> => {
    const accepted = hasStatic("signalAllAcceptedCredentials");
    const details = hasStatic("signalCurrentUserDetails");
    if (!accepted && !details) return;
    const { data, meta } = await listPasskeys();
    const { id: userId, name, displayName } = meta.user;
    const rpId = meta.relyingPartyId;
    if (accepted) {
      await bestEffort(() =>
        PublicKeyCredential.signalAllAcceptedCredentials({
          rpId,
          userId,
          allAcceptedCredentialIds: data.map(({ id }) => id),
        }),
      );
    }
    if (details) {
      await bestEffort(() =>
        PublicKeyCredential.signalCurrentUserDetails({ rpId, userId, name, displayName }),
      );
    }
  };

  /** Start adding a passkey (`POST /passkey-registrations`). */
  const beginRegistration = () =>
    jsonApi<DataDocument<WireCeremony<Http.PasskeyCreationOptions>>>(
      "POST",
      "/passkey-registrations",
    ).then(({ data }) => ({ id: data.id, publicKey: data.attributes.publicKey }));

  /**
   * Send a new passkey to the server (`POST /passkeys`). The password manager
   * already holds it, so it is synced whether the server took it or not.
   */
  const completeRegistration = async (
    registrationId: string,
    credential: PasskeyAttestation,
    attributes: { readonly name?: string; readonly mediation?: "conditional" },
  ): Promise<Http.PasskeyView> => {
    const { name, mediation } = attributes;
    try {
      const document = await jsonApi<DataDocument<WirePasskey>>("POST", "/passkeys", {
        data: {
          type: "passkeys",
          attributes: {
            ...(name !== undefined && { name }),
            credential: {
              ...attestationInput(credential),
              ...(mediation !== undefined && { mediation }),
            },
          },
          relationships: {
            registration: { data: { type: "passkey-registrations", id: registrationId } },
          },
        },
      });
      return passkeyView(document.data);
    } finally {
      await bestEffort(syncWithAuthenticator);
    }
  };

  /** Create a passkey with no prompt, `None` when the browser declines. */
  const conditionalCreate = async (
    publicKey: Http.PasskeyCreationOptions,
    abort: { readonly signal?: AbortSignal },
  ): Promise<Option.Option<PasskeyAttestation>> => {
    try {
      return await passkeyCredentials().create({
        // Nothing prompts the user, so nothing can verify them: a browser
        // refuses `"required"` here with a `ConstraintError`.
        publicKey: creationOptions({
          ...publicKey,
          authenticatorSelection: {
            ...publicKey.authenticatorSelection,
            userVerification: "preferred",
          },
        }),
        mediation: "conditional",
        ...abort,
      });
    } catch (error) {
      if (isDeclinedUpgrade(error)) return Option.none();
      throw error;
    }
  };

  /** Sign in with `credential` (`POST /sessions`), notifying the session observers. */
  const signInWith = (credential: Http.SignInCredential, rememberMe?: boolean) =>
    mutating(() =>
      signInRequest("POST", "/sessions", {
        data: {
          type: "sessions",
          attributes: { credential, ...(rememberMe !== undefined && { rememberMe }) },
        },
      }),
    );

  /** Send a one-time code or a magic link (`POST /otp-challenges`). */
  const sendChallenge = (
    attributes: Http.OtpChallengeDocument["data"]["attributes"],
  ): Promise<Http.StatusResponse> =>
    jsonApi<void>("POST", "/otp-challenges", { data: { type: "otp-challenges", attributes } }).then(
      () => ({ status: true }),
    );

  /** `PATCH /organizations/:id` with the attributes to change. */
  const updateOrganization = (
    organizationId: string,
    attributes: Http.UpdateOrganizationPayload & { readonly defaultRole?: string },
  ): Promise<Http.OrganizationView> =>
    jsonApi<DataDocument<WireOrganization>>(
      "PATCH",
      `/organizations/${encodeURIComponent(organizationId)}`,
      { data: { type: "organizations", id: organizationId, attributes } },
    ).then((document) => organizationView(document.data));

  /** `PATCH /organization-members/:id`: a new role, or a status to move to. */
  const updateMember = (
    memberId: string,
    attributes: {
      readonly role?: string;
      readonly status?: Http.MemberView["status"];
    },
  ): Promise<Http.MemberView> =>
    jsonApi<DataDocument<WireMember>>(
      "PATCH",
      `/organization-members/${encodeURIComponent(memberId)}`,
      { data: { type: "organization-members", id: memberId, attributes } },
    ).then((document) => memberView(document.data));

  /** `GET /organizations/:id/<collection>`: an organization's domains, roles or teams. */
  const listOwned = <A>(organizationId: string, collection: string) =>
    jsonApi<CollectionDocument<A>>(
      "GET",
      `/organizations/${encodeURIComponent(organizationId)}/${collection}`,
    ).then((document) => document.data.map(organizationOwned));

  /** `POST /organizations/:id/<collection>`: create one `type` resource from `attributes`. */
  const createOwned = <A>(
    organizationId: string,
    collection: string,
    type: string,
    attributes: unknown,
  ) =>
    jsonApi<DataDocument<A>>(
      "POST",
      `/organizations/${encodeURIComponent(organizationId)}/${collection}`,
      { data: { type, attributes } },
    ).then((document) => organizationOwned(document.data));

  /** `PATCH /invitations/:id`: move an invitation to `status`, the invitee presenting its `token`. */
  const transitionInvitation = (
    invitationId: string,
    status: Exclude<Http.InvitationView["status"], "pending">,
    token?: string,
  ): Promise<InvitationTransitionDocument> =>
    jsonApi<InvitationTransitionDocument>(
      "PATCH",
      `/invitations/${encodeURIComponent(invitationId)}`,
      {
        data: {
          type: "invitations",
          id: invitationId,
          attributes: token === undefined ? { status } : { status, token },
        },
      },
    );

  /**
   * Look up (`POST /device-authorizations/lookups`), approve or deny
   * (`POST /device-authorizations/decisions`) a device's user code. The code
   * travels in the body, never in the URL.
   */
  const lookupDevice = (userCode: string): Promise<Http.DeviceAuthorizationView> =>
    jsonApi<DataDocument<WireDeviceAuthorization>>("POST", "/device-authorizations/lookups", {
      data: { type: "device-authorization-lookups", attributes: { userCode } },
    }).then(deviceAuthorizationView);

  const decideDevice = (
    userCode: string,
    decision: "approved" | "denied",
  ): Promise<Http.DeviceAuthorizationView> =>
    jsonApi<DataDocument<WireDeviceAuthorization>>("POST", "/device-authorizations/decisions", {
      data: { type: "device-authorization-decisions", attributes: { userCode, decision } },
    }).then(deviceAuthorizationView);

  /** Redeem a second-factor challenge with a TOTP or backup code. */
  const verifySecondFactor = (
    token: string,
    method: "totp" | "backup-code",
    code: string,
  ): Promise<AuthResult> =>
    mutating(() =>
      signInRequest("POST", "/second-factor-challenges/verifications", {
        data: {
          type: "second-factor-verifications",
          attributes: { method, code },
          // The challenge token travels in the body, never in the URL.
          relationships: { challenge: { data: { type: "second-factor-challenges", id: token } } },
        },
      }),
    );

  /**
   * Bind a pending second-factor challenge to the verify endpoints, refusing
   * client-side once the challenge window has passed (the server enforces the
   * same expiry — this just saves a doomed round trip).
   */
  const continuation = (challenge: Http.SecondFactorChallengeView): SecondFactorContinuation => {
    const isExpired = (): boolean => Date.now() >= challenge.expiresAt;
    const verify = (method: "totp" | "backup-code", code: string): Promise<AuthResult> => {
      if (isExpired()) {
        return Promise.reject(
          new SecondFactorChallengeError(
            "expired",
            "The second-factor challenge has expired — sign in again",
          ),
        );
      }
      return verifySecondFactor(challenge.token, method, code);
    };
    return {
      token: challenge.token,
      expiresAt: challenge.expiresAt,
      isExpired,
      verifyTotp: (code) => verify("totp", code),
      verifyBackupCode: (code) => verify("backup-code", code),
    };
  };

  // Use `let` so the `extend` closure can reference `self` after assignment.
  let self!: AuthClient;
  self = {
    onSessionChange: (listener) => {
      // A fresh entry per registration, so registering one listener twice
      // takes two removals, as with `addEventListener`'s distinct handlers.
      const entry: SessionChangeListener = () => listener();
      sessionListeners.add(entry);
      return () => {
        sessionListeners.delete(entry);
      };
    },
    invalidateSession: notifySessionChange,

    signUp: (payload) =>
      mutating(() =>
        signInRequest("POST", "/users", {
          data: { type: "users", attributes: payload },
        }),
      ),
    signIn: ({ email, password, captchaToken, rememberMe }) =>
      signInWith(
        {
          method: "password",
          email,
          password,
          ...(captchaToken !== undefined && { captchaToken }),
        },
        rememberMe,
      ),
    signOut: () =>
      mutating(async () => {
        await jsonApi<void>("DELETE", "/sessions/current");
      }),
    signInAnonymous: () => signInWith({ method: "anonymous" }),
    signInClientCertificate: ({ rememberMe } = {}) =>
      signInWith({ method: "client-certificate" }, rememberMe),
    signInUsername: ({ username, password, captchaToken, rememberMe }) =>
      signInWith(
        {
          method: "username",
          username,
          password,
          ...(captchaToken !== undefined && { captchaToken }),
        },
        rememberMe,
      ),
    getSession,
    sendVerificationEmail: ({ email }) =>
      jsonApi<void>("POST", "/email-verifications", {
        data: { type: "email-verifications", attributes: { email } },
      }).then(() => ({ status: true })),
    verifyEmail: (attributes) =>
      mutating(() =>
        signInRequest("POST", "/email-verifications/redemptions", {
          data: { type: "email-verification-redemptions", attributes },
        }),
      ),
    passwordResetRequest: ({ email, captchaToken }) =>
      jsonApi<void>("POST", "/password-resets", {
        data: {
          type: "password-resets",
          attributes: { email, ...(captchaToken !== undefined && { captchaToken }) },
        },
      }).then(() => ({ status: true })),
    passwordResetConfirm: ({ token, newPassword }) =>
      jsonApi<void>("POST", "/password-resets/redemptions", {
        data: { type: "password-reset-redemptions", attributes: { token, newPassword } },
      }).then(() => ({ status: true })),
    changePassword: (payload) =>
      jsonApi<void>("PATCH", "/users/me/password", {
        data: { type: "user-passwords", id: "me", attributes: payload },
      }),
    updateUser: (payload) =>
      mutating(() =>
        jsonApi<DataDocument<WireUser>>("PATCH", "/users/me", {
          data: { type: "users", id: "me", attributes: payload },
        }).then((document) => userView(document.data)),
      ),
    listSessions: () =>
      jsonApi<CollectionDocument<WireSession>>("GET", "/sessions").then((document) =>
        document.data.map(sessionView),
      ),
    revokeSession: (sessionId) =>
      jsonApi<void>("DELETE", `/sessions/${encodeURIComponent(sessionId)}`),
    revokeOtherSessions: () => jsonApi<void>("DELETE", "/sessions?filter%5Bcurrent%5D=false"),
    jwtToken: () =>
      jsonApi<DataDocument<Http.JwtTokenView>>("POST", "/tokens").then(
        (document) => document.data.attributes,
      ),
    jwks: () => request<Http.JwksView>("GET", "/jwks"),

    identifiers: {
      list: () =>
        jsonApi<CollectionDocument<WireIdentifier>>("GET", "/identifiers").then((document) =>
          document.data.map(identifierView),
        ),
      delete: (identifierId) =>
        jsonApi<void>("DELETE", `/identifiers/${encodeURIComponent(identifierId)}`),
    },

    reauthenticate,

    changeEmail: {
      request: (payload) =>
        jsonApi<void>("POST", "/email-changes", {
          data: { type: "email-changes", attributes: payload },
        }).then(() => ({ status: true })),
      confirm: (payload) =>
        mutating(() =>
          jsonApi<void>("POST", "/email-changes/redemptions", {
            data: { type: "email-change-redemptions", attributes: payload },
          }).then(() => ({ status: true })),
        ),
    },

    deleteUser: {
      request: () =>
        jsonApi<void>("POST", "/account-deletions", {
          data: { type: "account-deletions" },
        }).then(() => ({ status: true })),
      confirm: (payload) =>
        mutating(() =>
          jsonApi<void>("POST", "/account-deletions/redemptions", {
            data: { type: "account-deletion-redemptions", attributes: payload },
          }).then(() => ({ status: true })),
        ),
    },

    multiSession: {
      list: () =>
        jsonApi<CollectionDocument<WireDeviceSession>>("GET", "/device-sessions").then((document) =>
          document.data.flatMap((resource) => deviceSessionView(resource, document.included ?? [])),
        ),
      setActive: ({ sessionId }) =>
        mutating(() =>
          jsonApi<void>("PATCH", "/device-sessions/active", {
            data: { type: "device-sessions", id: sessionId },
          }).then(() => ({ status: true })),
        ),
      revoke: ({ sessionId }) =>
        mutating(() =>
          jsonApi<void>("DELETE", `/device-sessions/${encodeURIComponent(sessionId)}`).then(() => ({
            status: true,
          })),
        ),
    },

    magicLink: {
      send: ({ email, captchaToken }) =>
        sendChallenge({
          channel: "magic-link",
          email,
          ...(captchaToken !== undefined && { captchaToken }),
        }),
      verify: ({ token }) => signInWith({ method: "magic-link", token }),
    },

    emailOtp: {
      send: ({ email, purpose, captchaToken }) =>
        sendChallenge({
          channel: "email",
          email,
          purpose,
          ...(captchaToken !== undefined && { captchaToken }),
        }),
      signIn: ({ email, otp }) => signInWith({ method: "email-otp", email, otp }),
    },

    phoneOtp: {
      send: ({ phoneNumber, purpose, captchaToken }) =>
        sendChallenge({
          channel: "phone",
          phoneNumber,
          purpose,
          ...(captchaToken !== undefined && { captchaToken }),
        }),
      signIn: ({ phoneNumber, otp }) => signInWith({ method: "phone-otp", phoneNumber, otp }),
    },

    googleOneTap: {
      nonce: () =>
        jsonApi<DataDocument<Record<string, never>>>("POST", "/google-one-tap-nonces").then(
          (document) => ({ nonce: document.data.id }),
        ),
      signIn: ({ credential, nonce }) =>
        signInWith({ method: "google-one-tap", idToken: credential, nonce }),
    },

    fedCm: {
      isSupported: () => Option.isSome(fedCmPrompt()),
      signIn: async (signInOptions = {}) => {
        const { data } = await jsonApi<
          DataDocument<{ readonly providers: ReadonlyArray<Http.FedCmProviderView> }>
        >("POST", "/fedcm-sign-ins");
        const providers = offeredProviders(data.attributes.providers, signInOptions.providers);
        const prompt = fedCmPrompt();
        if (Option.isNone(prompt)) return redirectInstead(providers, signInOptions);
        const credential = Option.getOrThrowWith(
          await prompt.value(fedCmPromptOptions(providers, data.id, signInOptions)),
          () =>
            new FedCmClientError("no-credential", "The FedCM prompt ended without a credential"),
        );
        const picked =
          providers.find(({ configUrl }) => configUrl === credential.configURL) ?? providers[0];
        const result = await signInWith(
          { method: "fedcm", provider: picked?.id ?? "", token: credential.token, nonce: data.id },
          signInOptions.rememberMe,
        );
        return { type: "signed-in", result };
      },
    },

    device: {
      code: (payload) => request<Http.DeviceCodeView>("POST", "/device/code", payload),
      token: (payload) => request<Http.DeviceTokenView>("POST", "/device/token", payload),
      lookup: ({ userCode }) => lookupDevice(userCode),
      approve: ({ userCode }) => decideDevice(userCode, "approved"),
      deny: ({ userCode }) => decideDevice(userCode, "denied"),
    },

    multiFactor: {
      enable: (payload) =>
        jsonApi<{ readonly meta: Http.MultiFactorEnableView }>(
          "POST",
          "/multi-factor-enrollments",
          {
            data: { type: "multi-factor-enrollments", attributes: payload },
          },
        ).then((document) => document.meta),
      confirm: (payload) =>
        jsonApi<void>("PATCH", "/multi-factor-enrollments/current", {
          data: { type: "multi-factor-enrollments", id: "current", attributes: payload },
        }).then(() => ({ status: true })),
      disable: (payload) =>
        jsonApi<void>("DELETE", "/multi-factor-enrollments/current", { meta: payload }).then(
          () => ({ status: true }),
        ),
      regenerateBackupCodes: (payload) =>
        jsonApi<{ readonly meta: Http.BackupCodesView }>("POST", "/backup-code-sets", {
          data: { type: "backup-code-sets", attributes: payload },
        }).then((document) => document.meta),
      verifyTotp: ({ token, code }) => verifySecondFactor(token, "totp", code),
      verifyBackupCode: ({ token, code }) => verifySecondFactor(token, "backup-code", code),
      challenge: continuation,
      continueChallenge: (result) => {
        if (result.secondFactor === undefined) {
          throw new SecondFactorChallengeError(
            "missing",
            "This result carries no second-factor challenge",
          );
        }
        return continuation(result.secondFactor);
      },
    },

    organization: {
      create: (payload) =>
        jsonApi<DataDocument<WireOrganization>>("POST", "/organizations", {
          data: { type: "organizations", attributes: payload },
        }).then((document) => organizationView(document.data)),
      list: () =>
        jsonApi<CollectionDocument<WireOrganization>>("GET", "/organizations").then((document) =>
          document.data.map(organizationView),
        ),
      get: async (organizationId) => {
        const path = `/organizations/${encodeURIComponent(organizationId)}`;
        const [organization, members] = await Promise.all([
          jsonApi<DataDocument<WireOrganization>>("GET", path),
          jsonApi<CollectionDocument<WireMember>>("GET", `${path}/members`),
        ]);
        return {
          organization: organizationView(organization.data),
          members: members.data.map(memberView),
        };
      },
      update: (organizationId, payload) => updateOrganization(organizationId, payload),
      delete: (organizationId) =>
        jsonApi<void>("DELETE", `/organizations/${encodeURIComponent(organizationId)}`),
      // The active organization is stored on the session, so notify its observers.
      setActive: ({ organizationId }) =>
        mutating(() =>
          jsonApi<void>("PATCH", "/organizations/active", {
            data: organizationId === null ? null : { type: "organizations", id: organizationId },
          }).then(() => ({ status: true })),
        ),

      addMember: (organizationId, { userId, role }) =>
        jsonApi<DataDocument<WireMember>>(
          "POST",
          `/organizations/${encodeURIComponent(organizationId)}/members`,
          {
            data: {
              type: "organization-members",
              ...(role !== undefined && { attributes: { role } }),
              relationships: { user: { data: { type: "users", id: userId } } },
            },
          },
        ).then((document) => memberView(document.data)),
      updateMemberRole: (memberId, { role }) => updateMember(memberId, { role }),
      removeMember: (memberId) =>
        jsonApi<void>("DELETE", `/organization-members/${encodeURIComponent(memberId)}`),
      deactivateMember: (memberId) => updateMember(memberId, { status: "inactive" }),
      reactivateMember: (memberId) => updateMember(memberId, { status: "active" }),
      setDefaultRole: (organizationId, { role }) =>
        updateOrganization(organizationId, { defaultRole: role }),

      invite: (organizationId, payload) =>
        jsonApi<DataDocument<WireInvitation>>(
          "POST",
          `/organizations/${encodeURIComponent(organizationId)}/invitations`,
          { data: { type: "invitations", attributes: payload } },
        ).then((document) => invitationView(document.data)),
      listInvitations: (organizationId) =>
        jsonApi<CollectionDocument<WireInvitation>>(
          "GET",
          `/organizations/${encodeURIComponent(organizationId)}/invitations`,
        ).then((document) => document.data.map(invitationView)),
      listMyInvitations: () =>
        jsonApi<CollectionDocument<WireInvitation>>("GET", "/invitations").then((document) =>
          document.data.map(invitationView),
        ),
      acceptInvitation: async (invitationId, token) => {
        const document = await transitionInvitation(invitationId, "accepted", token);
        const member = document.meta?.membership;
        if (member === undefined) {
          throw new AuthClientError(0, "The accepted invitation did not include its membership");
        }
        return memberView(member);
      },
      rejectInvitation: (invitationId, token) =>
        transitionInvitation(invitationId, "rejected", token).then((document) =>
          invitationView(document.data),
        ),
      cancelInvitation: (invitationId) =>
        transitionInvitation(invitationId, "canceled").then((document) =>
          invitationView(document.data),
        ),
      resendInvitation: (invitationId) =>
        jsonApi<DataDocument<WireInvitation>>(
          "POST",
          `/invitations/${encodeURIComponent(invitationId)}/deliveries`,
        ).then((document) => invitationView(document.data)),

      listDomains: (organizationId) =>
        jsonApi<CollectionDocument<WireDomain>>(
          "GET",
          `/organizations/${encodeURIComponent(organizationId)}/domains`,
        ).then((document) => document.data.map(domainView)),
      addDomain: (organizationId, attributes) =>
        jsonApi<DataDocument<WireDomain>>(
          "POST",
          `/organizations/${encodeURIComponent(organizationId)}/domains`,
          { data: { type: "organization-domains", attributes } },
        ).then((document) => domainView(document.data)),
      removeDomain: (domainId) =>
        jsonApi<void>("DELETE", `/organization-domains/${encodeURIComponent(domainId)}`),
      verifyDomain: (domainId) =>
        jsonApi<DataDocument<WireDomain>>(
          "POST",
          `/organization-domains/${encodeURIComponent(domainId)}/verifications`,
        ).then((document) => domainView(document.data)),

      createRole: (organizationId, attributes) =>
        createOwned<WireOrgRole>(organizationId, "roles", "organization-roles", attributes),
      listRoles: (organizationId) => listOwned<WireOrgRole>(organizationId, "roles"),
      updateRole: (roleId, attributes) =>
        jsonApi<DataDocument<WireOrgRole>>(
          "PATCH",
          `/organization-roles/${encodeURIComponent(roleId)}`,
          { data: { type: "organization-roles", id: roleId, attributes } },
        ).then((document) => organizationOwned(document.data)),
      deleteRole: (roleId) =>
        jsonApi<void>("DELETE", `/organization-roles/${encodeURIComponent(roleId)}`),

      createTeam: (organizationId, attributes) =>
        createOwned<WireTeam>(organizationId, "teams", "teams", attributes),
      listTeams: (organizationId) => listOwned<WireTeam>(organizationId, "teams"),
      listTeamsForMember: (memberId) =>
        jsonApi<CollectionDocument<WireTeam>>(
          "GET",
          `/organization-members/${encodeURIComponent(memberId)}/teams`,
        ).then((document) => document.data.map(organizationOwned)),
      updateTeam: (teamId, attributes) =>
        jsonApi<DataDocument<WireTeam>>("PATCH", `/teams/${encodeURIComponent(teamId)}`, {
          data: { type: "teams", id: teamId, attributes },
        }).then((document) => organizationOwned(document.data)),
      deleteTeam: (teamId) => jsonApi<void>("DELETE", `/teams/${encodeURIComponent(teamId)}`),
      addTeamMember: (teamId, { userId }) =>
        jsonApi<DataDocument<WireTeamMember>>(
          "POST",
          `/teams/${encodeURIComponent(teamId)}/members`,
          {
            data: {
              type: "team-members",
              relationships: { user: { data: { type: "users", id: userId } } },
            },
          },
        ).then((document) => teamMemberView(document.data)),
      listTeamMembers: (teamId) =>
        jsonApi<CollectionDocument<WireTeamMember>>(
          "GET",
          `/teams/${encodeURIComponent(teamId)}/members`,
        ).then((document) => document.data.map(teamMemberView)),
      removeTeamMember: (teamMemberId) =>
        jsonApi<void>("DELETE", `/team-members/${encodeURIComponent(teamMemberId)}`),
    },

    apiKeys: {
      create: (attributes) =>
        jsonApi<DataDocument<WireApiKey> & { readonly meta: { readonly key: string } }>(
          "POST",
          "/api-keys",
          { data: { type: "api-keys", attributes } },
        ).then((document) => ({ key: document.meta.key, apiKey: apiKeyView(document.data) })),
      list: () =>
        jsonApi<CollectionDocument<WireApiKey>>("GET", "/api-keys").then((document) =>
          document.data.map(apiKeyView),
        ),
      update: (keyId, attributes) =>
        jsonApi<DataDocument<WireApiKey>>("PATCH", `/api-keys/${encodeURIComponent(keyId)}`, {
          data: { type: "api-keys", id: keyId, attributes },
        }).then((document) => apiKeyView(document.data)),
      delete: (keyId) => jsonApi<void>("DELETE", `/api-keys/${encodeURIComponent(keyId)}`),
    },

    passkeys: {
      list: () => listPasskeys().then((document) => document.data.map(passkeyView)),
      register: async ({ name, signal } = {}) => {
        const credentials = passkeyCredentials();
        const registration = await beginRegistration();
        const credential = ceremonyResult(
          await credentials.create({
            publicKey: creationOptions(registration.publicKey),
            ...(signal !== undefined && { signal }),
          }),
        );
        return completeRegistration(registration.id, credential, {
          ...(name !== undefined && { name }),
        });
      },
      upgrade: async ({ signal } = {}) => {
        const { conditionalCreate: supported } = await clientCapabilities();
        if (supported !== true) return Option.none();
        const registration = await beginRegistration();
        const credential = await conditionalCreate(registration.publicKey, {
          ...(signal !== undefined && { signal }),
        });
        return Option.isNone(credential)
          ? Option.none()
          : Option.some(
              await completeRegistration(registration.id, credential.value, {
                mediation: "conditional",
              }),
            );
      },
      rename: (passkeyId, name) =>
        jsonApi<DataDocument<WirePasskey>>("PATCH", `/passkeys/${encodeURIComponent(passkeyId)}`, {
          data: { type: "passkeys", id: passkeyId, attributes: { name } },
        }).then((document) => passkeyView(document.data)),
      delete: async (passkeyId) => {
        await jsonApi<void>("DELETE", `/passkeys/${encodeURIComponent(passkeyId)}`);
        await bestEffort(syncWithAuthenticator);
      },
      signIn: async ({ mediation, signal, rememberMe } = {}) => {
        const credentials = passkeyCredentials();
        const signIn = await jsonApi<DataDocument<WireCeremony<Http.PasskeyRequestOptions>>>(
          "POST",
          "/passkey-sign-ins",
        );
        const { publicKey } = signIn.data.attributes;
        const assertion = assertionInput(
          ceremonyResult(
            await credentials.get({
              publicKey: requestOptions(publicKey),
              ...(mediation !== undefined && { mediation }),
              ...(signal !== undefined && { signal }),
            }),
          ),
        );
        try {
          return await signInWith(
            { method: "passkey", challenge: publicKey.challenge, ...assertion },
            rememberMe,
          );
        } catch (error) {
          if (isUnknownPasskey(error) && hasStatic("signalUnknownCredential")) {
            await bestEffort(() =>
              PublicKeyCredential.signalUnknownCredential({
                rpId: publicKey.rpId,
                credentialId: assertion.id,
              }),
            );
          }
          throw error;
        }
      },
      syncWithAuthenticator,
      capabilities: clientCapabilities,
      isConditionalMediationAvailable: async () =>
        hasStatic("isConditionalMediationAvailable") &&
        (await PublicKeyCredential.isConditionalMediationAvailable()),
    },

    digitalCredentials: {
      isSupported: () => Option.isSome(walletCredentials()),
      signIn: async (prompt) =>
        signInWith(
          { method: "digital-credential", ...(await presentWallet("sign-in", prompt)) },
          prompt.rememberMe,
        ),
      link: async (prompt) => {
        const attributes = await presentWallet("link", prompt);
        const document = await jsonApi<DataDocument<WireWalletLink>>(
          "POST",
          "/digital-credential-links",
          { data: { type: "digital-credential-links", attributes } },
        );
        return walletLinkView(document.data);
      },
      reauthenticate: async (prompt) =>
        reauthenticate({
          proof: {
            method: "digital-credential",
            ...(await presentWallet("reauthenticate", prompt)),
          },
        }),
      list: () =>
        jsonApi<CollectionDocument<WireWalletLink>>("GET", "/digital-credential-links").then(
          (document) => document.data.map(walletLinkView),
        ),
      delete: (linkId) =>
        jsonApi<void>("DELETE", `/digital-credential-links/${encodeURIComponent(linkId)}`),
    },

    admin: {
      listUsers: ({ limit, offset, searchEmail }) => {
        const query = new URLSearchParams();
        if (searchEmail !== undefined) query.set("filter[email]", searchEmail);
        if (offset !== undefined) query.set("page[offset]", String(offset));
        if (limit !== undefined) query.set("page[limit]", String(limit));
        const search = query.toString();
        return jsonApi<
          CollectionDocument<WireUser> & { readonly meta: { readonly total: number } }
        >("GET", search === "" ? "/admin/users" : `/admin/users?${search}`).then((document) => ({
          users: document.data.map(userView),
          total: document.meta.total,
        }));
      },
      setRole: ({ userId, role }) =>
        jsonApi<DataDocument<WireUser>>("PATCH", adminUserPath(userId), {
          data: { type: "users", id: userId, attributes: { role } },
        }).then((document) => userView(document.data)),
      banUser: ({ userId, reason, expiresIn }) =>
        jsonApi<DataDocument<unknown>>("POST", "/user-bans", {
          data: {
            type: "user-bans",
            attributes: { reason, expiresIn },
            relationships: { user: userLinkage(userId) },
          },
        }).then((document) => includedUser(document, userId)),
      unbanUser: ({ userId }) =>
        jsonApi<void>("DELETE", `/user-bans/${encodeURIComponent(userId)}`),
      removeUser: ({ userId }) => jsonApi<void>("DELETE", adminUserPath(userId)),
      revokeSessions: ({ userId }) =>
        jsonApi<void>("DELETE", `${adminUserPath(userId)}/sessions`).then(() => ({
          status: true,
        })),
      // Impersonation swaps the session cookie in both directions.
      impersonate: ({ userId }) =>
        mutating(() =>
          jsonApi<DataDocument<unknown>>("POST", "/impersonations", {
            data: { type: "impersonations", relationships: { user: userLinkage(userId) } },
          }).then((document) => ({
            user: includedUser(document, userId),
            needsEmailVerification: false,
          })),
        ),
      stopImpersonating: () =>
        mutating(() =>
          jsonApi<void>("DELETE", "/impersonations/current").then(() => ({ status: true })),
        ),
      attestDomain: ({ organizationId, domain }) =>
        jsonApi<DataDocument<WireDomain>>("POST", "/admin/organization-domains", {
          data: {
            type: "organization-domains",
            attributes: { domain },
            relationships: {
              organization: { data: { type: "organizations", id: organizationId } },
            },
          },
        }).then((document) => domainView(document.data)),
      releaseDomain: (domainId) =>
        jsonApi<void>("DELETE", `/admin/organization-domains/${encodeURIComponent(domainId)}`),
      lookupDomain: (domain) =>
        jsonApi<CollectionDocument<WireDomain>>(
          "GET",
          `/admin/organization-domains?${new URLSearchParams({ "filter[domain]": domain }).toString()}`,
        ).then((document) => document.data.map(domainView)),
    },

    sso: {
      register: ({ organizationId, ...attributes }) =>
        jsonApi<DataDocument<WireSsoProvider>>("POST", "/sso-providers", {
          data: {
            type: "sso-providers",
            attributes,
            ...(organizationId !== undefined && {
              relationships: {
                organization: { data: { type: "organizations", id: organizationId } },
              },
            }),
          },
        }).then((document) => ssoProviderView(document.data)),
      update: (providerId, attributes) =>
        jsonApi<DataDocument<WireSsoProvider>>(
          "PATCH",
          `/sso-providers/${encodeURIComponent(providerId)}`,
          { data: { type: "sso-providers", id: providerId, attributes } },
        ).then((document) => ssoProviderView(document.data)),
      remove: (providerId) =>
        jsonApi<void>("DELETE", `/sso-providers/${encodeURIComponent(providerId)}`),
      signIn: (attributes) =>
        jsonApi<DataDocument<{ readonly url: string }>>("POST", "/sso-authorizations", {
          data: { type: "sso-authorizations", attributes },
        }).then((document) => ({ url: document.data.attributes.url, state: document.data.id })),
      callback: (payload) =>
        mutating(() => request<Http.AuthSuccess>("POST", "/sso/callback", payload)),
    },

    oidc: {
      registerClient: ({ type, ...attributes }) =>
        jsonApi<
          DataDocument<WireOAuthClient> & {
            readonly meta?: { readonly clientSecret?: string };
          }
        >("POST", "/oauth-clients", {
          data: { type: "oauth-clients", attributes: { ...attributes, clientType: type } },
        }).then((document) => {
          const clientSecret = document.meta?.clientSecret;
          return {
            client: oauthClientView(document.data),
            ...(clientSecret !== undefined && { clientSecret }),
          };
        }),
      listClients: () =>
        jsonApi<CollectionDocument<WireOAuthClient>>("GET", "/oauth-clients").then((document) =>
          document.data.map(oauthClientView),
        ),
      updateClient: (clientId, attributes) =>
        jsonApi<DataDocument<WireOAuthClient>>(
          "PATCH",
          `/oauth-clients/${encodeURIComponent(clientId)}`,
          { data: { type: "oauth-clients", id: clientId, attributes } },
        ).then((document) => oauthClientView(document.data)),
      deleteClient: (clientId) =>
        jsonApi<void>("DELETE", `/oauth-clients/${encodeURIComponent(clientId)}`),
      consent: (payload) => request<Http.OidcRedirectView>("POST", "/oauth2/consent", payload),
    },

    extend: <TExtension extends object>(
      plugin: AuthClientPlugin<TExtension>,
    ): AuthClient & TExtension =>
      // SAFETY: the fresh object receives every own property of `self` (an
      // `AuthClient`) and then of the plugin's `TExtension`, so it is both.
      Object.assign(Object.create(null), self, plugin.install(pluginContext)) as AuthClient &
        TExtension,
  };

  return self;
};
