import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Option from "effect/Option";
import * as SchemaGetter from "effect/SchemaGetter";
import { HttpApiMiddleware, HttpApiSchema } from "effect/http-api";
import { Forbidden, Unauthorized } from "../Guard.ts";
import * as Identifier from "../Identifier.ts";
import { OIDC_RESPONSE_TYPES } from "../OidcResponseTypes.ts";
import { OIDC_GRANT_TYPES, type OidcActClaim as ActClaim } from "../OidcTokenExchange.ts";
import { SubjectIdentifier } from "../sharedsignals/SecurityEvent.ts";
import { SsfStreamInput } from "../sharedsignals/StreamConfiguration.ts";
import * as Types from "../Types.ts";

/**
 * HTTP wire schemas for the auth protocol.
 *
 * The core domain types (`Types.User`, `Types.Session`, ...) are plain
 * TypeScript interfaces. The HTTP layer needs `Schema`s to encode/decode over
 * the wire and to derive a typed client, so we define `*View` schemas here
 * alongside small encoders that bridge the domain types to them. Timestamps are
 * represented as epoch milliseconds (numbers) to keep JSON encoding trivial.
 */

/** Arbitrary JSON attributes bag. */
export const Attributes = Types.Attributes;
export type Attributes = typeof Attributes.Type;

/**
 * The most characters a login handle in a request may have (an email address,
 * username or phone number): 320, an address's 64-octet local part, `@` and
 * 255-octet domain.
 *
 * @since 0.9.0
 * @category constants
 */
export const MAX_IDENTIFIER_LENGTH = 320;

/**
 * The most characters a name in a request may have (a user's, an
 * organization's or team's name and slug, a role, an API key's name or
 * prefix, a client name): 256.
 *
 * @since 0.9.0
 * @category constants
 */
export const MAX_NAME_LENGTH = 256;

/**
 * The most characters a token, code or other opaque value in a request may
 * have (a link or challenge token, a one-time code, a captcha token, an id):
 * 4096, room for the longest captcha tokens.
 *
 * @since 0.9.0
 * @category constants
 */
export const MAX_TOKEN_LENGTH = 4096;

/**
 * The most characters a URL in a request may have (an image, a logo, a
 * redirect URI): 2048.
 *
 * @since 0.9.0
 * @category constants
 */
export const MAX_URL_LENGTH = 2048;

/**
 * The most an attribute or metadata bag in a request may take, as JSON text
 * in UTF-8: 8192 bytes.
 *
 * @since 0.9.0
 * @category constants
 */
export const MAX_ATTRIBUTES_BYTES = 8192;

const utf8 = new TextEncoder();

/**
 * A bound checked only when a request is decoded: a value already stored is
 * still encoded into an answer whatever its size, so tightening a bound never
 * makes a record unreadable.
 */
const decodeBound = <S extends Schema.Top>(
  schema: S,
  within: (value: S["Type"]) => boolean,
  message: string,
) =>
  schema.pipe(
    Schema.decodeTo(Schema.toType(schema), {
      decode: SchemaGetter.checkEffect((value: S["Type"]) =>
        Effect.succeed(within(value) || message),
      ),
      encode: SchemaGetter.passthrough(),
    }),
  );

/**
 * A request string of at most `maxLength` characters (UTF-16 code units).
 *
 * @since 0.9.0
 * @category schemas
 */
export const boundedString = (maxLength: number) =>
  decodeBound(
    Schema.String,
    (value) => value.length <= maxLength,
    `Expected at most ${maxLength} characters`,
  );

/**
 * A request's login handle: an email address, username or phone number.
 *
 * @since 0.9.0
 * @category schemas
 */
export const IdentifierInput = boundedString(MAX_IDENTIFIER_LENGTH);

/**
 * A request's name, slug, role or label.
 *
 * @since 0.9.0
 * @category schemas
 */
export const NameInput = boundedString(MAX_NAME_LENGTH);

/** The largest epoch-millisecond instant a JavaScript `Date` holds, either side of the epoch. */
const MAX_INSTANT_MS = 8.64e15;

/**
 * A request's instant, in epoch milliseconds: finite and within the range a
 * `DateTime` holds, so converting it never throws.
 *
 * @since 0.13.0
 * @category schemas
 */
export const InstantInput = decodeBound(
  Schema.Finite,
  (value) => Math.abs(value) <= MAX_INSTANT_MS,
  "Expected an instant within the range of a date",
);

/**
 * A request's token, code, id or other opaque value.
 *
 * @since 0.9.0
 * @category schemas
 */
export const TokenInput = boundedString(MAX_TOKEN_LENGTH);

/**
 * A request's URL.
 *
 * @since 0.9.0
 * @category schemas
 */
export const UrlInput = boundedString(MAX_URL_LENGTH);

/**
 * The most redirect URIs one OIDC client registration or update may name: 32.
 *
 * @since 0.13.0
 * @category constants
 */
export const MAX_REDIRECT_URIS = 32;

/**
 * A request's list of OAuth redirect URIs: at most {@link MAX_REDIRECT_URIS},
 * each a {@link UrlInput}.
 *
 * @since 0.13.0
 * @category schemas
 */
export const RedirectUrisInput = decodeBound(
  Schema.Array(UrlInput),
  (uris) => uris.length <= MAX_REDIRECT_URIS,
  `Expected at most ${MAX_REDIRECT_URIS} redirect URIs`,
);

const encodeJsonText = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const jsonWithin = (value: Schema.Json, maxBytes: number): boolean =>
  utf8.encode(encodeJsonText(value)).length <= maxBytes;

/**
 * An attribute or metadata bag a request may carry: at most
 * {@link MAX_ATTRIBUTES_BYTES} as JSON.
 *
 * @since 0.9.0
 * @category schemas
 */
export const AttributesInput = decodeBound(
  Attributes,
  (value) => jsonWithin(value, MAX_ATTRIBUTES_BYTES),
  `Expected at most ${MAX_ATTRIBUTES_BYTES} bytes as JSON`,
);

/**
 * An API key's `permissions` map a request may carry: at most
 * {@link MAX_ATTRIBUTES_BYTES} as JSON.
 *
 * @since 0.13.0
 * @category schemas
 */
export const PermissionsInput = decodeBound(
  Schema.Record(Schema.String, Schema.Array(Schema.String)),
  (value) => jsonWithin(value, MAX_ATTRIBUTES_BYTES),
  `Expected at most ${MAX_ATTRIBUTES_BYTES} bytes as JSON`,
);

/** Public view of a login-handle identifier (timestamps as epoch millis). */
export const IdentifierView = Schema.Struct({
  id: Schema.String,
  type: Schema.Literals(["email", "username", "phone"]),
  value: Schema.String,
  verified: Schema.Boolean,
  verifiedAt: Schema.optional(Schema.Finite),
  createdAt: Schema.Finite,
});
export type IdentifierView = typeof IdentifierView.Type;

/** The authenticated user's identifiers (`GET /identifiers`). */
export const IdentifierListView = Schema.Array(IdentifierView);
export type IdentifierListView = typeof IdentifierListView.Type;

/**
 * Public view of a user (timestamps as epoch millis).
 *
 * Since the surrogate-key migration the `User` record carries no email;
 * `email`/`emailVerified` are derived from the user's email identifiers when
 * the responding handler has them at hand (the primary — earliest verified —
 * email identifier, falling back to the earliest unverified one). Responses
 * served from the signed session-cookie cache omit them.
 */
export const UserView = Schema.Struct({
  id: Schema.String,
  email: Schema.optional(Schema.String),
  emailVerified: Schema.optional(Schema.Boolean),
  name: Schema.optional(Schema.String),
  image: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
  updatedAt: Schema.Finite,
  attributes: Attributes,
});
export type UserView = typeof UserView.Type;

/** Public view of a session (timestamps as epoch millis). */
export const SessionView = Schema.Struct({
  id: Schema.String,
  userId: Schema.String,
  expiresAt: Schema.Finite,
  createdAt: Schema.Finite,
  lastActivityAt: Schema.Finite,
  attributes: Attributes,
});
export type SessionView = typeof SessionView.Type;

/** A session together with its user. */
export const SessionWithUserView = Schema.Struct({
  session: SessionView,
  user: UserView,
});
export type SessionWithUserView = typeof SessionWithUserView.Type;

/** Request body for sign-up. */
export const SignUpPayload = Schema.Struct({
  email: IdentifierInput,
  password: Schema.String,
  name: Schema.optional(NameInput),
  /**
   * Attributes for the new user. The server keeps only the keys `Http.make`'s
   * `signUpAttributes` allows (default none) and drops the rest.
   */
  attributes: Schema.optional(Attributes),
  /** Optional captcha token consumed by the `CaptchaPlugin`. */
  captchaToken: Schema.optional(TokenInput),
});
export type SignUpPayload = typeof SignUpPayload.Type;

/** Request body for sign-in. */
export const SignInPayload = Schema.Struct({
  email: IdentifierInput,
  password: Schema.String,
  /** Optional captcha token consumed by the `CaptchaPlugin`. */
  captchaToken: Schema.optional(TokenInput),
  /**
   * When `false`, the response sets a browser-session cookie (no
   * `Max-Age`/`Expires`) that is cleared when the browser is closed. Omit or
   * pass `true` for a persistent cookie matching `session.expiresAt`.
   */
  rememberMe: Schema.optional(Schema.Boolean),
});
export type SignInPayload = typeof SignInPayload.Type;

/** A pending second-factor challenge returned instead of a session. */
export const SecondFactorChallengeView = Schema.Struct({
  token: Schema.String,
  expiresAt: Schema.Finite,
});
export type SecondFactorChallengeView = typeof SecondFactorChallengeView.Type;

/**
 * Successful authentication result. The session itself is conveyed via the
 * session cookie (`Set-Cookie`); `needsEmailVerification` lets a client branch
 * when verification is still required, and `secondFactor` is present when the
 * user must redeem a multi-factor challenge to obtain a session.
 */
export const AuthSuccess = Schema.Struct({
  user: UserView,
  needsEmailVerification: Schema.Boolean,
  secondFactor: Schema.optional(SecondFactorChallengeView),
});
export type AuthSuccess = typeof AuthSuccess.Type;

/**
 * Generic acknowledgement for operations that intentionally do not reveal
 * outcome details (e.g. anti-enumeration email flows).
 */
export const StatusResponse = Schema.Struct({
  status: Schema.Boolean,
});
export type StatusResponse = typeof StatusResponse.Type;

/** Request body for sending/resending an email verification. */
export const SendVerificationEmailPayload = Schema.Struct({
  email: IdentifierInput,
});
export type SendVerificationEmailPayload = typeof SendVerificationEmailPayload.Type;

/** Request body for verifying an email with a token. */
export const VerifyEmailPayload = Schema.Struct({
  token: TokenInput,
});
export type VerifyEmailPayload = typeof VerifyEmailPayload.Type;

/** Request body for requesting a password reset email. */
export const RequestPasswordResetPayload = Schema.Struct({
  email: IdentifierInput,
});
export type RequestPasswordResetPayload = typeof RequestPasswordResetPayload.Type;

/** Request body for completing a password reset. */
export const ResetPasswordPayload = Schema.Struct({
  token: TokenInput,
  newPassword: Schema.String,
});
export type ResetPasswordPayload = typeof ResetPasswordPayload.Type;

/** Request body for changing the authenticated user's password. */
export const ChangePasswordPayload = Schema.Struct({
  /**
   * The current password; required when the account has one. An account
   * without one omits it and must have signed in recently.
   */
  currentPassword: Schema.optional(Schema.String),
  newPassword: Schema.String,
  /**
   * Revoke the user's other sessions and every trusted device. Default `true`;
   * `false` keeps them.
   */
  revokeOtherSessions: Schema.optional(Schema.Boolean),
});
export type ChangePasswordPayload = typeof ChangePasswordPayload.Type;

/** Request body for updating the authenticated user's profile. */
export const UpdateUserPayload = Schema.Struct({
  name: Schema.optional(NameInput),
  image: Schema.optional(UrlInput),
});
export type UpdateUserPayload = typeof UpdateUserPayload.Type;

/** List of the authenticated user's active sessions. */
export const SessionListView = Schema.Array(SessionView);
export type SessionListView = typeof SessionListView.Type;

/** Request body for requesting a magic link email. */
export const MagicLinkSendPayload = Schema.Struct({
  email: IdentifierInput,
});
export type MagicLinkSendPayload = typeof MagicLinkSendPayload.Type;

/** Request body for redeeming a magic link token. */
export const MagicLinkVerifyPayload = Schema.Struct({
  token: TokenInput,
});
export type MagicLinkVerifyPayload = typeof MagicLinkVerifyPayload.Type;

/** Request body for requesting an email change (authenticated). */
export const ChangeEmailRequestPayload = Schema.Struct({
  newEmail: IdentifierInput,
  /** The current password; required when the account has one. */
  currentPassword: Schema.optional(Schema.String),
});
export type ChangeEmailRequestPayload = typeof ChangeEmailRequestPayload.Type;

/**
 * The longest encrypted wallet response a request may carry: 1 MiB, room for
 * a portrait. `Http.make`'s `maxBodySize` (64 KiB by default) bounds it first.
 *
 * @since 0.21.0
 * @category constants
 */
export const MAX_WALLET_RESPONSE_LENGTH = 1024 * 1024;

/**
 * What a wallet answered to a `digital-credential-requests`: its `state` (the
 * request's id) and the browser's `DigitalCredential`.
 *
 * @since 0.21.0
 * @category schemas
 */
export const WalletPresentation = {
  state: TokenInput,
  response: Schema.Struct({
    protocol: TokenInput,
    data: Schema.Struct({ response: boundedString(MAX_WALLET_RESPONSE_LENGTH) }),
  }),
};

/**
 * Request body for `POST /reauthentications`: a fresh proof of who the
 * signed-in user is. An email code is one `POST /otp-challenges` (channel
 * `email`, purpose `sign-in`) sent to the account's verified address.
 */
export const ReauthenticationPayload = Schema.Struct({
  proof: Schema.Union([
    Schema.Struct({ method: Schema.Literal("password"), password: Schema.String }),
    Schema.Struct({ method: Schema.Literal("totp"), code: TokenInput }),
    Schema.Struct({ method: Schema.Literal("email-otp"), code: TokenInput }),
    /** For a `digital-credential-requests` whose purpose is `reauthenticate`. */
    Schema.Struct({ method: Schema.Literal("digital-credential"), ...WalletPresentation }),
  ]),
});
export type ReauthenticationPayload = typeof ReauthenticationPayload.Type;

/**
 * The longest base64url WebAuthn field a request may carry: room for an
 * attestation object holding an ML-DSA-87 public key (2592 bytes) and the
 * rest of its authenticator data.
 *
 * @since 0.13.0
 * @category constants
 */
export const MAX_WEBAUTHN_FIELD_LENGTH = 16384;

/**
 * A request's base64url WebAuthn field.
 *
 * @since 0.13.0
 * @category schemas
 */
export const WebAuthnInput = boundedString(MAX_WEBAUTHN_FIELD_LENGTH);

/**
 * A `PublicKeyCredentialDescriptor`, its id base64url.
 *
 * @since 0.13.0
 * @category schemas
 */
export const PasskeyDescriptor = Schema.Struct({
  type: Schema.Literal("public-key"),
  id: Schema.String,
  transports: Schema.optional(Schema.Array(Schema.String)),
});
export type PasskeyDescriptor = typeof PasskeyDescriptor.Type;

/** The authenticator kinds a browser should offer first. */
const Hints = Schema.Array(Schema.Literals(["security-key", "client-device", "hybrid"]));

/** A WebAuthn requirement level: `residentKey` and `userVerification`. */
const Requirement = Schema.Literals(["required", "preferred", "discouraged"]);

/**
 * The options for `navigator.credentials.create()` (`publicKey`), each
 * binary field base64url: what `POST /passkey-registrations` answers.
 *
 * @since 0.13.0
 * @category schemas
 */
export const PasskeyCreationOptions = Schema.Struct({
  challenge: Schema.String,
  rp: Schema.Struct({ id: Schema.String, name: Schema.String }),
  user: Schema.Struct({ id: Schema.String, name: Schema.String, displayName: Schema.String }),
  pubKeyCredParams: Schema.Array(
    Schema.Struct({ type: Schema.Literal("public-key"), alg: Schema.Finite }),
  ),
  excludeCredentials: Schema.Array(PasskeyDescriptor),
  authenticatorSelection: Schema.Struct({
    residentKey: Schema.optionalKey(Requirement),
    requireResidentKey: Schema.optionalKey(Schema.Boolean),
    userVerification: Requirement,
  }),
  attestation: Schema.Literals(["none", "indirect", "direct", "enterprise"]),
  timeout: Schema.Finite,
  extensions: Schema.optionalKey(
    Schema.Struct({
      credentialProtectionPolicy: Schema.optionalKey(Schema.Literal("userVerificationRequired")),
      enforceCredentialProtectionPolicy: Schema.optionalKey(Schema.Boolean),
      prf: Schema.optionalKey(Schema.Record(Schema.String, Schema.Never)),
    }),
  ),
  hints: Schema.optionalKey(Hints),
});
export type PasskeyCreationOptions = typeof PasskeyCreationOptions.Type;

/**
 * The options for `navigator.credentials.get()` (`publicKey`), each binary
 * field base64url: what `POST /passkey-sign-ins` answers.
 *
 * @since 0.13.0
 * @category schemas
 */
export const PasskeyRequestOptions = Schema.Struct({
  challenge: Schema.String,
  rpId: Schema.String,
  userVerification: Requirement,
  timeout: Schema.Finite,
  allowCredentials: Schema.Array(PasskeyDescriptor),
  hints: Schema.optionalKey(Hints),
});
export type PasskeyRequestOptions = typeof PasskeyRequestOptions.Type;

/**
 * An identity provider to offer in the browser's FedCM prompt, one entry of
 * the `identity.providers` that `navigator.credentials.get()` takes.
 *
 * @since 0.21.0
 * @category schemas
 */
export const FedCmProviderView = Schema.Struct({
  /** Names the provider in the `fedcm` credential of `POST /sessions`. */
  id: Schema.String,
  configUrl: Schema.String,
  clientId: Schema.String,
  fields: Schema.optionalKey(Schema.Array(Schema.String)),
  params: Schema.optionalKey(Types.JsonObject),
  /** Where the provider's redirect sign-in starts, for a browser without FedCM. */
  redirectUrl: Schema.optionalKey(Schema.String),
});
export type FedCmProviderView = typeof FedCmProviderView.Type;

/**
 * The `/.well-known/webauthn` document (WebAuthn Level 3 §5.11): the other
 * origins that may use the relying party's passkeys.
 *
 * @since 0.20.0
 * @category schemas
 */
export const RelatedOriginsView = Schema.Struct({ origins: Schema.Array(Schema.String) });
export type RelatedOriginsView = typeof RelatedOriginsView.Type;

/**
 * A new credential, from `navigator.credentials.create()`: its id and its
 * response's `attestationObject` and `clientDataJSON`, base64url. `mediation`
 * is `"conditional"` for one created without a prompt, and `prfEnabled` the
 * client's `prf.enabled` extension result, never a PRF output.
 *
 * @since 0.13.0
 * @category schemas
 */
export const PasskeyAttestationInput = Schema.Struct({
  id: WebAuthnInput,
  attestationObject: WebAuthnInput,
  clientDataJSON: WebAuthnInput,
  mediation: Schema.optionalKey(Schema.Literal("conditional")),
  prfEnabled: Schema.optionalKey(Schema.Boolean),
});
export type PasskeyAttestationInput = typeof PasskeyAttestationInput.Type;

/**
 * How far a passkey's attestation was verified at registration: its
 * statement format and `trust` (`none`, `self`, `unanchored` or `anchored`).
 *
 * @since 0.13.0
 * @category schemas
 */
export const PasskeyAttestation = Schema.Struct({
  format: Schema.String,
  trust: Schema.Literals(["none", "self", "unanchored", "anchored"]),
});
export type PasskeyAttestation = typeof PasskeyAttestation.Type;

/**
 * A registered passkey as a client sees it: never its public key or counter.
 * `createdAt` is epoch milliseconds.
 *
 * @since 0.13.0
 * @category schemas
 */
export const PasskeyView = Schema.Struct({
  id: Schema.String,
  userId: Schema.String,
  name: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
  transports: Schema.optional(Schema.Array(Schema.String)),
  backupEligible: Schema.optional(Schema.Boolean),
  backupState: Schema.optional(Schema.Boolean),
  aaguid: Schema.optional(Schema.String),
  attestation: Schema.optional(PasskeyAttestation),
});
export type PasskeyView = typeof PasskeyView.Type;

/**
 * A wallet credential linked to an account as a client sees it.
 * `createdAt` is epoch milliseconds.
 *
 * @since 0.21.0
 * @category schemas
 */
export const DigitalCredentialLinkView = Schema.Struct({
  id: Schema.String,
  userId: Schema.String,
  /** The application's own name for the issuer. */
  issuerId: Schema.String,
  createdAt: Schema.Finite,
});
export type DigitalCredentialLinkView = typeof DigitalCredentialLinkView.Type;

/** Request body for confirming an email change by token. */
export const ChangeEmailConfirmPayload = Schema.Struct({
  token: TokenInput,
});
export type ChangeEmailConfirmPayload = typeof ChangeEmailConfirmPayload.Type;

/** Request body for confirming account deletion by token. */
export const DeleteUserConfirmPayload = Schema.Struct({
  token: TokenInput,
});
export type DeleteUserConfirmPayload = typeof DeleteUserConfirmPayload.Type;

/** The purposes an email OTP can be issued for. */
export const EmailOtpPurpose = Schema.Literals([
  "sign-in",
  "email-verification",
  "forget-password",
]);
export type EmailOtpPurpose = typeof EmailOtpPurpose.Type;

/** Request body for sending an email OTP. */
export const EmailOtpSendPayload = Schema.Struct({
  email: IdentifierInput,
  purpose: EmailOtpPurpose,
});
export type EmailOtpSendPayload = typeof EmailOtpSendPayload.Type;

/** The purposes a phone OTP can be issued for. */
export const PhoneOtpPurpose = Schema.Literals(["sign-in", "phone-verification"]);
export type PhoneOtpPurpose = typeof PhoneOtpPurpose.Type;

/** Request body for sending a phone (SMS) OTP. */
export const PhoneOtpSendPayload = Schema.Struct({
  phoneNumber: IdentifierInput,
  purpose: PhoneOtpPurpose,
});
export type PhoneOtpSendPayload = typeof PhoneOtpSendPayload.Type;

/** Request body for signing in with a phone OTP. */
export const PhoneOtpSignInPayload = Schema.Struct({
  phoneNumber: IdentifierInput,
  otp: TokenInput,
});
export type PhoneOtpSignInPayload = typeof PhoneOtpSignInPayload.Type;

/** List of a device's valid sessions (multi-session). */
export const MultiSessionListView = Schema.Array(SessionWithUserView);
export type MultiSessionListView = typeof MultiSessionListView.Type;

/** Request body for multi-session set-active / revoke. */
export const MultiSessionActionPayload = Schema.Struct({
  sessionId: TokenInput,
});
export type MultiSessionActionPayload = typeof MultiSessionActionPayload.Type;

/**
 * The device authorization request (RFC 8628 §3.1), as JSON or
 * `application/x-www-form-urlencoded`. Every member is optional here so a
 * missing one is answered with the RFC's `invalid_request`, not a schema error.
 */
export const DeviceCodePayload = Schema.Struct({
  client_id: Schema.optional(TokenInput),
  /** Space-delimited scopes (RFC 6749 §3.3). */
  scope: Schema.optional(TokenInput),
});
export type DeviceCodePayload = typeof DeviceCodePayload.Type;

/** The device authorization response (RFC 8628 §3.2). */
export const DeviceCodeView = Schema.Struct({
  device_code: Schema.String,
  user_code: Schema.String,
  verification_uri: Schema.String,
  verification_uri_complete: Schema.String,
  /** Seconds. */
  expires_in: Schema.Finite,
  /** Seconds between polls. */
  interval: Schema.Finite,
});
export type DeviceCodeView = typeof DeviceCodeView.Type;

/**
 * The device access token request (RFC 8628 §3.4), as JSON or
 * `application/x-www-form-urlencoded`: `grant_type` is
 * `urn:ietf:params:oauth:grant-type:device_code`. Every member is optional
 * here so a missing one is answered with `invalid_request`.
 */
export const DeviceTokenPayload = Schema.Struct({
  grant_type: Schema.optional(TokenInput),
  device_code: Schema.optional(TokenInput),
  client_id: Schema.optional(TokenInput),
});
export type DeviceTokenPayload = typeof DeviceTokenPayload.Type;

/**
 * The device grant's token response (RFC 6749 §5.1). `access_token` is the
 * session token, presented as `Authorization: Bearer`, or as
 * `Authorization: DPoP` with a proof when the grant bound it to a key
 * (`token_type: "DPoP"`, RFC 9449 §5); `expires_in` is the
 * session's remaining lifetime in seconds, and `scope` the granted scopes.
 */
export const DeviceTokenView = Schema.Struct({
  access_token: Schema.String,
  token_type: Schema.Literals(["Bearer", "DPoP"]),
  expires_in: Schema.Finite,
  scope: Schema.String,
});
export type DeviceTokenView = typeof DeviceTokenView.Type;

/** Request body for looking up, approving or denying a device user code. */
export const DeviceUserCodePayload = Schema.Struct({
  userCode: TokenInput,
});
export type DeviceUserCodePayload = typeof DeviceUserCodePayload.Type;

/**
 * A device authorization request as the verification page shows it: the
 * registered client, its display name, the scopes it asks for and the status.
 * `id` is the device code's digest; `expiresAt` is epoch-ms.
 */
export const DeviceAuthorizationView = Schema.Struct({
  id: Schema.String,
  clientId: Schema.String,
  clientName: Schema.String,
  scopes: Schema.Array(Schema.String),
  status: Schema.Literals(["pending", "approved", "denied"]),
  expiresAt: Schema.Finite,
});
export type DeviceAuthorizationView = typeof DeviceAuthorizationView.Type;

/** Request body for signing in with a username + password. */
export const UsernameSignInPayload = Schema.Struct({
  username: IdentifierInput,
  password: Schema.String,
  /** Optional captcha token consumed by the `CaptchaPlugin`. */
  captchaToken: Schema.optional(TokenInput),
  /**
   * When `false`, the response sets a browser-session cookie. See
   * `SignInPayload.rememberMe` for details.
   */
  rememberMe: Schema.optional(Schema.Boolean),
});
export type UsernameSignInPayload = typeof UsernameSignInPayload.Type;

/** Request body for signing in with an email OTP. */
export const EmailOtpSignInPayload = Schema.Struct({
  email: IdentifierInput,
  otp: TokenInput,
});
export type EmailOtpSignInPayload = typeof EmailOtpSignInPayload.Type;

/**
 * Request body for multi-factor operations that re-verify the user's password
 * (enable, disable, regenerate backup codes).
 */
export const MultiFactorPasswordPayload = Schema.Struct({
  password: Schema.String,
});
export type MultiFactorPasswordPayload = typeof MultiFactorPasswordPayload.Type;

/** Request body for confirming multi-factor enrollment with a TOTP code. */
export const MultiFactorConfirmPayload = Schema.Struct({
  code: TokenInput,
});
export type MultiFactorConfirmPayload = typeof MultiFactorConfirmPayload.Type;

/**
 * Request body for redeeming a pending second-factor challenge: the challenge
 * `token` (from sign-in's `secondFactor`) plus a TOTP or backup `code`.
 */
export const MultiFactorVerifyPayload = Schema.Struct({
  token: TokenInput,
  code: TokenInput,
});
export type MultiFactorVerifyPayload = typeof MultiFactorVerifyPayload.Type;

/**
 * Result of enabling multi-factor. The secret and backup codes are returned in
 * plaintext exactly once - show them to the user, then discard.
 */
export const MultiFactorEnableView = Schema.Struct({
  secret: Schema.String,
  totpUri: Schema.String,
  backupCodes: Schema.Array(Schema.String),
});
export type MultiFactorEnableView = typeof MultiFactorEnableView.Type;

/** Freshly regenerated plaintext backup codes (shown once). */
export const BackupCodesView = Schema.Struct({
  backupCodes: Schema.Array(Schema.String),
});
export type BackupCodesView = typeof BackupCodesView.Type;

// -----------------------------------------------------------------------------
// Enterprise SSO
// -----------------------------------------------------------------------------

/**
 * Public view of an **OIDC** SSO connection.
 *
 * The client secret is never echoed back, and neither is the registrar's user
 * id — both are stored on the connection but neither is part of its public
 * description.
 */
export const OidcSsoProviderView = Schema.Struct({
  id: Schema.String,
  issuer: Schema.String,
  domain: Schema.String,
  protocol: Schema.Literal("oidc"),
  clientId: Schema.String,
  redirectUri: Schema.String,
  authorizationEndpoint: Schema.String,
  tokenEndpoint: Schema.String,
  userInfoEndpoint: Schema.optional(Schema.String),
  jwksEndpoint: Schema.optional(Schema.String),
  scopes: Schema.Array(Schema.String),
  organizationId: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
});
export type OidcSsoProviderView = typeof OidcSsoProviderView.Type;

/**
 * A note on one of a SAML connection's pinned certificates
 * (`Sso.samlCertificateWarnings`): `index` is its position in
 * `idpCertificates`.
 */
export const SamlCertificateWarningView = Schema.Struct({
  index: Schema.Int,
  code: Schema.Literals(["expired", "expires-soon", "no-digital-signature"]),
  message: Schema.String,
});
export type SamlCertificateWarningView = typeof SamlCertificateWarningView.Type;

/**
 * Public view of a **SAML 2.0** SSO connection.
 *
 * `idpCertificates` is echoed deliberately: they are public certificates, and
 * an administrator rotating them needs to see what this connection currently
 * pins. As with the OIDC arm the registrar's user id is omitted.
 */
export const SamlSsoProviderView = Schema.Struct({
  id: Schema.String,
  domain: Schema.String,
  protocol: Schema.Literal("saml"),
  entityId: Schema.String,
  ssoUrl: Schema.String,
  idpCertificates: Schema.Array(Schema.String),
  /** What the pinned certificates warn of when the connection was answered; empty when nothing. */
  certificateWarnings: Schema.optional(Schema.Array(SamlCertificateWarningView)),
  spEntityId: Schema.String,
  acsUrl: Schema.String,
  sloUrl: Schema.optional(Schema.String),
  spSloUrl: Schema.optional(Schema.String),
  signatureAlgorithms: Schema.optional(Schema.Array(Schema.String)),
  wantAssertionsSigned: Schema.optional(Schema.Boolean),
  wantAuthnResponseSigned: Schema.optional(Schema.Boolean),
  forceAuthn: Schema.optional(Schema.Boolean),
  organizationId: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
});
export type SamlSsoProviderView = typeof SamlSsoProviderView.Type;

/**
 * Public view of an SSO connection of either protocol, discriminated on
 * `protocol` exactly as the core `SsoProvider` union is.
 */
export const SsoProviderView = Schema.Union([OidcSsoProviderView, SamlSsoProviderView]);
export type SsoProviderView = typeof SsoProviderView.Type;

/**
 * The attributes of a `POST /sso-providers` registering an **OIDC**
 * connection (admin-gated). The organization is not one of them: the document
 * names it as the `organization` relationship.
 */
export const SsoRegisterOidcAttributes = Schema.Struct({
  /** Optional for backwards compatibility: OIDC is the default protocol. */
  protocol: Schema.optional(Schema.Literal("oidc")),
  issuer: UrlInput,
  domain: IdentifierInput,
  clientId: TokenInput,
  clientSecret: TokenInput,
  redirectUri: UrlInput,
  discover: Schema.optional(Schema.Boolean),
  authorizationEndpoint: Schema.optional(UrlInput),
  tokenEndpoint: Schema.optional(UrlInput),
  userInfoEndpoint: Schema.optional(UrlInput),
  jwksEndpoint: Schema.optional(UrlInput),
  scopes: Schema.optional(Schema.Array(Schema.String)),
  usePKCE: Schema.optional(Schema.Boolean),
  /** `false` accepts a profile without `email_verified`; an explicit `false` is always refused. */
  requireEmailVerified: Schema.optional(Schema.Boolean),
});
export type SsoRegisterOidcAttributes = typeof SsoRegisterOidcAttributes.Type;

/** The attributes of a `POST /sso-providers` registering a **SAML 2.0** connection (admin-gated). */
export const SsoRegisterSamlAttributes = Schema.Struct({
  protocol: Schema.Literal("saml"),
  domain: IdentifierInput,
  entityId: UrlInput,
  ssoUrl: UrlInput,
  idpCertificates: Schema.Array(Schema.String),
  spEntityId: UrlInput,
  acsUrl: UrlInput,
  /** The IdP's HTTP-Redirect single logout endpoint; given with `spSloUrl`. */
  sloUrl: Schema.optional(UrlInput),
  /** This server's single logout endpoint, `<prefix>/sso/saml/slo/<connection id>`. */
  spSloUrl: Schema.optional(UrlInput),
  signatureAlgorithms: Schema.optional(Schema.Array(Schema.Literals(["sha1", "sha256", "sha512"]))),
  wantAssertionsSigned: Schema.optional(Schema.Boolean),
  wantAuthnResponseSigned: Schema.optional(Schema.Boolean),
  forceAuthn: Schema.optional(Schema.Boolean),
});
export type SsoRegisterSamlAttributes = typeof SsoRegisterSamlAttributes.Type;

/**
 * Request body for registering an **OIDC** SSO connection, as the typed client
 * takes it: the attributes plus the optional `organizationId`, which the
 * client sends as the `organization` relationship.
 */
export const SsoRegisterOidcPayload = Schema.Struct({
  ...SsoRegisterOidcAttributes.fields,
  organizationId: Schema.optional(TokenInput),
});
export type SsoRegisterOidcPayload = typeof SsoRegisterOidcPayload.Type;

/** Request body for registering a **SAML 2.0** SSO connection, as the typed client takes it. */
export const SsoRegisterSamlPayload = Schema.Struct({
  ...SsoRegisterSamlAttributes.fields,
  organizationId: Schema.optional(TokenInput),
});
export type SsoRegisterSamlPayload = typeof SsoRegisterSamlPayload.Type;

/**
 * Request body for registering an SSO connection, discriminated on `protocol`.
 * A body without `protocol` is an OIDC registration, which is what every
 * pre-SAML client sends.
 */
export const SsoRegisterPayload = Schema.Union([SsoRegisterOidcPayload, SsoRegisterSamlPayload]);
export type SsoRegisterPayload = typeof SsoRegisterPayload.Type;

/** The attributes of `POST /sso-providers`, discriminated on `protocol` like the payload. */
export const SsoRegisterAttributes = Schema.Union([
  SsoRegisterOidcAttributes,
  SsoRegisterSamlAttributes,
]);
export type SsoRegisterAttributes = typeof SsoRegisterAttributes.Type;

/**
 * The attributes of a `PATCH /sso-providers/:id` (admin-gated): the
 * credentials to replace. `clientSecret` is an OIDC connection's,
 * `idpCertificates` a SAML connection's whole new pinned set (never empty),
 * `sloUrl` and `spSloUrl` its single logout endpoints, given together; the
 * other protocol's field is refused.
 */
export const SsoUpdateAttributes = Schema.Struct({
  clientSecret: Schema.optional(TokenInput),
  idpCertificates: Schema.optional(Schema.Array(Schema.String)),
  sloUrl: Schema.optional(UrlInput),
  spSloUrl: Schema.optional(UrlInput),
});
export type SsoUpdateAttributes = typeof SsoUpdateAttributes.Type;

/** Request body for starting an SSO sign-in (any one of the fields). */
export const SsoSignInPayload = Schema.Struct({
  email: Schema.optional(IdentifierInput),
  domain: Schema.optional(IdentifierInput),
  providerId: Schema.optional(TokenInput),
});
export type SsoSignInPayload = typeof SsoSignInPayload.Type;

/** The IdP authorization URL to redirect the user to, with its CSRF state. */
export const SsoUrlView = Schema.Struct({
  url: Schema.String,
  state: Schema.String,
});
export type SsoUrlView = typeof SsoUrlView.Type;

/**
 * Request body for completing an SSO callback. `iss` is the callback's own
 * parameter (RFC 9207), and `providerId` the connection whose redirect URI it
 * arrived on: either refuses a code another connection's IdP issued.
 */
export const SsoCallbackPayload = Schema.Struct({
  state: TokenInput,
  code: TokenInput,
  iss: Schema.optional(UrlInput),
  providerId: Schema.optional(TokenInput),
});
export type SsoCallbackPayload = typeof SsoCallbackPayload.Type;

/**
 * The SAML assertion consumer service (ACS) POST, exactly as the IdP sends it:
 * an `application/x-www-form-urlencoded` body carrying the base64 `SAMLResponse`
 * and, for an SP-initiated flow, the `RelayState` this server minted.
 *
 * Field names are the wire names from the SAML binding, capitals and all.
 */
export const SamlAcsPayload = Schema.Struct({
  SAMLResponse: Schema.String,
  RelayState: Schema.optional(TokenInput),
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type SamlAcsPayload = typeof SamlAcsPayload.Type;

/**
 * A SAML single logout message, by the HTTP-Redirect binding (a query) or the
 * HTTP-POST one (a form): the IdP's `SAMLRequest`, or the `SAMLResponse` that
 * answers a logout this server started. `SigAlg` and `Signature` sign the
 * HTTP-Redirect binding's raw query, which the endpoint reads itself.
 *
 * @since 0.20.0
 */
export const SamlSloParameters = {
  SAMLRequest: Schema.optional(Schema.String),
  SAMLResponse: Schema.optional(Schema.String),
  RelayState: Schema.optional(TokenInput),
} as const;

/**
 * The body of an OpenID Connect Back-Channel Logout 1.0 request.
 *
 * @since 0.20.0
 */
export const OidcBackchannelLogoutPayload = Schema.Struct({
  logout_token: Schema.String,
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type OidcBackchannelLogoutPayload = typeof OidcBackchannelLogoutPayload.Type;

/**
 * What the browser posts to the FedCM ID assertion endpoint. The booleans are
 * `"true"` and `"false"`, `fields` and `disclosure_shown_for` are
 * comma-separated, and `params` is the client's own JSON, its `nonce` in it.
 *
 * @since 0.21.0
 */
export const FedCmAssertionPayload = Schema.Struct({
  client_id: UrlInput,
  account_id: IdentifierInput,
  nonce: Schema.optionalKey(TokenInput),
  params: Schema.optionalKey(TokenInput),
  fields: Schema.optionalKey(NameInput),
  disclosure_shown_for: Schema.optionalKey(NameInput),
  disclosure_text_shown: Schema.optionalKey(NameInput),
  is_auto_selected: Schema.optionalKey(NameInput),
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type FedCmAssertionPayload = typeof FedCmAssertionPayload.Type;

/**
 * What the browser posts to the FedCM disconnect endpoint.
 *
 * @since 0.21.0
 */
export const FedCmDisconnectPayload = Schema.Struct({
  client_id: UrlInput,
  account_hint: IdentifierInput,
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type FedCmDisconnectPayload = typeof FedCmDisconnectPayload.Type;

/**
 * SP metadata is XML, not JSON: an `EntityDescriptor` document served as
 * `application/samlmetadata+xml` so an IdP's "import metadata by URL" flow
 * accepts it.
 */
export const SamlMetadataView = Schema.String.pipe(
  HttpApiSchema.asText({ contentType: "application/samlmetadata+xml" }),
);
export type SamlMetadataView = typeof SamlMetadataView.Type;

// -----------------------------------------------------------------------------
// Organization
// -----------------------------------------------------------------------------

/** Public view of an organization. */
export const OrganizationView = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  slug: Schema.String,
  logo: Schema.optional(Schema.String),
  metadata: Attributes,
  /** Role given to members added without an explicit one. */
  defaultRole: Schema.String,
  /** Whether a matching verified domain provisions membership on SSO sign-in. */
  jitProvisioning: Schema.Boolean,
  createdAt: Schema.Finite,
});
export type OrganizationView = typeof OrganizationView.Type;

/** Public view of an organization membership. */
export const MemberView = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  userId: Schema.String,
  role: Schema.String,
  /** `"inactive"` members keep their row but fail every permission check. */
  status: Schema.Literals(["active", "inactive"]),
  /** The role restored on reactivation; only present while inactive. */
  previousRole: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
});
export type MemberView = typeof MemberView.Type;

/** Public view of an invitation. */
export const InvitationView = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  email: Schema.String,
  role: Schema.String,
  status: Schema.Literals(["pending", "accepted", "rejected", "canceled"]),
  inviterId: Schema.String,
  expiresAt: Schema.Finite,
  createdAt: Schema.Finite,
});
export type InvitationView = typeof InvitationView.Type;

/** An organization together with its members. */
export const FullOrganizationView = Schema.Struct({
  organization: OrganizationView,
  members: Schema.Array(MemberView),
});
export type FullOrganizationView = typeof FullOrganizationView.Type;

/** Wire schema for a list of organizations. */
export const OrganizationListView = Schema.Array(OrganizationView);
export type OrganizationListView = typeof OrganizationListView.Type;

/** Wire schema for a list of invitations. */
export const InvitationListView = Schema.Array(InvitationView);
export type InvitationListView = typeof InvitationListView.Type;

/** Request body for creating an organization. */
export const CreateOrganizationPayload = Schema.Struct({
  name: NameInput,
  slug: NameInput,
  logo: Schema.optional(UrlInput),
  metadata: Schema.optional(AttributesInput),
});
export type CreateOrganizationPayload = typeof CreateOrganizationPayload.Type;

/** Request body for updating an organization. */
export const UpdateOrganizationPayload = Schema.Struct({
  name: Schema.optional(NameInput),
  slug: Schema.optional(NameInput),
  logo: Schema.optional(UrlInput),
  metadata: Schema.optional(AttributesInput),
  jitProvisioning: Schema.optional(Schema.Boolean),
});
export type UpdateOrganizationPayload = typeof UpdateOrganizationPayload.Type;

/** Request body for setting the organization's default role (owner-only). */
export const SetDefaultRolePayload = Schema.Struct({
  role: NameInput,
});
export type SetDefaultRolePayload = typeof SetDefaultRolePayload.Type;

/** Request body for inviting a member. */
export const InviteMemberPayload = Schema.Struct({
  email: IdentifierInput,
  role: NameInput,
});
export type InviteMemberPayload = typeof InviteMemberPayload.Type;

/** Request body for adding a member directly (role defaults to the org's). */
export const AddMemberPayload = Schema.Struct({
  userId: TokenInput,
  role: Schema.optional(NameInput),
});
export type AddMemberPayload = typeof AddMemberPayload.Type;

/** The new role for a membership (`PATCH /organization-members/:id`). */
export const UpdateMemberRolePayload = Schema.Struct({
  role: NameInput,
});
export type UpdateMemberRolePayload = typeof UpdateMemberRolePayload.Type;

/** Public view of a team. */
export const TeamView = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  name: Schema.String,
  createdAt: Schema.Finite,
  updatedAt: Schema.Finite,
});
export type TeamView = typeof TeamView.Type;

/** Public view of a team membership; `id` addresses it (`DELETE /team-members/:id`). */
export const TeamMemberView = Schema.Struct({
  id: Schema.String,
  teamId: Schema.String,
  userId: Schema.String,
  createdAt: Schema.Finite,
});
export type TeamMemberView = typeof TeamMemberView.Type;

/** Wire schema for a list of teams. */
export const TeamListView = Schema.Array(TeamView);
export type TeamListView = typeof TeamListView.Type;

/** Wire schema for a list of team members. */
export const TeamMemberListView = Schema.Array(TeamMemberView);
export type TeamMemberListView = typeof TeamMemberListView.Type;

/** Request body for creating a team. */
export const CreateTeamPayload = Schema.Struct({
  name: NameInput,
});
export type CreateTeamPayload = typeof CreateTeamPayload.Type;

/** Request body for updating a team. */
export const UpdateTeamPayload = Schema.Struct({
  name: Schema.optional(NameInput),
});
export type UpdateTeamPayload = typeof UpdateTeamPayload.Type;

/** Request body for adding a user to a team. */
export const AddTeamMemberPayload = Schema.Struct({
  userId: TokenInput,
});
export type AddTeamMemberPayload = typeof AddTeamMemberPayload.Type;

/** Public view of a custom organization role; `id` addresses it (`/organization-roles/:id`). */
export const OrgRoleView = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  role: Schema.String,
  permissions: Schema.Array(Schema.String),
  createdAt: Schema.Finite,
  updatedAt: Schema.Finite,
});
export type OrgRoleView = typeof OrgRoleView.Type;

/** Wire schema for a list of an organization's custom roles. */
export const OrgRoleListView = Schema.Array(OrgRoleView);
export type OrgRoleListView = typeof OrgRoleListView.Type;

/** The permissions of a custom organization role (`PATCH /organization-roles/:id`). */
export const UpsertOrgRolePayload = Schema.Struct({
  permissions: Schema.Array(Schema.String),
});
export type UpsertOrgRolePayload = typeof UpsertOrgRolePayload.Type;

/** A new custom organization role: its name and permissions (`POST /organizations/:id/roles`). */
export const CreateOrgRolePayload = Schema.Struct({
  role: NameInput,
  permissions: Schema.Array(Schema.String),
});
export type CreateOrgRolePayload = typeof CreateOrgRolePayload.Type;

/**
 * Public view of an organization's domain claim. `verificationToken` is the
 * value to publish as a DNS TXT record; it is only present for `dns` claims,
 * and only the organization's own admins ever see it.
 */
export const OrganizationDomainView = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  domain: Schema.String,
  verificationState: Schema.Literals(["pending", "verified", "failed"]),
  verificationStrategy: Schema.Literals(["dns", "manual"]),
  verificationToken: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
  verifiedAt: Schema.optional(Schema.Finite),
  /**
   * Who attested a `manual` claim (the platform admin's user id). Only the
   * platform-admin endpoints answer it; a tenant's read never carries it.
   */
  attestedBy: Schema.optional(Schema.String),
});
export type OrganizationDomainView = typeof OrganizationDomainView.Type;

/** Wire schema for a list of an organization's claimed domains. */
export const OrganizationDomainListView = Schema.Array(OrganizationDomainView);
export type OrganizationDomainListView = typeof OrganizationDomainListView.Type;

/**
 * Request body for claiming a domain. An organization proves a claim through
 * DNS only: `verificationStrategy` may be omitted or `"dns"`, and `"manual"`
 * is refused (`400`), since manual attestation is the operator's.
 */
export const AddOrganizationDomainPayload = Schema.Struct({
  domain: IdentifierInput,
  verificationStrategy: Schema.optional(Schema.Literal("dns")),
});
export type AddOrganizationDomainPayload = typeof AddOrganizationDomainPayload.Type;

/**
 * The operator's attestation that `organizationId` controls `domain`
 * (`POST /admin/organization-domains`, admin-gated).
 */
export const AdminAttestDomainPayload = Schema.Struct({
  organizationId: TokenInput,
  domain: IdentifierInput,
});
export type AdminAttestDomainPayload = typeof AdminAttestDomainPayload.Type;

/** Request body for setting the session's active organization (null clears it). */
export const SetActiveOrganizationPayload = Schema.Struct({
  organizationId: Schema.NullOr(TokenInput),
});
export type SetActiveOrganizationPayload = typeof SetActiveOrganizationPayload.Type;

// -----------------------------------------------------------------------------
// Admin
// -----------------------------------------------------------------------------

/** Paginated user listing (admin). */
export const AdminUserListView = Schema.Struct({
  users: Schema.Array(UserView),
  total: Schema.Finite,
});
export type AdminUserListView = typeof AdminUserListView.Type;

/** Request body for listing users (admin). */
export const AdminListUsersPayload = Schema.Struct({
  limit: Schema.optional(Schema.Finite),
  offset: Schema.optional(Schema.Finite),
  searchEmail: Schema.optional(IdentifierInput),
});
export type AdminListUsersPayload = typeof AdminListUsersPayload.Type;

/** Request body for setting a user's role (admin). */
export const AdminSetRolePayload = Schema.Struct({
  userId: TokenInput,
  role: NameInput,
});
export type AdminSetRolePayload = typeof AdminSetRolePayload.Type;

/** Request body for banning a user (admin). */
export const AdminBanUserPayload = Schema.Struct({
  userId: TokenInput,
  reason: Schema.optional(TokenInput),
  expiresIn: Schema.optional(Schema.Finite),
});
export type AdminBanUserPayload = typeof AdminBanUserPayload.Type;

/** Request body identifying a target user (admin). */
export const AdminUserActionPayload = Schema.Struct({
  userId: TokenInput,
});
export type AdminUserActionPayload = typeof AdminUserActionPayload.Type;

// -----------------------------------------------------------------------------
// API keys
// -----------------------------------------------------------------------------

/** Per-key rate-limit configuration. */
export const ApiKeyRateLimit = Schema.Struct({
  maxRequests: Schema.Finite,
  windowMs: Schema.Finite,
});
export type ApiKeyRateLimit = typeof ApiKeyRateLimit.Type;

/** Public view of an API key (never includes the plaintext or hash). */
export const ApiKeyView = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.String),
  prefix: Schema.optional(Schema.String),
  start: Schema.String,
  userId: Schema.String,
  enabled: Schema.Boolean,
  expiresAt: Schema.optional(Schema.Finite),
  lastUsedAt: Schema.optional(Schema.Finite),
  permissions: Schema.optional(Schema.Record(Schema.String, Schema.Array(Schema.String))),
  metadata: Attributes,
  remaining: Schema.optional(Schema.Finite),
  rateLimit: Schema.optional(ApiKeyRateLimit),
  createdAt: Schema.Finite,
  updatedAt: Schema.Finite,
});
export type ApiKeyView = typeof ApiKeyView.Type;

/** Result of creating an API key: the plaintext key (shown once) + its record. */
export const ApiKeyCreatedView = Schema.Struct({
  key: Schema.String,
  apiKey: ApiKeyView,
});
export type ApiKeyCreatedView = typeof ApiKeyCreatedView.Type;

/** Wire schema for a list of API keys (without secrets). */
export const ApiKeyListView = Schema.Array(ApiKeyView);
export type ApiKeyListView = typeof ApiKeyListView.Type;

/** Request body for creating an API key. */
export const ApiKeyCreatePayload = Schema.Struct({
  name: Schema.optional(NameInput),
  prefix: Schema.optional(NameInput),
  expiresIn: Schema.optional(Schema.Finite),
  permissions: Schema.optional(PermissionsInput),
  metadata: Schema.optional(AttributesInput),
  remaining: Schema.optional(Schema.Finite),
  rateLimit: Schema.optional(ApiKeyRateLimit),
});
export type ApiKeyCreatePayload = typeof ApiKeyCreatePayload.Type;

/** Request body for updating an API key. */
export const ApiKeyUpdatePayload = Schema.Struct({
  name: Schema.optional(NameInput),
  enabled: Schema.optional(Schema.Boolean),
  expiresAt: Schema.optional(InstantInput),
  permissions: Schema.optional(PermissionsInput),
  metadata: Schema.optional(AttributesInput),
  remaining: Schema.optional(Schema.Finite),
  rateLimit: Schema.optional(ApiKeyRateLimit),
});
export type ApiKeyUpdatePayload = typeof ApiKeyUpdatePayload.Type;

// -----------------------------------------------------------------------------
// Google One Tap
// -----------------------------------------------------------------------------

/** Response body for the nonce-generation endpoint. */
export const GoogleOneTapNonceView = Schema.Struct({
  /** The server-side nonce. Pass this to Google's One Tap library (`data-nonce`). */
  nonce: Schema.String,
});
export type GoogleOneTapNonceView = typeof GoogleOneTapNonceView.Type;

/** Request body for a Google One Tap sign-in. */
export const GoogleOneTapPayload = Schema.Struct({
  /** The One Tap `credential` (a Google-signed id_token). */
  credential: TokenInput,
  /**
   * The **unhashed** nonce returned by `POST /google-one-tap-nonces`.
   * Must match the nonce claim embedded by Google in the id_token.
   */
  nonce: TokenInput,
});
export type GoogleOneTapPayload = typeof GoogleOneTapPayload.Type;

// -----------------------------------------------------------------------------
// OIDC provider (this server acting as an OpenID Connect IdP)
// -----------------------------------------------------------------------------

/** Public view of a registered OIDC client (never exposes the secret hash). */
export const OidcClientView = Schema.Struct({
  clientId: Schema.String,
  name: Schema.String,
  redirectUris: Schema.Array(Schema.String),
  postLogoutRedirectUris: Schema.optional(Schema.Array(Schema.String)),
  grantTypes: Schema.optional(Schema.Array(Schema.String)),
  responseTypes: Schema.optional(Schema.Array(Schema.String)),
  scope: Schema.optional(Schema.String),
  backchannelLogoutUri: Schema.optional(Schema.NullOr(Schema.String)),
  frontchannelLogoutUri: Schema.optional(Schema.NullOr(Schema.String)),
  frontchannelLogoutSessionRequired: Schema.optional(Schema.Boolean),
  type: Schema.Literals(["web", "native"]),
  skipConsent: Schema.Boolean,
  disabled: Schema.Boolean,
  metadata: Attributes,
  createdAt: Schema.Finite,
  updatedAt: Schema.Finite,
});
export type OidcClientView = typeof OidcClientView.Type;

/** Result of registering a client: the plaintext secret is shown exactly once. */
export const OidcClientCreatedView = Schema.Struct({
  client: OidcClientView,
  clientSecret: Schema.optional(Schema.String),
});
export type OidcClientCreatedView = typeof OidcClientCreatedView.Type;

/** Wire schema for a list of OIDC clients (without secrets). */
export const OidcClientListView = Schema.Array(OidcClientView);
export type OidcClientListView = typeof OidcClientListView.Type;

/** Request body for registering an OIDC client (admin-gated). */
export const OidcRegisterClientPayload = Schema.Struct({
  name: NameInput,
  redirectUris: RedirectUrisInput,
  postLogoutRedirectUris: Schema.optional(RedirectUrisInput),
  backchannelLogoutUri: Schema.optional(Schema.NullOr(UrlInput)),
  frontchannelLogoutUri: Schema.optional(Schema.NullOr(UrlInput)),
  frontchannelLogoutSessionRequired: Schema.optional(Schema.Boolean),
  grantTypes: Schema.optional(Schema.Array(Schema.Literals(OIDC_GRANT_TYPES))),
  responseTypes: Schema.optional(Schema.Array(Schema.Literals(OIDC_RESPONSE_TYPES))),
  scope: Schema.optional(TokenInput),
  type: Schema.optional(Schema.Literals(["web", "native"])),
  skipConsent: Schema.optional(Schema.Boolean),
  metadata: Schema.optional(AttributesInput),
});
export type OidcRegisterClientPayload = typeof OidcRegisterClientPayload.Type;

/** Request body for updating an OIDC client (admin-gated). */
export const OidcClientUpdatePayload = Schema.Struct({
  name: Schema.optional(NameInput),
  redirectUris: Schema.optional(RedirectUrisInput),
  postLogoutRedirectUris: Schema.optional(RedirectUrisInput),
  /** `null` removes it. */
  backchannelLogoutUri: Schema.optional(Schema.NullOr(UrlInput)),
  frontchannelLogoutUri: Schema.optional(Schema.NullOr(UrlInput)),
  frontchannelLogoutSessionRequired: Schema.optional(Schema.Boolean),
  grantTypes: Schema.optional(Schema.Array(Schema.Literals(OIDC_GRANT_TYPES))),
  responseTypes: Schema.optional(Schema.Array(Schema.Literals(OIDC_RESPONSE_TYPES))),
  scope: Schema.optional(TokenInput),
  skipConsent: Schema.optional(Schema.Boolean),
  disabled: Schema.optional(Schema.Boolean),
  metadata: Schema.optional(AttributesInput),
});
export type OidcClientUpdatePayload = typeof OidcClientUpdatePayload.Type;

/** Request body for resolving a pending consent request. */
export const OidcConsentPayload = Schema.Struct({
  consentCode: TokenInput,
  accept: Schema.Boolean,
});
export type OidcConsentPayload = typeof OidcConsentPayload.Type;

/**
 * Where to send the user after a consent decision: to `redirectTo`, or, when
 * the client asked for `response_mode=form_post`, by posting `formPost.fields`
 * as a form to `formPost.action`.
 */
export const OidcRedirectView = Schema.Struct({
  redirectTo: Schema.String,
  formPost: Schema.optional(
    Schema.Struct({ action: Schema.String, fields: Schema.Record(Schema.String, Schema.String) }),
  ),
});
export type OidcRedirectView = typeof OidcRedirectView.Type;

/**
 * The OIDC authorization request, as the query of a `GET` or the form of a
 * `POST` to `/oauth2/authorize`. `request` and `request_uri` are read only to
 * refuse them (OIDC Core §6), unless `request_uri` names a pushed request (RFC
 * 9126 §4).
 */
export const OidcAuthorizeParameters = {
  response_type: Schema.optional(Schema.String),
  response_mode: Schema.optional(Schema.String),
  client_id: Schema.optional(Schema.String),
  redirect_uri: Schema.optional(Schema.String),
  scope: Schema.optional(Schema.String),
  state: Schema.optional(Schema.String),
  code_challenge: Schema.optional(Schema.String),
  code_challenge_method: Schema.optional(Schema.String),
  nonce: Schema.optional(Schema.String),
  prompt: Schema.optional(Schema.String),
  max_age: Schema.optional(Schema.String),
  id_token_hint: Schema.optional(Schema.String),
  claims: Schema.optional(Schema.String),
  login_hint: Schema.optional(Schema.String),
  acr_values: Schema.optional(Schema.String),
  ui_locales: Schema.optional(Schema.String),
  // Set by the provider itself on the URL that resumes a request after sign-in.
  interaction: Schema.optional(Schema.String),
  // RFC 8707: one protected resource per request.
  resource: Schema.optional(Schema.String),
  // RFC 9449 §10: the DPoP key the code is bound to.
  dpop_jkt: Schema.optional(Schema.String),
  request: Schema.optional(Schema.String),
  request_uri: Schema.optional(Schema.String),
};

/**
 * RFC 9126 §2.1 pushed authorization request, form-encoded (or JSON): the
 * authorization parameters with the token endpoint's client authentication.
 */
export const OidcPushedPayload = Schema.Struct({
  ...OidcAuthorizeParameters,
  client_id: Schema.optional(TokenInput),
  client_secret: Schema.optional(TokenInput),
  client_assertion_type: Schema.optional(TokenInput),
  client_assertion: Schema.optional(TokenInput),
});
export type OidcPushedPayload = typeof OidcPushedPayload.Type;

/** RFC 9126 §2.2 answer to a pushed authorization request. */
export const OidcPushedView = Schema.Struct({
  request_uri: Schema.String,
  expires_in: Schema.Finite,
});
export type OidcPushedView = typeof OidcPushedView.Type;

/**
 * The end-session request (OIDC RP-Initiated Logout §2), as the query of a
 * `GET` or the form of a `POST` to `/oauth2/end-session`.
 */
export const OidcEndSessionParameters = {
  id_token_hint: Schema.optional(Schema.String),
  logout_hint: Schema.optional(Schema.String),
  client_id: Schema.optional(Schema.String),
  post_logout_redirect_uri: Schema.optional(Schema.String),
  state: Schema.optional(Schema.String),
  ui_locales: Schema.optional(Schema.String),
};

/**
 * Token endpoint request (RFC 6749 snake_case). Accepted as JSON or
 * `application/x-www-form-urlencoded`; client credentials may instead come
 * from a Basic Authorization header.
 */
export const OidcTokenPayload = Schema.Struct({
  grant_type: TokenInput,
  code: Schema.optional(TokenInput),
  redirect_uri: Schema.optional(UrlInput),
  code_verifier: Schema.optional(TokenInput),
  refresh_token: Schema.optional(TokenInput),
  client_id: Schema.optional(TokenInput),
  client_secret: Schema.optional(TokenInput),
  client_assertion_type: Schema.optional(TokenInput),
  client_assertion: Schema.optional(TokenInput),
  scope: Schema.optional(TokenInput),
  /** RFC 8707: the protected resource the access token is for. */
  resource: Schema.optional(UrlInput),
  /** RFC 8693 token exchange. */
  subject_token: Schema.optional(TokenInput),
  subject_token_type: Schema.optional(TokenInput),
  actor_token: Schema.optional(TokenInput),
  actor_token_type: Schema.optional(TokenInput),
  requested_token_type: Schema.optional(TokenInput),
  audience: Schema.optional(UrlInput),
});
export type OidcTokenPayload = typeof OidcTokenPayload.Type;

/**
 * RFC 7009 §2.1 revocation request, form-encoded (or JSON), with the same
 * client authentication as the token endpoint.
 */
export const OidcRevocationPayload = Schema.Struct({
  token: TokenInput,
  token_type_hint: Schema.optional(TokenInput),
  client_id: Schema.optional(TokenInput),
  client_secret: Schema.optional(TokenInput),
  client_assertion_type: Schema.optional(TokenInput),
  client_assertion: Schema.optional(TokenInput),
});
export type OidcRevocationPayload = typeof OidcRevocationPayload.Type;

/**
 * RFC 7662 §2.1 introspection request, with the same client authentication as
 * the token endpoint. The `resource*`, `presentation_scheme` and `dpop_proof`
 * extension parameters ask for the protected resource's own check: the token
 * must be for `resource` and presented as it is bound, by a proof naming
 * `resource_method` and `resource_url`.
 */
export const OidcIntrospectionPayload = Schema.Struct({
  ...OidcRevocationPayload.fields,
  resource: Schema.optional(UrlInput),
  resource_method: Schema.optional(TokenInput),
  resource_url: Schema.optional(UrlInput),
  presentation_scheme: Schema.optional(Schema.Literals(["Bearer", "DPoP"])),
  dpop_proof: Schema.optional(TokenInput),
});
export type OidcIntrospectionPayload = typeof OidcIntrospectionPayload.Type;

/** The RFC 8693 §4.1 `act` claim: who acts for the subject, and in `act` who acted before. */
export const OidcActClaim: Schema.Codec<ActClaim> = Schema.Struct({
  sub: Schema.String,
  act: Schema.optionalKey(Schema.suspend((): Schema.Codec<ActClaim> => OidcActClaim)),
}).annotate({ identifier: "OidcActClaim" });
export type OidcActClaim = typeof OidcActClaim.Type;

/** RFC 7662 §2.2 introspection response: `active` alone for an inactive token. */
export const OidcIntrospectionView = Schema.Struct({
  active: Schema.Boolean,
  sub: Schema.optional(Schema.String),
  client_id: Schema.optional(Schema.String),
  scope: Schema.optional(Schema.String),
  aud: Schema.optional(Schema.String),
  iss: Schema.optional(Schema.String),
  exp: Schema.optional(Schema.Finite),
  iat: Schema.optional(Schema.Finite),
  token_type: Schema.optional(Schema.String),
  cnf: Schema.optional(Schema.Struct({ jkt: Schema.String })),
  act: Schema.optional(OidcActClaim),
  /** Extension: `client` on a client's own token, whose `sub` is its `client_id`. */
  principal_type: Schema.optional(Schema.Literals(["user", "client"])),
});
export type OidcIntrospectionView = typeof OidcIntrospectionView.Type;

/** Token endpoint success response (RFC 6749 snake_case). */
export const OidcTokenView = Schema.Struct({
  access_token: Schema.String,
  token_type: Schema.String,
  expires_in: Schema.Finite,
  refresh_token: Schema.optional(Schema.String),
  id_token: Schema.optional(Schema.String),
  scope: Schema.String,
  /** RFC 8693 §2.2.1, in answer to a token exchange. */
  issued_token_type: Schema.optional(Schema.String),
});
export type OidcTokenView = typeof OidcTokenView.Type;

// -----------------------------------------------------------------------------
// RFC 7591 dynamic client registration / RFC 7592 management
// -----------------------------------------------------------------------------

/**
 * RFC 7591 §2 client metadata, as posted to `POST /register` (and `PUT` to the
 * management endpoint). Members the provider does not implement (`logo_uri`,
 * `contacts`, `software_statement`, ...) are accepted and ignored rather than
 * rejected, as RFC 7591 §2 requires.
 */
export const OidcRegistrationPayload = Schema.Struct({
  redirect_uris: RedirectUrisInput,
  token_endpoint_auth_method: Schema.optional(TokenInput),
  grant_types: Schema.optional(Schema.Array(Schema.String)),
  response_types: Schema.optional(Schema.Array(Schema.String)),
  client_name: Schema.optional(NameInput),
  scope: Schema.optional(TokenInput),
  /** A JWK Set of public signing keys, for `private_key_jwt`. */
  jwks: Schema.optional(Types.JsonObject),
  jwks_uri: Schema.optional(UrlInput),
  /** RFC 9449 §5.2: require a DPoP proof on every token request. */
  dpop_bound_access_tokens: Schema.optional(Schema.Boolean),
  /** OIDC Dynamic Client Registration §2: `web` or `native`. */
  application_type: Schema.optional(TokenInput),
  /** OIDC Core §8.1: the sector of the client's pairwise subjects. */
  sector_identifier_uri: Schema.optional(UrlInput),
  /** OIDC RP-Initiated Logout §3.1. */
  post_logout_redirect_uris: Schema.optional(RedirectUrisInput),
  /** OIDC Back-Channel Logout §2.2. */
  backchannel_logout_uri: Schema.optional(UrlInput),
  backchannel_logout_session_required: Schema.optional(Schema.Boolean),
  /** OIDC Front-Channel Logout §2. */
  frontchannel_logout_uri: Schema.optional(UrlInput),
  frontchannel_logout_session_required: Schema.optional(Schema.Boolean),
});
export type OidcRegistrationPayload = typeof OidcRegistrationPayload.Type;

/**
 * RFC 7591 §3.2.1 client information response. `client_secret` and
 * `registration_access_token` are returned only by the registration call that
 * mints them — both are stored hashed and cannot be read back afterwards.
 */
export const OidcRegistrationView = Schema.Struct({
  client_id: Schema.String,
  /** Seconds since the epoch. */
  client_id_issued_at: Schema.Finite,
  client_secret: Schema.optional(Schema.String),
  /** `0` = the secret does not expire (RFC 7591 §3.2.1). */
  client_secret_expires_at: Schema.optional(Schema.Finite),
  client_name: Schema.String,
  redirect_uris: Schema.Array(Schema.String),
  grant_types: Schema.Array(Schema.String),
  response_types: Schema.Array(Schema.String),
  token_endpoint_auth_method: Schema.String,
  scope: Schema.String,
  jwks: Schema.optional(Types.JsonObject),
  jwks_uri: Schema.optional(Schema.String),
  dpop_bound_access_tokens: Schema.optional(Schema.Boolean),
  application_type: Schema.optional(Schema.String),
  sector_identifier_uri: Schema.optional(Schema.String),
  post_logout_redirect_uris: Schema.optional(Schema.Array(Schema.String)),
  backchannel_logout_uri: Schema.optional(Schema.String),
  backchannel_logout_session_required: Schema.optional(Schema.Boolean),
  frontchannel_logout_uri: Schema.optional(Schema.String),
  frontchannel_logout_session_required: Schema.optional(Schema.Boolean),
  registration_access_token: Schema.optional(Schema.String),
  registration_client_uri: Schema.optional(Schema.String),
});
export type OidcRegistrationView = typeof OidcRegistrationView.Type;

/** UserInfo response / OpenID Provider Metadata: open-ended claim records. */
export const ClaimsView = Types.JsonObject;
export type ClaimsView = typeof ClaimsView.Type;

// -----------------------------------------------------------------------------
// JWT
// -----------------------------------------------------------------------------

/** A minted JWT plus its expiry (epoch millis). */
export const JwtTokenView = Schema.Struct({
  token: Schema.String,
  expiresAt: Schema.Finite,
});
export type JwtTokenView = typeof JwtTokenView.Type;

/** A JWKS document (opaque key objects). */
export const JwksView = Schema.Struct({
  keys: Schema.Array(Types.JsonObject),
});
export type JwksView = typeof JwksView.Type;

// -----------------------------------------------------------------------------
// SCIM 2.0 (RFC 7643 resources, RFC 7644 protocol)
// -----------------------------------------------------------------------------

/** Schema URN of the SCIM core `User` resource (RFC 7643 §4.1). */
export const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
/** Schema URN of the SCIM core `Group` resource (RFC 7643 §4.2). */
export const SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
/** Schema URN of the `ListResponse` envelope (RFC 7644 §3.4.2). */
export const SCIM_LIST_RESPONSE_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/** Schema URN of a `PatchOp` request body (RFC 7644 §3.5.2). */
export const SCIM_PATCH_OP_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/** Schema URN of an error response (RFC 7644 §3.12). */
export const SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
/** Schema URN of the `ServiceProviderConfig` resource (RFC 7643 §5). */
export const SCIM_SERVICE_PROVIDER_CONFIG_SCHEMA =
  "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
/** Schema URN of a `ResourceType` (RFC 7643 §6). */
export const SCIM_RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
/** Schema URN of a `Schema` resource (RFC 7643 §7). */
export const SCIM_SCHEMA_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema";

/**
 * The SCIM media type (RFC 7644 §3.1). Every SCIM request and response body on
 * this API is served as `application/scim+json` rather than plain
 * `application/json`, which is what a conformance test looks for.
 */
export const SCIM_CONTENT_TYPE = "application/scim+json";

/** Mark a schema as a SCIM (`application/scim+json`) request or response body. */
export const asScimJson = HttpApiSchema.asJson({ contentType: SCIM_CONTENT_TYPE });

/** A resource's `meta` block (RFC 7643 §3.1). Timestamps are ISO-8601. */
export const ScimMetaView = Schema.Struct({
  resourceType: Schema.String,
  created: Schema.String,
  lastModified: Schema.String,
  location: Schema.String,
});
export type ScimMetaView = typeof ScimMetaView.Type;

/** One entry of the multi-valued `emails` attribute. */
export const ScimEmailView = Schema.Struct({
  value: Schema.String,
  primary: Schema.optional(Schema.Boolean),
  type: Schema.optional(Schema.String),
});
export type ScimEmailView = typeof ScimEmailView.Type;

/** A SCIM `User` resource on the wire. */
export const ScimUserView = Schema.Struct({
  schemas: Schema.Array(Schema.String),
  id: Schema.String,
  externalId: Schema.optional(Schema.String),
  userName: Schema.String,
  displayName: Schema.optional(Schema.String),
  emails: Schema.Array(ScimEmailView),
  active: Schema.Boolean,
  meta: ScimMetaView,
});
export type ScimUserView = typeof ScimUserView.Type;

/** A SCIM `Group` resource on the wire. */
export const ScimGroupView = Schema.Struct({
  schemas: Schema.Array(Schema.String),
  id: Schema.String,
  displayName: Schema.String,
  members: Schema.Array(Schema.Struct({ value: Schema.String })),
  meta: ScimMetaView,
});
export type ScimGroupView = typeof ScimGroupView.Type;

/** The `ListResponse` envelope around a page of `User` resources. */
export const ScimUserListView = Schema.Struct({
  schemas: Schema.Array(Schema.String),
  totalResults: Schema.Finite,
  startIndex: Schema.Finite,
  itemsPerPage: Schema.Finite,
  Resources: Schema.Array(ScimUserView),
});
export type ScimUserListView = typeof ScimUserListView.Type;

/** The `ListResponse` envelope around a page of `Group` resources. */
export const ScimGroupListView = Schema.Struct({
  schemas: Schema.Array(Schema.String),
  totalResults: Schema.Finite,
  startIndex: Schema.Finite,
  itemsPerPage: Schema.Finite,
  Resources: Schema.Array(ScimGroupView),
});
export type ScimGroupListView = typeof ScimGroupListView.Type;

/**
 * The discovery documents (`ServiceProviderConfig`, `ResourceTypes`,
 * `Schemas`) are static, deeply-nested JSON that no client writes against
 * field by field, so they travel as open records rather than being modelled
 * attribute by attribute.
 */
export const ScimDocumentView = Schema.Record(Schema.String, Schema.Unknown);
export type ScimDocumentView = typeof ScimDocumentView.Type;

/**
 * A `User` write body (`POST`/`PUT`).
 *
 * `name` is accepted because Okta always sends it and often omits
 * `displayName`; the handler folds it into a display name rather than storing
 * the sub-attributes separately.
 */
export const ScimUserPayload = Schema.Struct({
  schemas: Schema.optional(Schema.Array(Schema.String)),
  externalId: Schema.optional(TokenInput),
  userName: IdentifierInput,
  displayName: Schema.optional(NameInput),
  name: Schema.optional(
    Schema.Struct({
      formatted: Schema.optional(NameInput),
      givenName: Schema.optional(NameInput),
      familyName: Schema.optional(NameInput),
    }),
  ),
  emails: Schema.optional(Schema.Array(ScimEmailView)),
  active: Schema.optional(Schema.Boolean),
});
export type ScimUserPayload = typeof ScimUserPayload.Type;

/** A `Group` write body (`POST`/`PUT`). */
export const ScimGroupPayload = Schema.Struct({
  schemas: Schema.optional(Schema.Array(Schema.String)),
  externalId: Schema.optional(TokenInput),
  displayName: NameInput,
  members: Schema.optional(
    Schema.Array(Schema.Struct({ value: Schema.String, display: Schema.optional(Schema.String) })),
  ),
});
export type ScimGroupPayload = typeof ScimGroupPayload.Type;

/**
 * An RFC 7644 §3.5.2 `PatchOp` body. `value` is `Unknown` because SCIM's patch
 * values are genuinely polymorphic — a boolean, a string, an attribute map, or
 * an array of multi-valued entries, depending on the path.
 */
export const ScimPatchPayload = Schema.Struct({
  schemas: Schema.optional(Schema.Array(Schema.String)),
  Operations: Schema.Array(
    Schema.Struct({
      op: Schema.String,
      path: Schema.optional(Schema.String),
      value: Schema.optional(Schema.Unknown),
    }),
  ),
});
export type ScimPatchPayload = typeof ScimPatchPayload.Type;

// -----------------------------------------------------------------------------
// Error schemas (mapped to HTTP status codes via HttpApiSchema.status)
// -----------------------------------------------------------------------------

/**
 * 401 — missing/invalid credentials or session; 403 — authenticated but not
 * allowed (e.g. email not verified, account locked, banned). Defined in the
 * core (`Guard.ts`), where the zero-IO guards fail with them, and re-exported
 * here so a guard's failure is the very class these endpoints encode.
 */
export { Forbidden, Unauthorized };

/** 409 — conflict (e.g. user already exists). */
export class Conflict extends Schema.TaggedError<Conflict, { readonly brand: unique symbol }>()(
  "Conflict",
  {
    message: Schema.String,
    code: Schema.optional(Schema.String),
  },
) {}

/** 400 — malformed/invalid request (e.g. password policy violation, invalid input). */
export class BadRequest extends Schema.TaggedError<BadRequest, { readonly brand: unique symbol }>()(
  "BadRequest",
  {
    message: Schema.String,
    code: Schema.optional(Schema.String),
  },
) {}

/** 404 — resource or optional feature not available (e.g. plugin not enabled). */
export class NotFound extends Schema.TaggedError<NotFound, { readonly brand: unique symbol }>()(
  "NotFound",
  {
    message: Schema.String,
    code: Schema.optional(Schema.String),
  },
) {}

/** 429 — rate limited; retry later. */
export class TooManyRequests extends Schema.TaggedError<
  TooManyRequests,
  { readonly brand: unique symbol }
>()("TooManyRequests", {
  message: Schema.String,
  code: Schema.optional(Schema.String),
}) {}

/** 500 — unexpected server error. */
export class InternalServerError extends Schema.TaggedError<
  InternalServerError,
  { readonly brand: unique symbol }
>()("InternalServerError", { message: Schema.String }) {}

/**
 * 400 — an OAuth error response body (`{ error, error_description }`) rather
 * than this API's `{ message }` shape. RFC 7591 §3.2.2 specifies it verbatim
 * for the dynamic client registration endpoint and RFC 8628 §3.5 / RFC 6749
 * §5.2 for the device grant's endpoints, and generic OAuth clients
 * (MCP clients included) read `error` to decide what to do next.
 */
export class OAuthError extends Schema.TaggedError<OAuthError, { readonly brand: unique symbol }>()(
  "OAuthError",
  {
    /** The RFC's code, e.g. `invalid_client_metadata` or `authorization_pending`. */
    error: Schema.String,
    error_description: Schema.optional(Schema.String),
  },
) {}

/**
 * 401 — an RFC 6749 §5.2 `invalid_client` error response
 * (`{ error, error_description }`) from the token endpoint, which also sends
 * `WWW-Authenticate`.
 */
export class OAuthInvalidClient extends Schema.TaggedError<
  OAuthInvalidClient,
  { readonly brand: unique symbol }
>()("OAuthInvalidClient", {
  error: Schema.Literal("invalid_client"),
  error_description: Schema.optional(Schema.String),
}) {}

/**
 * SCIM error bodies (RFC 7644 §3.12).
 *
 * SCIM specifies the failure body exactly — `schemas`, a **string** `status`,
 * an optional `scimType` detail code and a human-readable `detail` — and
 * conformance suites check it, so these are `Schema.Error` rather than the
 * repo's usual `Schema.TaggedError`: a `_tag` discriminator would be an
 * extra member in a body that is meant to be verbatim.
 *
 * The `status` literal takes the discriminator's place. Effect encodes an
 * endpoint's failures as a union of its error schemas, and since exactly one
 * arm's `status` literal can match a given value, the right status code is
 * always chosen.
 */
export class ScimBadRequest extends Schema.Error<ScimBadRequest, { readonly brand: unique symbol }>(
  "ScimBadRequest",
)({
  schemas: Schema.Array(Schema.String),
  status: Schema.Literal("400"),
  /** RFC 7644 §3.12 code: `invalidFilter`, `invalidPath`, `invalidValue`, … */
  scimType: Schema.optional(Schema.String),
  detail: Schema.optional(Schema.String),
}) {}

/** 401 — missing or unknown provisioning token. */
export class ScimUnauthorized extends Schema.Error<
  ScimUnauthorized,
  { readonly brand: unique symbol }
>("ScimUnauthorized")({
  schemas: Schema.Array(Schema.String),
  status: Schema.Literal("401"),
  scimType: Schema.optional(Schema.String),
  detail: Schema.optional(Schema.String),
}) {}

/** 404 — no such resource, or one outside the connection's organization. */
export class ScimNotFound extends Schema.Error<ScimNotFound, { readonly brand: unique symbol }>(
  "ScimNotFound",
)({
  schemas: Schema.Array(Schema.String),
  status: Schema.Literal("404"),
  scimType: Schema.optional(Schema.String),
  detail: Schema.optional(Schema.String),
}) {}

/** 409 — the `uniqueness` conflict an IdP reconciles against. */
export class ScimConflict extends Schema.Error<ScimConflict, { readonly brand: unique symbol }>(
  "ScimConflict",
)({
  schemas: Schema.Array(Schema.String),
  status: Schema.Literal("409"),
  scimType: Schema.optional(Schema.String),
  detail: Schema.optional(Schema.String),
}) {}

/** 500 — unexpected server error, in SCIM's shape. */
export class ScimInternalError extends Schema.Error<
  ScimInternalError,
  { readonly brand: unique symbol }
>("ScimInternalError")({
  schemas: Schema.Array(Schema.String),
  status: Schema.Literal("500"),
  scimType: Schema.optional(Schema.String),
  detail: Schema.optional(Schema.String),
}) {}

/** Each error class paired with its HTTP status for use in endpoint `error` fields. */
export const UnauthorizedError = Unauthorized.pipe(HttpApiSchema.status(401));
/** `Forbidden` with HTTP status 403. */
export const ForbiddenError = Forbidden.pipe(HttpApiSchema.status(403));
/** `Conflict` with HTTP status 409. */
export const ConflictError = Conflict.pipe(HttpApiSchema.status(409));
/** `BadRequest` with HTTP status 400. */
export const BadRequestError = BadRequest.pipe(HttpApiSchema.status(400));
/** `NotFound` with HTTP status 404. */
export const NotFoundError = NotFound.pipe(HttpApiSchema.status(404));
/** `TooManyRequests` with HTTP status 429. */
export const TooManyRequestsError = TooManyRequests.pipe(HttpApiSchema.status(429));
/** `InternalServerError` with HTTP status 500. */
export const InternalError = InternalServerError.pipe(HttpApiSchema.status(500));
/** 400 with an RFC 7591 §3.2.2 or RFC 6749 §5.2 `{ error, error_description }` body. */
export const OAuthBadRequestError = OAuthError.pipe(HttpApiSchema.status(400));
/** 401 with an RFC 6749 §5.2 `invalid_client` body. */
export const OAuthInvalidClientError = OAuthInvalidClient.pipe(HttpApiSchema.status(401));

/**
 * Answers a request the token endpoint cannot decode (a missing `grant_type`,
 * a non-string member, an unreadable body) with the RFC 6749 §5.2
 * `invalid_request` error response rather than the HTTP API's own body.
 */
export class OAuthTokenSchemaErrors extends HttpApiMiddleware.Service<OAuthTokenSchemaErrors>()(
  "@effect-auth/OAuthTokenSchemaErrors",
  { error: OAuthBadRequestError },
) {
  static readonly layer = HttpApiMiddleware.layerSchemaErrorTransform(
    OAuthTokenSchemaErrors,
    (error) =>
      Effect.fail(
        new OAuthError({
          error: "invalid_request",
          error_description: `Malformed token request ${error.kind.toLowerCase()}`,
        }),
      ),
  );
}

// -----------------------------------------------------------------------------
// Shared Signals Framework
// -----------------------------------------------------------------------------

/** A pushed Security Event Token: a compact JWS (RFC 8935 §2.1). */
export const SecurityEventTokenPayload = Schema.String.pipe(
  HttpApiSchema.asText({ contentType: "application/secevent+jwt" }),
);
export type SecurityEventTokenPayload = typeof SecurityEventTokenPayload.Type;

/** 400 for a pushed Security Event Token that was refused (RFC 8935 §2.3). */
export class SsfDeliveryError extends Schema.Error<
  SsfDeliveryError,
  { readonly brand: unique symbol }
>("SsfDeliveryError")({
  /** An RFC 8935 §2.4 error code, or SSF's `invalid_state`. */
  err: Schema.String,
  description: Schema.String,
}) {}

/** {@link SsfDeliveryError} with HTTP status 400. */
export const SsfDeliveryRefusal = SsfDeliveryError.pipe(HttpApiSchema.status(400));

/** The body that adds a subject to a stream, or removes one (SSF 1.0 §8.1.3). */
export const SsfSubjectPayload = Schema.Struct({
  stream_id: TokenInput,
  subject: SubjectIdentifier,
  /** Accepted and not acted on: the transmitter resolves subjects itself. */
  verified: Schema.optionalKey(Schema.Boolean),
});
export type SsfSubjectPayload = typeof SsfSubjectPayload.Type;

/** The body that asks for a verification event (SSF 1.0 §8.1.4). */
export const SsfVerificationPayload = Schema.Struct({
  stream_id: TokenInput,
  state: Schema.optionalKey(TokenInput),
});
export type SsfVerificationPayload = typeof SsfVerificationPayload.Type;

/** The body that sets a stream's status (SSF 1.0 §8.1.2). */
export const SsfStatusPayload = Schema.Struct({
  stream_id: TokenInput,
  status: Schema.Literals(["enabled", "paused", "disabled"]),
  reason: Schema.optionalKey(NameInput),
});
export type SsfStatusPayload = typeof SsfStatusPayload.Type;

/** The body that updates or replaces a stream (SSF 1.0 §8.1.1). */
export const SsfStreamUpdatePayload = Schema.Struct({
  stream_id: TokenInput,
  ...SsfStreamInput.fields,
});
export type SsfStreamUpdatePayload = typeof SsfStreamUpdatePayload.Type;

/** The SCIM error bodies, each carrying its status and the SCIM media type. */
export const ScimBadRequestError = ScimBadRequest.pipe(HttpApiSchema.status(400), asScimJson);
/** SCIM 401 error body (`application/scim+json`). */
export const ScimUnauthorizedError = ScimUnauthorized.pipe(HttpApiSchema.status(401), asScimJson);
/** SCIM 404 error body (`application/scim+json`). */
export const ScimNotFoundError = ScimNotFound.pipe(HttpApiSchema.status(404), asScimJson);
/** SCIM 409 error body (`application/scim+json`). */
export const ScimConflictError = ScimConflict.pipe(HttpApiSchema.status(409), asScimJson);
/** SCIM 500 error body (`application/scim+json`). */
export const ScimInternalServerError = ScimInternalError.pipe(
  HttpApiSchema.status(500),
  asScimJson,
);

/**
 * Every SCIM endpoint answers with the same failure set: 400 for a body or
 * filter it cannot act on, 401 for a bad token, 404 for a resource outside the
 * connection's organization (or absent entirely), 409 for a uniqueness clash,
 * and 500 for anything unexpected.
 */
export const ScimErrors = [
  ScimBadRequestError,
  ScimUnauthorizedError,
  ScimNotFoundError,
  ScimConflictError,
  ScimInternalServerError,
] as const;

// -----------------------------------------------------------------------------
// Encoders: domain types -> wire views
// -----------------------------------------------------------------------------

/**
 * Encode a user for the wire. When the caller has the user's identifiers at
 * hand, the derived `email`/`emailVerified` convenience fields are populated
 * from the email-of-record (primary verified email, else earliest email);
 * without identifiers both fields are omitted.
 */
export const encodeUser = (
  user: Types.User,
  identifiers?: ReadonlyArray<Identifier.Identifier>,
): UserView => {
  const email = identifiers === undefined ? Option.none() : Identifier.anyEmail(identifiers);
  return {
    id: user.id,
    ...(Option.isSome(email) && { email: email.value.value, emailVerified: email.value.verified }),
    ...(user.name !== undefined && { name: user.name }),
    ...(user.image !== undefined && { image: user.image }),
    createdAt: DateTime.toEpochMillis(user.createdAt),
    updatedAt: DateTime.toEpochMillis(user.updatedAt),
    attributes: user.attributes,
  };
};

/** Encode an identifier for the wire (timestamps to epoch millis). */
export const encodeIdentifier = (identifier: Identifier.Identifier): IdentifierView => ({
  id: identifier.id,
  type: identifier.type,
  value: identifier.value,
  verified: identifier.verified,
  ...(identifier.verifiedAt !== undefined && {
    verifiedAt: DateTime.toEpochMillis(identifier.verifiedAt),
  }),
  createdAt: DateTime.toEpochMillis(identifier.createdAt),
});

/** Encode a session for the wire (timestamps to epoch milliseconds). */
export const encodeSession = (session: Types.Session): SessionView => ({
  id: session.id,
  userId: session.userId,
  expiresAt: DateTime.toEpochMillis(session.expiresAt),
  createdAt: DateTime.toEpochMillis(session.createdAt),
  lastActivityAt: DateTime.toEpochMillis(session.lastActivityAt),
  attributes: session.attributes,
});

/**
 * Encode a session and its user for the wire; pass the user's identifiers to populate the derived `email` fields.
 */
export const encodeSessionWithUser = (
  value: Types.SessionWithUser,
  identifiers?: ReadonlyArray<Identifier.Identifier>,
): SessionWithUserView => ({
  session: encodeSession(value.session),
  user: encodeUser(value.user, identifiers),
});
