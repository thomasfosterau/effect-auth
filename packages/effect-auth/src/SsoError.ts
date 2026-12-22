/**
 * The SSO refusal, apart from `Sso.ts` so its single logout half can raise it
 * without a cycle.
 *
 * @internal
 */
import * as Schema from "effect/Schema";
import { ErrorCode } from "./Errors.ts";

/** Failure to register, resolve, complete or log out of an SSO sign-in. */
export class SsoError extends Schema.TaggedError<SsoError, { readonly brand: unique symbol }>()(
  "SsoError",
  {
    code: Schema.Literals([
      ErrorCode.SSO_PROVIDER_NOT_FOUND,
      ErrorCode.SSO_SELECTOR_REQUIRED,
      ErrorCode.SSO_PROTOCOL_MISMATCH,
      ErrorCode.SSO_NOT_SUPPORTED,
      ErrorCode.SSO_CONFIGURATION_INVALID,
      ErrorCode.SSO_DISCOVERY_FAILED,
      ErrorCode.SSO_STATE_INVALID,
      ErrorCode.SSO_ASSERTION_INVALID,
      ErrorCode.SSO_ASSERTION_REPLAYED,
      ErrorCode.SSO_LOGOUT_INVALID,
      ErrorCode.SSO_LOGOUT_REPLAYED,
      ErrorCode.SSO_EMAIL_INVALID,
      ErrorCode.SSO_EMAIL_NOT_MANAGED,
      ErrorCode.SSO_EMAIL_IN_USE,
      ErrorCode.SSO_ACCOUNT_CONFLICT,
      ErrorCode.SSO_ACCOUNT_UNAVAILABLE,
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}
