/**
 * BetterAuth rows as effect-auth domain values, and BetterAuth's `APIError`
 * as effect-auth's typed errors.
 *
 * @since 0.1.0
 */
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import type { BetterAuthSession, BetterAuthUser, ColumnValue } from "./BetterAuth.ts";

/** The user columns that map onto `Types.User` fields or derived identifiers. */
const USER_FIELD_COLUMNS: ReadonlyArray<string> = [
  "id",
  "name",
  "image",
  "createdAt",
  "updatedAt",
  "email",
  "emailVerified",
  "username",
  "displayUsername",
  "phoneNumber",
  "phoneNumberVerified",
];

/**
 * The session columns that map onto `Types.Session` fields. `token` is the
 * bearer credential and never reaches a domain value.
 */
const SESSION_FIELD_COLUMNS: ReadonlyArray<string> = [
  "id",
  "token",
  "userId",
  "expiresAt",
  "createdAt",
  "updatedAt",
];

/**
 * A column value as JSON: a `Date` becomes epoch milliseconds (how the core
 * reads `banExpires`), `undefined` is dropped, anything not JSON is dropped.
 */
const toJson = (value: ColumnValue): Auth.Types.Json | undefined => {
  if (value === undefined) return undefined;
  if (value === null || Predicate.isString(value) || Predicate.isBoolean(value)) return value;
  if (Predicate.isNumber(value)) return Number.isFinite(value) ? value : undefined;
  if (Predicate.isDate(value)) return value.getTime();
  if (globalThis.Array.isArray(value)) return Array.filterMap(value, (item) => toJsonResult(item));
  if (Predicate.isObject(value)) return toAttributes(value, []);
  return undefined;
};

const toJsonResult = (value: ColumnValue) => {
  const json = toJson(value);
  return json === undefined ? Result.failVoid : Result.succeed(json);
};

/** Every column but `skip`, as an attribute bag. */
const toAttributes = (
  row: Readonly<Record<string, ColumnValue>>,
  skip: ReadonlyArray<string>,
): Auth.Types.Attributes =>
  Record.filterMap(row, (value, key) => {
    if (skip.includes(key)) return Result.failVoid;
    return toJsonResult(value);
  });

const optionalString = (value: ColumnValue): string | undefined =>
  Predicate.isString(value) ? value : undefined;

/**
 * A BetterAuth user as a `Types.User`. `email`, `username` and `phoneNumber`
 * stay off it, as in the core, and are reached through the derived identifiers.
 *
 * @since 0.1.0
 * @category conversions
 */
export const toUser = (user: BetterAuthUser): Auth.Types.User => {
  const name = optionalString(user.name);
  const image = optionalString(user.image);
  return {
    id: user.id,
    ...(name !== undefined && { name }),
    ...(image !== undefined && { image }),
    createdAt: DateTime.fromDateUnsafe(user.createdAt),
    updatedAt: DateTime.fromDateUnsafe(user.updatedAt),
    attributes: toAttributes(user, USER_FIELD_COLUMNS),
  };
};

/**
 * A BetterAuth session as a `Types.Session`, named by its stored id.
 * `lastActivityAt` is BetterAuth's `updatedAt`.
 *
 * @since 0.1.0
 * @category conversions
 */
export const toSession = (session: BetterAuthSession): Auth.Types.Session => ({
  id: session.id,
  userId: session.userId,
  expiresAt: DateTime.fromDateUnsafe(session.expiresAt),
  createdAt: DateTime.fromDateUnsafe(session.createdAt),
  lastActivityAt: DateTime.fromDateUnsafe(session.updatedAt),
  attributes: toAttributes(session, SESSION_FIELD_COLUMNS),
});

/**
 * The identifiers a BetterAuth user holds, each with a deterministic id
 * (`${userId}:email`, `:username`, `:phone`): the email, the `username()`
 * plugin's username and the `phoneNumber()` plugin's number.
 *
 * @since 0.1.0
 * @category conversions
 */
export const identifiersOf = (user: BetterAuthUser): ReadonlyArray<Auth.Identifier.Identifier> => {
  const derive = (
    type: Auth.Identifier.IdentifierType,
    value: ColumnValue,
    verified: ColumnValue,
  ): ReadonlyArray<Auth.Identifier.Identifier> =>
    Predicate.isString(value) && value !== ""
      ? [
          {
            id: identifierId(user.id, type),
            userId: user.id,
            type,
            value,
            verified: verified === true,
            createdAt: DateTime.fromDateUnsafe(user.createdAt),
          },
        ]
      : [];
  return [
    ...derive("email", user.email, user.emailVerified),
    // BetterAuth's username plugin holds no verification flag: the handle is its own proof.
    ...derive("username", user["username"], true),
    ...derive("phone", user["phoneNumber"], user["phoneNumberVerified"]),
  ];
};

/**
 * The deterministic id of a derived identifier.
 *
 * @since 0.1.0
 * @category conversions
 */
export const identifierId = (userId: string, type: Auth.Identifier.IdentifierType): string =>
  `${userId}:${type}`;

/**
 * Split an identifier id back into user id and type, or `undefined` for an id
 * this package never derived.
 *
 * @internal
 */
export const parseIdentifierId = (
  id: string,
): { readonly userId: string; readonly type: Auth.Identifier.IdentifierType } | undefined => {
  const at = id.lastIndexOf(":");
  if (at <= 0) return undefined;
  const type = id.slice(at + 1);
  return type === "email" || type === "username" || type === "phone"
    ? { userId: id.slice(0, at), type }
    : undefined;
};

/**
 * Roles from the admin plugin's `role` column, which holds several roles
 * comma-separated (`"admin,user"`).
 *
 * @since 0.1.0
 * @category conversions
 */
export const rolesOf = (user: Auth.Types.User): ReadonlyArray<string> => {
  const role = user.attributes["role"];
  return Predicate.isString(role)
    ? Array.filter(
        Array.map(role.split(","), (part) => part.trim()),
        (part) => part !== "",
      )
    : [];
};

/**
 * Refuse a user BetterAuth's admin plugin has banned (`banned`, until
 * `banExpires` when set) or SCIM has deactivated, as the core's
 * `SessionService` does.
 *
 * @internal
 */
export const requireGoodStanding = (
  user: Auth.Types.User,
): Effect.Effect<void, Auth.Errors.UserBannedError> =>
  Effect.gen(function* () {
    if (user.attributes["scimDeactivated"] === true) {
      return yield* new Auth.Errors.UserBannedError({
        message: "Your account has been deactivated",
      });
    }
    if (user.attributes["banned"] !== true) return yield* Effect.void;
    const banExpires = user.attributes["banExpires"];
    if (Predicate.isNumber(banExpires) && banExpires <= (yield* Clock.currentTimeMillis)) {
      return yield* Effect.void;
    }
    return yield* new Auth.Errors.UserBannedError({ message: "Your account has been suspended" });
  });

/**
 * What an `APIError` from BetterAuth's server API becomes.
 *
 * @since 0.1.0
 * @category errors
 */
export type CredentialError =
  | Auth.Errors.AuthError
  | Auth.Errors.InvalidCredentialsError
  | Auth.Errors.EmailInUseError
  | Auth.Errors.EmailNotVerifiedError;

interface ApiErrorLike {
  readonly statusCode: number;
  readonly body?: { readonly code?: unknown; readonly message?: unknown };
}

const isApiError = (error: unknown): error is ApiErrorLike =>
  Predicate.isObject(error) && Predicate.isNumber(error["statusCode"]);

/**
 * Map a rejection from `auth.api.*` by status and `body.code`. Anything else,
 * including a thrown non-`APIError`, is `AuthError` with the cause kept; a
 * `429` keeps BetterAuth's error (and its `X-Retry-After`) as the cause.
 *
 * @since 0.1.0
 * @category errors
 */
export const fromApiError = (error: unknown, email?: string): CredentialError => {
  if (!isApiError(error)) {
    return new Auth.Errors.AuthError({ message: "BetterAuth call failed", cause: error });
  }
  const code = Predicate.isString(error.body?.code) ? error.body.code : "";
  if (error.statusCode === 401 && code === "INVALID_EMAIL_OR_PASSWORD") {
    return new Auth.Errors.InvalidCredentialsError({ message: "Invalid email or password" });
  }
  if (error.statusCode === 401 && code === "INVALID_USERNAME_OR_PASSWORD") {
    return new Auth.Errors.InvalidCredentialsError({ message: "Invalid username or password" });
  }
  if (error.statusCode === 422 && code.startsWith("USER_ALREADY_EXISTS")) {
    return new Auth.Errors.EmailInUseError({
      message: "This email is already in use",
      ...(email !== undefined && { email }),
    });
  }
  if (error.statusCode === 403 && code === "EMAIL_NOT_VERIFIED") {
    return new Auth.Errors.EmailNotVerifiedError({
      message: "Email not verified",
      email: email ?? "",
    });
  }
  const message =
    error.statusCode === 429
      ? "BetterAuth rate limit exceeded"
      : `BetterAuth answered ${error.statusCode}${code === "" ? "" : ` ${code}`}`;
  return new Auth.Errors.AuthError({ message, cause: error });
};
