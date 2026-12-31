/**
 * What an application asks a wallet for: named policies of credentials and
 * claims, written on the server and never taken from a client.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Equal from "effect/Equal";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import type * as Types from "../Types.ts";

/**
 * Where a claim sits in a credential. In an mdoc, a namespace and an element
 * (`["org.iso.18013.5.1", "family_name"]`); in an SD-JWT VC, the keys down to
 * the claim (`["address", "country"]`), a number naming an array element.
 *
 * @since 0.21.0
 * @category models
 */
export type ClaimPath = ReadonlyArray<string | number>;

/**
 * One claim a policy asks for.
 *
 * @since 0.21.0
 * @category models
 */
export interface ClaimRequest {
  readonly path: ClaimPath;
  /** The values accepted; a presentation with any other is refused. Default: any. */
  readonly values?: ReadonlyArray<string | number | boolean>;
  /**
   * Whether the application means to store the claim: a wallet showing an
   * mdoc request tells its holder, and only such claims reach
   * `WalletSignInConfig.onVerified`. Default `false`.
   */
  readonly retain?: boolean;
}

/**
 * How a credential finds its account.
 *
 * @since 0.21.0
 * @category models
 */
export interface CredentialAccount {
  /**
   * The claims that together name one holder at their issuer and stay the
   * same when the credential is renewed (a document or personal number). A
   * link stores only their keyed digest.
   */
  readonly subject?: Array.NonEmptyReadonlyArray<ClaimPath>;
  /** The claim holding an email address the issuer verified, for the `"email"` mapping. */
  readonly email?: ClaimPath;
}

/**
 * One credential a policy accepts, built with {@link mdocCredential} or
 * {@link sdJwtVcCredential}, or by hand for a format of your own.
 *
 * @since 0.21.0
 * @category models
 */
export interface CredentialRequest {
  /** The DCQL query id: letters, digits, `_` and `-`. */
  readonly id: string;
  /** The `CredentialFormat` that verifies it. */
  readonly format: string;
  /** The credential types accepted: a doctype, or `vct` values. */
  readonly types: Array.NonEmptyReadonlyArray<string>;
  /** The DCQL query's `meta`. */
  readonly meta: Types.JsonObject;
  readonly claims: Array.NonEmptyReadonlyArray<ClaimRequest>;
  readonly account?: CredentialAccount;
}

/**
 * A named request policy: a wallet answers with exactly one of `credentials`.
 *
 * @since 0.21.0
 * @category models
 */
export interface RequestPolicy {
  readonly credentials: Array.NonEmptyReadonlyArray<CredentialRequest>;
}

/**
 * What {@link mdocCredential} and {@link sdJwtVcCredential} share.
 *
 * @since 0.21.0
 * @category models
 */
export interface CredentialOptions {
  /** Unique in its policy. */
  readonly id: string;
  /** The claims asked for, and the only ones a verified presentation carries. */
  readonly claims: Array.NonEmptyReadonlyArray<ClaimPath | ClaimRequest>;
  readonly account?: CredentialAccount;
}

/** The format identifier of an ISO mdoc. */
export const MSO_MDOC = "mso_mdoc";
/** The format identifier of an SD-JWT VC. */
export const SD_JWT_VC = "dc+sd-jwt";

/**
 * The doctype of an ISO 18013-5 mobile driving licence.
 *
 * @since 0.21.0
 * @category constants
 */
export const MDL_DOCTYPE = "org.iso.18013.5.1.mDL";

/**
 * The namespace of an ISO 18013-5 mobile driving licence's elements.
 *
 * @since 0.21.0
 * @category constants
 */
export const MDL_NAMESPACE = "org.iso.18013.5.1";

const isPath = (claim: ClaimPath | ClaimRequest): claim is ClaimPath => Array.isArray(claim);

const claimsOf = (claims: CredentialOptions["claims"]) =>
  Array.map(claims, (claim): ClaimRequest => (isPath(claim) ? { path: claim } : claim));

/**
 * Ask for an ISO mdoc, such as a mobile driving licence.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { DigitalCredentials } from "@thomasfosterau/effect-auth"
 *
 * const licence = DigitalCredentials.mdocCredential({
 *   id: "mdl",
 *   doctype: DigitalCredentials.MDL_DOCTYPE,
 *   claims: [
 *     [DigitalCredentials.MDL_NAMESPACE, "document_number"],
 *     { path: [DigitalCredentials.MDL_NAMESPACE, "age_over_18"], values: [true] },
 *   ],
 *   account: { subject: [[DigitalCredentials.MDL_NAMESPACE, "document_number"]] },
 * })
 * assert.equal(licence.format, "mso_mdoc")
 * ```
 *
 * @since 0.21.0
 * @category constructors
 */
export const mdocCredential = (
  options: CredentialOptions & { readonly doctype: string },
): CredentialRequest => ({
  id: options.id,
  format: MSO_MDOC,
  types: [options.doctype],
  meta: { doctype_value: options.doctype },
  claims: claimsOf(options.claims),
  ...(options.account !== undefined && { account: options.account }),
});

/**
 * Ask for an SD-JWT VC of one of `types` (its `vct`).
 *
 * @since 0.21.0
 * @category constructors
 */
export const sdJwtVcCredential = (
  options: CredentialOptions & { readonly types: Array.NonEmptyReadonlyArray<string> },
): CredentialRequest => ({
  id: options.id,
  format: SD_JWT_VC,
  types: options.types,
  meta: { vct_values: options.types },
  claims: claimsOf(options.claims),
  ...(options.account !== undefined && { account: options.account }),
});

/** Whether two paths name one claim. */
export const samePath = (left: ClaimPath, right: ClaimPath): boolean =>
  left.length === right.length && left.every((step, index) => step === right[index]);

/** The claims `account` reads. */
const accountClaims = (account?: CredentialAccount): ReadonlyArray<ClaimPath> => [
  ...(account?.subject ?? []),
  ...(account?.email === undefined ? [] : [account.email]),
];

const isMdocPath = (path: ClaimPath) => path.length === 2 && path.every(Predicate.isString);

/** What must hold of a credential, each with what is wrong when it does not. */
const RULES: ReadonlyArray<readonly [string, (credential: CredentialRequest) => boolean]> = [
  ["an id may hold only letters, digits, _ and -", ({ id }) => /^[A-Za-z0-9_-]+$/.test(id)],
  [
    "a claim path is empty",
    ({ claims }) => !claims.some(({ path }) => Array.isReadonlyArrayEmpty(path)),
  ],
  [
    "an mdoc claim path is a namespace and an element",
    ({ format, claims }) => format !== MSO_MDOC || claims.every(({ path }) => isMdocPath(path)),
  ],
  [
    "account names a claim that claims does not ask for",
    ({ account, claims }) =>
      accountClaims(account).every((read) => claims.some(({ path }) => samePath(path, read))),
  ],
];

/** What is wrong with `credential`, if anything. */
const credentialProblem = (credential: CredentialRequest): Option.Option<string> =>
  Option.map(
    Array.findFirst(RULES, ([, holds]) => !holds(credential)),
    ([problem]) => problem,
  );

/** What is wrong with `policy`, if anything. */
export const policyProblem = (
  policy: RequestPolicy,
  formats: ReadonlyArray<string>,
): Option.Option<string> => {
  const ids = Array.map(policy.credentials, (credential) => credential.id);
  return Array.dedupe(ids).length !== ids.length
    ? Option.some("two credentials share an id")
    : Array.findFirst(policy.credentials, (credential) =>
        Option.map(
          formats.includes(credential.format)
            ? credentialProblem(credential)
            : Option.some(`no format verifies ${credential.format}`),
          (problem) => `${credential.id}: ${problem}`,
        ),
      );
};

/** `policy` as an OpenID4VP DCQL query. */
export const dcqlQuery = (policy: RequestPolicy): Types.JsonObject => ({
  credentials: Array.map(policy.credentials, (credential) => ({
    id: credential.id,
    format: credential.format,
    meta: credential.meta,
    claims: Array.map(credential.claims, (claim) => ({
      path: claim.path,
      ...(claim.values !== undefined && { values: claim.values }),
      ...(credential.format === MSO_MDOC && { intent_to_retain: claim.retain === true }),
    })),
  })),
  // With several credentials and no sets, DCQL asks for all of them.
  ...(policy.credentials.length > 1 && {
    credential_sets: [{ options: Array.map(policy.credentials, (credential) => [credential.id]) }],
  }),
});

/** Whether `value` is one `claim` accepts. */
export const acceptsValue = (claim: ClaimRequest, value: Types.Json): boolean =>
  claim.values === undefined || claim.values.some((accepted) => Equal.equals(accepted, value));
