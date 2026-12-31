/**
 * The FedCM side of the OIDC provider: the documents the browser reads, the
 * accounts it offers and the ID token it carries to the client
 * (https://w3c-fedid.github.io/FedCM/). Internal to `OidcProvider.ts`.
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { definedKeys } from "./DefinedKeys.ts";
import type { AuthError, ImpersonationForbiddenError } from "./Errors.ts";
import { anyEmail, type Identifier } from "./Identifier.ts";
import { guardCurrentSession } from "./Impersonation.ts";
import { webOrigin } from "./OidcUrls.ts";
import type * as Types from "./Types.ts";

/** A client's `clientMetadata` links, which the browser shows before a first sign-in. */
export interface OidcFedCmClientMetadata {
  readonly privacyPolicyUrl?: string;
  readonly termsOfServiceUrl?: string;
}

/** What `clientMetadata` is told of a client. */
export interface OidcFedCmClient {
  readonly clientId: string;
  readonly name: string;
  readonly metadata: Types.JsonObject;
}

/**
 * How the provider signs users in through the browser's own account chooser
 * (FedCM).
 *
 * @since 0.21.0
 */
export interface OidcFedCmConfig {
  /** How the browser's dialog presents this provider. */
  readonly branding?: {
    readonly backgroundColor?: string;
    readonly color?: string;
    /** Square icons, at least 25px (40px for the active mode). */
    readonly icons?: ReadonlyArray<{ readonly url: string; readonly size?: number }>;
  };
  /** Offer "Use a different account", which opens the login page (default `false`). */
  readonly supportsUseOtherAccount?: boolean;
  /** A client's privacy policy and terms, shown before the user first signs in to it. */
  readonly clientMetadata?: (client: OidcFedCmClient) => OidcFedCmClientMetadata;
}

/** A request to the ID assertion endpoint, as the browser posts it. */
export interface OidcFedCmAssertionRequest {
  readonly clientId: string;
  readonly accountId: string;
  /** The request's `Origin`: the page the browser signs the user in to. */
  readonly origin: string;
  readonly nonce?: string;
  /** What the client asked for (`name`, `email`, `picture`). */
  readonly fields: ReadonlyArray<string>;
  /** The fields the browser told the user it would share. */
  readonly disclosedFields: ReadonlyArray<string>;
  /** The browser chose the account itself, with no prompt. */
  readonly autoSelected: boolean;
}

/** A request to the disconnect endpoint, as the browser posts it. */
export interface OidcFedCmDisconnectRequest {
  readonly clientId: string;
  /** Whom the client says to disconnect: the `sub` it knows. */
  readonly accountHint: string;
  readonly origin: string;
}

/**
 * A refused FedCM request. `error` is the code the browser hands the client's
 * page: `invalid_request`, `unauthorized_client`, `access_denied` or `server_error`.
 *
 * @since 0.21.0
 */
export class OidcFedCmError extends Schema.TaggedError<
  OidcFedCmError,
  { readonly brand: unique symbol }
>()("OidcFedCmError", {
  error: Schema.Literals([
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "server_error",
  ]),
  message: Schema.String,
}) {}

/**
 * The provider's FedCM endpoints, each called for the browser's current user.
 *
 * @since 0.21.0
 */
export interface OidcFedCm {
  /** `/.well-known/web-identity`, which the browser reads at the registrable domain's root. */
  readonly wellKnown: Types.JsonObject;
  /** The provider's config file, at `configUrl`. */
  readonly config: Types.JsonObject;
  /** What a client names as its `configURL`. */
  readonly configUrl: string;
  /** Whether `origin` hosts one of the client's redirect URIs, so its pages may read an answer. */
  readonly isClientOrigin: (clientId: string, origin: string) => Effect.Effect<boolean, AuthError>;
  /** The accounts to offer: the one signed-in user. */
  readonly accounts: (user: Types.User) => Effect.Effect<Types.JsonObject, AuthError>;
  readonly clientMetadata: (
    clientId: string,
  ) => Effect.Effect<Option.Option<Types.JsonObject>, AuthError>;
  /**
   * An ID token for the client, after the checks an authorization request
   * meets. The browser's prompt is the user's consent, for the fields it named.
   */
  readonly assertion: (
    signedIn: Types.SessionWithUser,
    request: OidcFedCmAssertionRequest,
  ) => Effect.Effect<string, OidcFedCmError | AuthError | ImpersonationForbiddenError>;
  /** Withdraw the user's consent for the client; answers the account's id. */
  readonly disconnect: (
    signedIn: Types.SessionWithUser,
    request: OidcFedCmDisconnectRequest,
  ) => Effect.Effect<string, OidcFedCmError | AuthError | ImpersonationForbiddenError>;
}

/** What the flow reads of a client. */
interface FedCmClient extends OidcFedCmClient {
  readonly redirectUris: ReadonlyArray<string>;
  readonly skipConsent: boolean;
}

/** What the flow reads and writes of a consent. */
interface Consent {
  readonly userId: string;
  readonly clientId: string;
  readonly scopes: ReadonlyArray<string>;
  readonly claims?: ReadonlyArray<string>;
  readonly resources?: ReadonlyArray<{
    readonly resource: string;
    readonly scopes: ReadonlyArray<string>;
  }>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

/** The fields the browser discloses: the scope that covers each, and the claims it releases. */
const FIELDS: Record.ReadonlyRecord<
  string,
  { readonly scope: string; readonly claims: ReadonlyArray<string> }
> = {
  name: { scope: "profile", claims: ["name"] },
  picture: { scope: "profile", claims: ["picture"] },
  email: { scope: "email", claims: ["email", "email_verified"] },
};

/** The fields a `navigator.credentials.get()` that names none asks for. */
export const DEFAULT_FIELDS: ReadonlyArray<string> = Record.keys(FIELDS);

const claimsOf = (fields: ReadonlyArray<string>): ReadonlyArray<string> =>
  Array.flatMap(fields, (field) =>
    Option.match(Record.get(FIELDS, field), { onNone: () => [], onSome: ({ claims }) => claims }),
  );

/** Whether `consent` already lets the client have `field`. */
const covers = (consent: Option.Option<Consent>, field: string): boolean =>
  Option.exists(
    Option.all({ consent, known: Record.get(FIELDS, field) }),
    ({ consent: given, known }) =>
      given.scopes.includes(known.scope) ||
      Array.every(known.claims, (claim) => (given.claims ?? []).includes(claim)),
  );

/** Why FedCM can't be served for this configuration, if it can't. */
export const configProblem = (config: {
  readonly issuer: string;
  readonly loginPage: string;
  readonly fapi2: boolean;
  readonly listsConsents: boolean;
}): Option.Option<string> => {
  const issuer = webOrigin(config.issuer);
  if (!config.issuer.startsWith("https://")) return Option.some("needs an https issuer");
  if (!Option.exists(webOrigin(config.loginPage), (origin) => Option.contains(issuer, origin))) {
    return Option.some("needs a loginPage on the issuer's origin, an absolute URL");
  }
  if (config.fapi2) {
    return Option.some('hands an ID token to the client\'s page, which profile "fapi2" forbids');
  }
  return config.listsConsents
    ? Option.none()
    : Option.some("needs an OidcConsentStore with listByUserId");
};

const refuse = (error: OidcFedCmError["error"], message: string) =>
  Effect.fail(new OidcFedCmError({ error, message }));

export const make = <Client extends FedCmClient>(options: {
  readonly config: OidcFedCmConfig;
  readonly issuer: string;
  readonly loginPage: string;
  /** The client, unless it is unknown or disabled. */
  readonly activeClient: (clientId: string) => Effect.Effect<Option.Option<Client>, AuthError>;
  /** The user as stored, unless they are gone, banned or deactivated. */
  readonly activeUser: (userId: string) => Effect.Effect<Option.Option<Types.User>, AuthError>;
  readonly identifiersOf: (userId: string) => Effect.Effect<ReadonlyArray<Identifier>, AuthError>;
  readonly profileOf: (user: Types.User) => Record.ReadonlyRecord<string, string | number>;
  readonly subjectFor: (client: Client, userId: string) => Effect.Effect<string, AuthError>;
  /** Whether the client's registration and the provider let it ask for `scope`. */
  readonly mayAsk: (client: Client, scope: string) => boolean;
  readonly consents: {
    readonly get: (
      userId: string,
      clientId: string,
    ) => Effect.Effect<Option.Option<Consent>, AuthError>;
    readonly listByUserId: (userId: string) => Effect.Effect<ReadonlyArray<Consent>, AuthError>;
    readonly upsert: (consent: Consent) => Effect.Effect<unknown, AuthError>;
    readonly delete: (userId: string, clientId: string) => Effect.Effect<void, AuthError>;
  };
  readonly issue: (grant: {
    readonly client: Client;
    readonly user: Types.User;
    readonly session: Types.Session;
    readonly nonce: string;
    readonly claims: ReadonlyArray<string>;
  }) => Effect.Effect<string, OidcFedCmError | AuthError>;
}): OidcFedCm => {
  const { activeClient, activeUser, config, consents, issuer, loginPage, mayAsk } = options;
  const base = `${issuer}/fedcm`;
  const configUrl = `${base}/config.json`;
  const accountsEndpoint = `${base}/accounts`;
  const { branding } = config;

  /** The client a page at `origin` may act for. */
  const clientAt = (clientId: string, origin: string) =>
    Effect.map(
      activeClient(clientId),
      Option.filter((client) =>
        Array.some(client.redirectUris, (uri) => Option.contains(webOrigin(uri), origin)),
      ),
    );

  const requireClientAt = (clientId: string, origin: string) =>
    Effect.flatMap(
      clientAt(clientId, origin),
      Option.match({
        onNone: () =>
          refuse("unauthorized_client", "The client has no redirect URI on this origin"),
        onSome: Effect.succeed,
      }),
    );

  /**
   * Whether the browser may take the user as signed up to the client, which
   * skips the disclosure: only when consent covers every field the client may
   * ask for, since the browser would not ask again for one it lacks.
   */
  const isApproved = (consent: Consent) =>
    Effect.gen(function* () {
      if (!consent.scopes.includes("openid")) return false;
      const missing = DEFAULT_FIELDS.filter((field) => !covers(Option.some(consent), field));
      if (Array.isReadonlyArrayEmpty(missing)) return true;
      return Option.exists(yield* activeClient(consent.clientId), (client) =>
        Array.isReadonlyArrayEmpty(claimable(client, missing)),
      );
    });

  /** The fields among `fields` the client may ever have; the rest are left out, not refused. */
  const claimable = (client: Client, fields: ReadonlyArray<string>) =>
    Array.filter(Array.dedupe(fields), (field) =>
      Option.exists(Record.get(FIELDS, field), ({ scope }) => mayAsk(client, scope)),
    );

  /** Refuse what the user never agreed to share, and record what the prompt told them. */
  const settleConsent = (
    client: Client,
    userId: string,
    fields: ReadonlyArray<string>,
    request: OidcFedCmAssertionRequest,
  ) =>
    Effect.gen(function* () {
      const existing = yield* consents.get(userId, client.clientId);
      const known = Option.exists(existing, ({ scopes }) => scopes.includes("openid"));
      if (!client.skipConsent) {
        // An automatic sign-in prompted nobody, so only an earlier consent permits it.
        if (!known && request.autoSelected) {
          return yield* refuse("access_denied", "The user has not signed in to this client");
        }
        const undisclosed = fields.filter(
          (field) => !covers(existing, field) && !request.disclosedFields.includes(field),
        );
        if (!Array.isReadonlyArrayEmpty(undisclosed)) {
          return yield* refuse(
            "access_denied",
            `The user has not agreed to share: ${undisclosed.join(", ")}`,
          );
        }
      }
      const added = fields.filter(
        (field) => !covers(existing, field) && request.disclosedFields.includes(field),
      );
      if (request.autoSelected || (known && Array.isReadonlyArrayEmpty(added))) return undefined;
      const now = yield* DateTime.now;
      const before = Option.getOrElse(existing, () => ({
        scopes: Array.empty<string>(),
        claims: Array.empty<string>(),
        createdAt: now,
      }));
      const claims = Array.dedupe([...(before.claims ?? []), ...claimsOf(added)]);
      yield* consents.upsert({
        userId,
        clientId: client.clientId,
        scopes: Array.dedupe([...before.scopes, "openid"]),
        ...(!Array.isReadonlyArrayEmpty(claims) && { claims }),
        ...Option.match(existing, {
          onNone: () => ({}),
          onSome: ({ resources }) => definedKeys({ resources }),
        }),
        createdAt: before.createdAt,
        updatedAt: now,
      });

      return undefined;
    });

  return {
    configUrl,

    wellKnown: {
      provider_urls: [configUrl],
      accounts_endpoint: accountsEndpoint,
      login_url: loginPage,
    },

    config: {
      accounts_endpoint: accountsEndpoint,
      client_metadata_endpoint: `${base}/client-metadata`,
      id_assertion_endpoint: `${base}/assertion`,
      disconnect_endpoint: `${base}/disconnect`,
      login_url: loginPage,
      ...(config.supportsUseOtherAccount === true && { supports_use_other_account: true }),
      ...(branding !== undefined && {
        branding: definedKeys({
          background_color: branding.backgroundColor,
          color: branding.color,
          icons: branding.icons?.map(({ size, url }) => definedKeys({ url, size })),
        }),
      }),
    },

    isClientOrigin: (clientId, origin) => Effect.map(clientAt(clientId, origin), Option.isSome),

    accounts: Effect.fn("OidcFedCm.accounts")(function* (user: Types.User) {
      const identifiers = yield* options.identifiersOf(user.id);
      const email = Option.map(anyEmail(identifiers), ({ value }) => value);
      const profile = options.profileOf(user);
      const consented = yield* consents.listByUserId(user.id);
      const approved = yield* Effect.filter(consented, isApproved, { concurrency: 10 });

      const { given_name: givenName, name, picture } = profile;
      return {
        accounts: [
          {
            id: user.id,
            // The browser wants something to call the account by.
            name: Predicate.isString(name)
              ? name
              : Option.getOrElse(email, () => identifiers[0]?.value ?? user.id),
            ...definedKeys({ given_name: givenName, picture }),
            ...(Option.isSome(email) && { email: email.value }),
            login_hints: [user.id, ...Option.toArray(email)],
            approved_clients: approved.map(({ clientId }) => clientId),
          },
        ],
      };
    }),

    clientMetadata: Effect.fn("OidcFedCm.clientMetadata")(function* (clientId: string) {
      return Option.map(yield* activeClient(clientId), (client) => {
        const { privacyPolicyUrl, termsOfServiceUrl } = config.clientMetadata?.(client) ?? {};
        return definedKeys({
          privacy_policy_url: privacyPolicyUrl,
          terms_of_service_url: termsOfServiceUrl,
        });
      });
    }),

    assertion: Effect.fn("OidcFedCm.assertion")(function* (
      { session, user: current }: Types.SessionWithUser,
      request: OidcFedCmAssertionRequest,
    ) {
      yield* guardCurrentSession;
      const client = yield* requireClientAt(request.clientId, request.origin);
      if (!mayAsk(client, "openid")) {
        return yield* refuse("unauthorized_client", "The client may not ask for openid");
      }
      const user = yield* activeUser(current.id);
      if (Option.isNone(user) || request.accountId !== current.id) {
        return yield* refuse("access_denied", "The account is not signed in");
      }
      const { nonce } = request;
      if (nonce === undefined || nonce === "") {
        return yield* refuse("invalid_request", "A nonce is required");
      }
      const fields = claimable(client, request.fields);
      yield* settleConsent(client, current.id, fields, request);
      return yield* options.issue({
        client,
        user: user.value,
        session,
        nonce,
        claims: claimsOf(fields),
      });
    }),

    disconnect: Effect.fn("OidcFedCm.disconnect")(function* (
      { user }: Types.SessionWithUser,
      request: OidcFedCmDisconnectRequest,
    ) {
      yield* guardCurrentSession;
      const client = yield* requireClientAt(request.clientId, request.origin);
      if ((yield* options.subjectFor(client, user.id)) !== request.accountHint) {
        return yield* refuse("access_denied", "The account is not signed in");
      }
      yield* consents.delete(user.id, client.clientId);

      return user.id;
    }),
  };
};
