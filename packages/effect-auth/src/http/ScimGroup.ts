/**
 * The SCIM 2.0 provisioning endpoints (RFC 7643, RFC 7644), served on the
 * `scim` group with the wire format the specification fixes.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { AuthApi } from "./HttpApi.ts";
import { noStore } from "./CacheControl.ts";
import * as S from "./HttpApiSchema.ts";
import {
  ScimService,
  type ScimGroupInput,
  type ScimGroupResource,
  type ScimListQuery,
  type ScimUserInput,
  type ScimUserResource,
} from "../Scim.ts";
import { definedKeys } from "../DefinedKeys.ts";
import {
  scimBadRequest,
  scimUnauthorized,
  scimNotFound,
  scimInternalError,
  scimFailure,
} from "./Failures.ts";
import { bearerToken } from "./Bearer.ts";

/** The catch-set every SCIM handler applies to a `ScimService` call. */
const scimCatch = {
  ScimError: scimFailure,
  AuthError: (error: Errors.AuthError) => scimInternalError(error),
} as const;

/**
 * Resolve the SCIM service *and* authenticate the request's bearer token.
 *
 * Two guards in one, because they are inseparable: without the service the
 * feature is not mounted (404, in SCIM's error shape), and with it every route
 * is gated on an organization's provisioning token. A missing, malformed, or
 * unknown token gets the same 401 — the service answers uniformly so a caller
 * cannot probe which tokens exist.
 */
const requireScim = Effect.fn("requireScim")(function* (
  request: HttpServerRequest.HttpServerRequest,
) {
  const service = yield* Effect.serviceOption(ScimService);
  if (Option.isNone(service)) {
    return yield* scimNotFound("SCIM provisioning is not enabled");
  }
  yield* noStore;
  const token = bearerToken(request);
  if (Option.isNone(token)) {
    return yield* scimUnauthorized("Missing SCIM provisioning token");
  }
  const connection = yield* service.value
    .authenticate(token.value)
    .pipe(Effect.catchTags(scimCatch));

  return { service: service.value, connection };
});

/** The discovery documents are static, so resolving the service is the only gate. */
const requireScimService = Effect.fn("requireScimService")(function* () {
  const service = yield* Effect.serviceOption(ScimService);
  if (Option.isNone(service)) {
    return yield* scimNotFound("SCIM provisioning is not enabled");
  }

  return service.value;
});

const scimMeta = (
  resourceType: string,
  baseUrl: string,
  id: string,
  createdAt: DateTime.Utc,
  updatedAt: DateTime.Utc,
): S.ScimMetaView => ({
  resourceType,
  created: DateTime.formatIso(createdAt),
  lastModified: DateTime.formatIso(updatedAt),
  location: `${baseUrl}/${resourceType}s/${id}`,
});

const encodeScimUser = (resource: ScimUserResource, baseUrl: string): S.ScimUserView => ({
  schemas: [S.SCIM_USER_SCHEMA],
  id: resource.id,
  ...(resource.externalId !== undefined && { externalId: resource.externalId }),
  userName: resource.userName,
  ...(resource.displayName !== undefined && { displayName: resource.displayName }),
  emails: resource.emails.map((email) => ({
    value: email.value,
    ...(email.primary !== undefined && { primary: email.primary }),
    ...(email.type !== undefined && { type: email.type }),
  })),
  active: resource.active,
  meta: scimMeta("User", baseUrl, resource.id, resource.createdAt, resource.updatedAt),
});

const encodeScimGroup = (resource: ScimGroupResource, baseUrl: string): S.ScimGroupView => ({
  schemas: [S.SCIM_GROUP_SCHEMA],
  id: resource.id,
  displayName: resource.displayName,
  members: resource.members.map((member) => ({ value: member.value })),
  meta: scimMeta("Group", baseUrl, resource.id, resource.createdAt, resource.updatedAt),
});

/** An optional integer query parameter: `None` when absent or blank, a `400` when not an integer. */
const integerParameter = (
  name: string,
  raw?: string,
): Effect.Effect<Option.Option<number>, S.ScimBadRequest> => {
  if (raw === undefined || raw.trim() === "") return Effect.succeedNone;
  const value = Number(raw);
  return Number.isInteger(value)
    ? Effect.succeedSome(value)
    : Effect.fail(scimBadRequest(`${name} must be an integer`, "invalidValue"));
};

/**
 * SCIM list parameters arrive as query strings. `startIndex` and `count` must
 * be integers; anything else is a client bug worth reporting rather than
 * silently coercing to a surprising page.
 */
const scimListQuery = (query: {
  readonly filter?: string;
  readonly startIndex?: string;
  readonly count?: string;
}): Effect.Effect<ScimListQuery, S.ScimBadRequest> =>
  Effect.zipWith(
    integerParameter("startIndex", query.startIndex),
    integerParameter("count", query.count),
    (startIndex, count) => ({
      ...(query.filter !== undefined && query.filter !== "" && { filter: query.filter }),
      ...(Option.isSome(startIndex) && { startIndex: startIndex.value }),
      ...(Option.isSome(count) && { count: count.value }),
    }),
  );

/** Fold Okta's `name` sub-attributes into a display name when it sent no `displayName`. */
const scimDisplayName = (payload: S.ScimUserPayload): Option.Option<string> => {
  if (payload.displayName !== undefined && payload.displayName.trim() !== "") {
    return Option.some(payload.displayName);
  }
  const name = payload.name;
  if (name === undefined) return Option.none();
  if (name.formatted !== undefined && name.formatted.trim() !== "") {
    return Option.some(name.formatted);
  }
  const parts = [name.givenName, name.familyName].filter(
    (part): part is string => part !== undefined && part.trim() !== "",
  );
  return Array.isReadonlyArrayEmpty(parts) ? Option.none() : Option.some(parts.join(" "));
};

const toScimUserInput = (payload: S.ScimUserPayload): ScimUserInput => {
  const displayName = scimDisplayName(payload);
  return {
    userName: payload.userName,
    ...(Option.isSome(displayName) && { displayName: displayName.value }),
    ...(payload.externalId !== undefined && { externalId: payload.externalId }),
    ...(payload.emails !== undefined && {
      emails: payload.emails.map((email) => ({
        value: email.value,
        ...(email.primary !== undefined && { primary: email.primary }),
        ...(email.type !== undefined && { type: email.type }),
      })),
    }),
    ...(payload.active !== undefined && { active: payload.active }),
  };
};

const toScimGroupInput = (payload: S.ScimGroupPayload): ScimGroupInput => ({
  displayName: payload.displayName,
  ...(payload.members !== undefined && {
    members: payload.members.map((member) => ({ value: member.value })),
  }),
});

/**
 * `GET /ServiceProviderConfig` (RFC 7643 §5) — what this server supports.
 *
 * Everything advertised here is implemented, and everything implemented is
 * advertised: `patch` yes, `filter` yes (with `maxResults`), and `bulk`,
 * `changePassword`, `sort` and `etag` all off, because pretending otherwise is
 * how provisioning silently half-works.
 */
const scimServiceProviderConfig = (baseUrl: string, maxResults: number): S.ScimDocumentView => ({
  schemas: [S.SCIM_SERVICE_PROVIDER_CONFIG_SCHEMA],
  documentationUri: "https://datatracker.ietf.org/doc/html/rfc7644",
  patch: { supported: true },
  bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
  filter: { supported: true, maxResults },
  changePassword: { supported: false },
  sort: { supported: false },
  etag: { supported: false },
  authenticationSchemes: [
    {
      type: "oauthbearertoken",
      name: "OAuth Bearer Token",
      description:
        "Authentication with the organization's SCIM provisioning token, sent as " +
        "`Authorization: Bearer <token>`.",
      specUri: "https://datatracker.ietf.org/doc/html/rfc6750",
      primary: true,
    },
  ],
  meta: {
    resourceType: "ServiceProviderConfig",
    location: `${baseUrl}/ServiceProviderConfig`,
  },
});

/** `GET /ResourceTypes` (RFC 7643 §6) — the two resources this server exposes. */
const scimResourceTypes = (baseUrl: string): S.ScimDocumentView => {
  const resource = (name: string, endpoint: string, schema: string) => ({
    schemas: [S.SCIM_RESOURCE_TYPE_SCHEMA],
    id: name,
    name,
    endpoint,
    description: `${name} resource`,
    schema,
    meta: {
      resourceType: "ResourceType",
      location: `${baseUrl}/ResourceTypes/${name}`,
    },
  });
  const resources = [
    resource("User", "/Users", S.SCIM_USER_SCHEMA),
    resource("Group", "/Groups", S.SCIM_GROUP_SCHEMA),
  ];
  return {
    schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
    totalResults: resources.length,
    startIndex: 1,
    itemsPerPage: resources.length,
    Resources: resources,
  };
};

const attribute = (
  name: string,
  type: string,
  options: {
    readonly multiValued?: boolean;
    readonly required?: boolean;
    readonly uniqueness?: string;
    readonly mutability?: string;
    readonly subAttributes?: ReadonlyArray<unknown>;
  } = {},
) => ({
  name,
  type,
  multiValued: options.multiValued ?? false,
  required: options.required ?? false,
  caseExact: false,
  mutability: options.mutability ?? "readWrite",
  returned: "default",
  uniqueness: options.uniqueness ?? "none",
  ...(options.subAttributes !== undefined && { subAttributes: options.subAttributes }),
});

/**
 * `GET /Schemas` (RFC 7643 §7) — the attributes of the two resources, limited
 * to the ones this server actually reads and writes.
 */
const scimSchemas = (baseUrl: string): S.ScimDocumentView => {
  const resources = [
    {
      id: S.SCIM_USER_SCHEMA,
      name: "User",
      description: "SCIM core User",
      attributes: [
        attribute("userName", "string", { required: true, uniqueness: "server" }),
        attribute("displayName", "string"),
        attribute("externalId", "string"),
        attribute("active", "boolean"),
        attribute("emails", "complex", {
          multiValued: true,
          subAttributes: [
            attribute("value", "string"),
            attribute("primary", "boolean"),
            attribute("type", "string"),
          ],
        }),
      ],
      meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${S.SCIM_USER_SCHEMA}` },
    },
    {
      id: S.SCIM_GROUP_SCHEMA,
      name: "Group",
      description: "SCIM core Group",
      attributes: [
        attribute("displayName", "string", { required: true }),
        attribute("members", "complex", {
          multiValued: true,
          subAttributes: [attribute("value", "string", { mutability: "immutable" })],
        }),
      ],
      meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${S.SCIM_GROUP_SCHEMA}` },
    },
  ];

  return {
    schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
    totalResults: resources.length,
    startIndex: 1,
    itemsPerPage: resources.length,
    Resources: resources,
  };
};

/**
 * Layer implementing the `scim` group handlers.
 *
 * Every route resolves `ScimService` optionally, so a deployment that never
 * provisions answers `404` here and pays nothing for the feature.
 */
export const scimGroupLayer = HttpApiBuilder.group(AuthApi, "scim", (handlers) =>
  handlers
    .handle("scimCreateUser", ({ payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .createUser(scim.connection, toScimUserInput(payload))
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimListUsers", ({ query, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const listQuery = yield* scimListQuery(definedKeys(query));
        const page = yield* scim.service
          .listUsers(scim.connection, listQuery)
          .pipe(Effect.catchTags(scimCatch));

        return {
          schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
          totalResults: page.totalResults,
          startIndex: page.startIndex,
          itemsPerPage: page.itemsPerPage,
          Resources: page.resources.map((resource) =>
            encodeScimUser(resource, scim.service.baseUrl),
          ),
        };
      }),
    )
    .handle("scimGetUser", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .getUser(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimReplaceUser", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .replaceUser(scim.connection, params.id, toScimUserInput(payload))
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimPatchUser", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .patchUser(scim.connection, params.id, Array.map(payload.Operations, definedKeys))
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimDeleteUser", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        yield* scim.service
          .deactivateUser(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));
      }),
    )
    .handle("scimCreateGroup", ({ payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .createGroup(scim.connection, toScimGroupInput(payload))
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimListGroups", ({ query, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const listQuery = yield* scimListQuery(definedKeys(query));
        const page = yield* scim.service
          .listGroups(scim.connection, listQuery)
          .pipe(Effect.catchTags(scimCatch));

        return {
          schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
          totalResults: page.totalResults,
          startIndex: page.startIndex,
          itemsPerPage: page.itemsPerPage,
          Resources: page.resources.map((resource) =>
            encodeScimGroup(resource, scim.service.baseUrl),
          ),
        };
      }),
    )
    .handle("scimGetGroup", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .getGroup(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimReplaceGroup", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .replaceGroup(scim.connection, params.id, toScimGroupInput(payload))
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimPatchGroup", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .patchGroup(scim.connection, params.id, Array.map(payload.Operations, definedKeys))
          .pipe(Effect.catchTags(scimCatch));

        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimDeleteGroup", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        yield* scim.service
          .deleteGroup(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));
      }),
    )
    .handle("scimServiceProviderConfig", () =>
      Effect.map(requireScimService(), (service) =>
        scimServiceProviderConfig(service.baseUrl, service.maxPageSize),
      ),
    )
    .handle("scimResourceTypes", () =>
      Effect.map(requireScimService(), (service) => scimResourceTypes(service.baseUrl)),
    )
    .handle("scimSchemas", () =>
      Effect.map(requireScimService(), (service) => scimSchemas(service.baseUrl)),
    ),
);
