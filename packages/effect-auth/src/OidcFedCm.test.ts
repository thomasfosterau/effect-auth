/** What the provider's FedCM side decides below HTTP: its configuration and its consents. */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { it } from "@effect/vitest";
import { assert, describe, expect } from "vite-plus/test";
import { configProblem } from "./OidcFedCm.ts";
import { type OidcProviderConfig, OidcProviderConfigError } from "./OidcProvider.ts";
import { memoryOidcConsentStore } from "./testing/MemoryStores.ts";
import {
  makeOidcProvider,
  REDIRECT_URI,
  registerClient,
  user,
} from "./testing/OidcProviderFixture.ts";

const ORIGIN = new URL(REDIRECT_URI).origin;

const signedIn = {
  user,
  session: {
    id: "s1",
    userId: user.id,
    createdAt: DateTime.makeUnsafe(0),
    lastActivityAt: DateTime.makeUnsafe(0),
    expiresAt: DateTime.makeUnsafe(8.64e14),
    attributes: {},
  },
};

const enabled = Effect.fnUntraced(function* (config: Partial<OidcProviderConfig> = {}) {
  const service = yield* makeOidcProvider({ config: { fedCm: {}, ...config } });

  assert(Option.isSome(service.fedCm), "FedCM is on");
  return { fedCm: service.fedCm.value, service };
});

describe("FedCM configuration", () => {
  const usable = {
    issuer: "https://idp.test/api/auth",
    loginPage: "https://idp.test/login",
    fapi2: false,
    listsConsents: true,
  };

  it("takes an https issuer with its login page beside it", () => {
    expect(configProblem(usable)).toEqual(Option.none());
  });

  it.each([
    ["an http issuer", { issuer: "http://idp.test" }],
    ["a login page elsewhere", { loginPage: "https://login.test/" }],
    ["a relative login page", { loginPage: "/login" }],
    ["the FAPI 2.0 profile", { fapi2: true }],
    ["a store that can't list consents", { listsConsents: false }],
  ])("refuses %s", (_name, change) => {
    expect(Option.isSome(configProblem({ ...usable, ...change }))).toBe(true);
  });

  it.live("ends the build", () =>
    Effect.gen(function* () {
      const died = yield* makeOidcProvider({
        config: { fedCm: {}, loginPage: "https://login.test/" },
      }).pipe(Effect.catchDefect((defect) => Effect.succeed(defect)));
      expect(died).toBeInstanceOf(OidcProviderConfigError);
    }),
  );
});

describe("a FedCM sign-in under pairwise subjects", () => {
  it.live("gives the client its own subject, and disconnects by it", () =>
    Effect.gen(function* () {
      const { fedCm, service } = yield* enabled({
        pairwiseSubjects: { secret: Redacted.make("p".repeat(32)) },
      });
      const { client } = yield* Effect.promise(() => registerClient(service));
      const token = yield* fedCm.assertion(signedIn, {
        clientId: client.clientId,
        accountId: user.id,
        origin: ORIGIN,
        nonce: "n",
        fields: [],
        disclosedFields: [],
        autoSelected: false,
      });
      const { sub } = yield* Schema.decodeEffect(
        Schema.fromJsonString(Schema.Struct({ sub: Schema.String })),
      )(Buffer.from(token.split(".")[1] ?? "", "base64url").toString());
      expect(sub).not.toBe(user.id);
      const disconnect = (accountHint: string) =>
        fedCm.disconnect(signedIn, { clientId: client.clientId, accountHint, origin: ORIGIN });
      const refused = yield* Effect.flip(disconnect(user.id));
      expect(refused).toMatchObject({ error: "access_denied" });
      expect(yield* disconnect(sub)).toBe(user.id);
    }),
  );
});

describe("a FedCM grant", () => {
  it.live("keeps what the user granted at each resource", () =>
    Effect.gen(function* () {
      const consents = memoryOidcConsentStore();
      const service = yield* makeOidcProvider({ config: { fedCm: {} }, consents });
      assert(Option.isSome(service.fedCm), "FedCM is on");
      const { client } = yield* Effect.promise(() =>
        registerClient(service, { scope: "openid profile offline_access" }),
      );
      const resources = [{ resource: "https://api.example/mcp", scopes: ["openid"] }];
      yield* consents.upsert({
        userId: user.id,
        clientId: client.clientId,
        scopes: ["openid"],
        resources,
        createdAt: DateTime.makeUnsafe(0),
        updatedAt: DateTime.makeUnsafe(0),
      });
      yield* service.fedCm.value.assertion(signedIn, {
        clientId: client.clientId,
        accountId: user.id,
        origin: ORIGIN,
        nonce: "n",
        fields: ["name"],
        disclosedFields: ["name"],
        autoSelected: false,
      });
      const stored = yield* consents.get(user.id, client.clientId);
      expect(Option.getOrUndefined(stored)).toMatchObject({ claims: ["name"], resources });
    }),
  );
});
