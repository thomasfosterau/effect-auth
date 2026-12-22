/**
 * The machine grants over the wire: `POST /oauth2/token`, and a resource server
 * elsewhere that learns whom each token acts for by introspection.
 */
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import { FetchHttpClient } from "effect/http";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import { makeServerFixture } from "../client/testing/fixture.ts";
import * as Policy from "../Policy.ts";
import { AccessTokenVerifier } from "./ResourceServer.ts";

const ISSUER = "https://op.test";
const API = "https://api.test";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";

const decodeAnswer = Schema.decodeUnknownSync(
  Schema.Struct({
    access_token: Schema.String,
    issued_token_type: Schema.optional(Schema.String),
  }),
);

describe("machine grants over HTTP", () => {
  it.live("issues, exchanges and introspects a client's own token", () =>
    Effect.gen(function* () {
      const server = makeServerFixture({
        oidcProvider: {
          issuer: ISSUER,
          loginPage: `${ISSUER}/login`,
          resources: [{ uri: API, scopes: ["read"] }],
          introspection: { clients: ["service"] },
          tokenExchangePolicy: Policy.permit({ id: "any" }),
          trustedClients: [
            {
              clientId: "service",
              clientSecret: Redacted.make("service-secret"),
              name: "Service",
              redirectUris: [],
              grantTypes: ["client_credentials", EXCHANGE],
            },
          ],
        },
      });
      const post = (body: Record<string, string>) =>
        Effect.promise(async () => {
          const answer = await server.handler(
            new Request(`${ISSUER}/oauth2/token`, {
              method: "POST",
              headers: { authorization: `Basic ${btoa("service:service-secret")}` },
              body: new URLSearchParams(body),
            }),
          );
          expect(answer.status).toBe(200);
          return decodeAnswer(await answer.json());
        });

      const own = yield* post({ grant_type: "client_credentials", resource: API, scope: "read" });
      const exchanged = yield* post({
        grant_type: EXCHANGE,
        subject_token: own.access_token,
        subject_token_type: ACCESS_TOKEN,
        actor_token: own.access_token,
        actor_token_type: ACCESS_TOKEN,
        audience: API,
      });
      expect(exchanged.issued_token_type).toBe(ACCESS_TOKEN);

      const verifier = yield* AccessTokenVerifier.pipe(
        Effect.provide(
          AccessTokenVerifier.layerIntrospection({
            endpoint: `${ISSUER}/oauth2/introspect`,
            clientId: "service",
            clientSecret: Redacted.make("service-secret"),
          }).pipe(
            Layer.provide(FetchHttpClient.layer),
            Layer.provide(
              Layer.succeed(FetchHttpClient.Fetch, (input, init) =>
                server.handler(new Request(input, init)),
              ),
            ),
          ),
        ),
      );
      const seen = yield* verifier.verify(exchanged.access_token, {
        resource: API,
        method: "GET",
        url: API,
      });
      expect(Option.isNone(seen.userId)).toBe(true);
      expect(seen).toMatchObject({ clientId: "service", scopes: ["read"] });
      expect(Option.getOrUndefined(seen.act)).toEqual({ sub: "service" });
    }),
  );
});
