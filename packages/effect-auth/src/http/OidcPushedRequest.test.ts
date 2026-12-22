/**
 * Pushed authorization requests over the wire: `POST /oauth2/par`, then a
 * browser through `/oauth2/authorize` with the `request_uri` alone.
 */
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import { makeServerFixture } from "../client/testing/fixture.ts";
import { generatePKCE } from "../oauth/OAuth.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";

const ISSUER = "https://op.test";
const REDIRECT_URI = "https://rp.test/cb";

const decodePushed = Schema.decodeUnknownSync(
  Schema.Struct({ request_uri: Schema.String, expires_in: Schema.Finite }),
);
const decodeError = Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }));

const serve = (on: boolean) => {
  const { handler } = makeServerFixture({
    oidcProvider: {
      issuer: ISSUER,
      loginPage: `${ISSUER}/login`,
      ...(on && { par: {} }),
      trustedClients: [
        {
          clientId: "rp",
          clientSecret: Redacted.make("rp-secret"),
          name: "RP",
          redirectUris: [REDIRECT_URI],
        },
      ],
    },
  });
  const push = (parameters: Record<string, string>, secret = "rp-secret") =>
    Effect.promise(() =>
      handler(
        new Request(`${ISSUER}/oauth2/par`, {
          method: "POST",
          headers: { authorization: `Basic ${btoa(`rp:${secret}`)}`, origin: "https://rp.test" },
          body: new URLSearchParams(parameters),
        }),
      ),
    );
  const authorize = (query: Record<string, string>) =>
    Effect.promise(() =>
      handler(new Request(`${ISSUER}/oauth2/authorize?${new URLSearchParams(query)}`)),
    );
  return { push, authorize };
};

const wellFormed = Effect.map(generatePKCE.pipe(Effect.provide(testCryptoLayer)), (pkce) => ({
  response_type: "code",
  redirect_uri: REDIRECT_URI,
  scope: "openid",
  max_age: "300",
  code_challenge: pkce.codeChallenge,
  code_challenge_method: "S256",
}));

const errorOf = (answer: Response) =>
  Effect.map(
    Effect.promise(() => answer.json()),
    (body) => decodeError(body).error,
  );

describe("POST /oauth2/par", () => {
  it.live("answers 201 with a request_uri the browser brings to the authorization endpoint", () =>
    Effect.gen(function* () {
      const { authorize, push } = serve(true);
      const answer = yield* push(yield* wellFormed);
      expect(answer.status).toBe(201);
      expect(answer.headers.get("cache-control")).toBe("no-store");
      const pushed = decodePushed(yield* Effect.promise(() => answer.json()));
      expect(pushed.expires_in).toBe(60);

      const { request_uri } = pushed;
      const login = yield* authorize({ client_id: "rp", request_uri });
      expect(login.status).toBe(302);
      expect(login.headers.get("location")).toContain(encodeURIComponent("request_uri="));

      const unknown = yield* authorize({ client_id: "rp", request_uri: `${request_uri}x` });
      expect(unknown.status).toBe(400);
      expect(yield* Effect.promise(() => unknown.text())).toContain("invalid_request_uri");
      expect((yield* authorize({ client_id: "rp" })).status).toBe(400);
    }),
  );

  it.live("answers RFC 6749 errors, no-store", () =>
    Effect.gen(function* () {
      const { push } = serve(true);
      const parameters = yield* wellFormed;
      const wrong = yield* push(parameters, "wrong");
      expect(wrong.status).toBe(401);
      expect(yield* errorOf(wrong)).toBe("invalid_client");
      const nested = yield* push({ ...parameters, request_uri: "urn:x" });
      expect(nested.status).toBe(400);
      expect(nested.headers.get("cache-control")).toBe("no-store");
      expect(yield* errorOf(nested)).toBe("invalid_request");
    }),
  );

  it.live("is a 404 without config.par", () =>
    Effect.gen(function* () {
      expect((yield* serve(false).push(yield* wellFormed)).status).toBe(404);
    }),
  );
});
