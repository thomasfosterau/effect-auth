/** The redirects an OIDC provider answers with to its own endpoints. */
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import { describe, expect } from "vite-plus/test";
import { makeServerFixture } from "../client/testing/fixture.ts";

const ORIGIN = "https://op.test";
const REQUEST = {
  client_id: "rp",
  redirect_uri: "https://rp.test/cb",
  response_type: "code",
  scope: "openid",
  state: "s",
};

const providerAt = (prefix: string) => {
  const issuer = `${ORIGIN}${prefix}`;
  const { handler } = makeServerFixture({
    prefix,
    oidcProvider: {
      issuer,
      loginPage: `${ORIGIN}/login`,
      trustedClients: [{ clientId: "rp", name: "RP", redirectUris: [REQUEST.redirect_uri] }],
    },
  });
  const post = (path: string) =>
    Effect.promise(() =>
      handler(
        new Request(`${ORIGIN}${path}`, {
          method: "POST",
          headers: { origin: ORIGIN },
          body: new URLSearchParams(REQUEST),
        }),
      ),
    );
  const get = (path: string) =>
    Effect.promise(() =>
      handler(new Request(`${ORIGIN}${path}?${new URLSearchParams(REQUEST).toString()}`)),
    );
  return { get, post };
};

/** Where a browser goes from an answer of `path`. */
const target = (response: Response, path: string) =>
  new URL(response.headers.get("location") ?? "", `${ORIGIN}${path}`);

describe("the OIDC provider's redirects to itself", () => {
  it.live.each<readonly [string, string, string]>([
    ["", "/oauth2/authorize", "/oauth2/authorize"],
    ["/api/auth", "/api/auth/oauth2/authorize", "/api/auth/oauth2/authorize"],
    // The router ignores a repeated slash; a browser reads two as a host.
    ["", "//oauth2/authorize", "/oauth2/authorize"],
  ])("a form posted under %j to %s", ([prefix, path, expected]) =>
    Effect.gen(function* () {
      const answer = yield* providerAt(prefix).post(path);
      expect(answer.status).toBe(303);
      const location = target(answer, path);
      expect(location.origin).toBe(ORIGIN);
      expect(location.pathname).toBe(expected);
      expect(location.searchParams.get("state")).toBe("s");
    }),
  );

  it.live("the login page resumes the request under the mount prefix", () =>
    Effect.gen(function* () {
      const path = "/api/auth/oauth2/authorize";
      const login = target(yield* providerAt("/api/auth").get(path), path);
      expect(login.pathname).toBe("/login");
      const resumed = login.searchParams.get("redirect_to") ?? "";
      expect(resumed.startsWith(`${path}?`)).toBe(true);
      expect(new URL(resumed, ORIGIN).searchParams.get("client_id")).toBe("rp");
    }),
  );
});
