/** `response_mode=form_post` over the wire, and the page that posts it. */
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import { Digest } from "effect/crypto";
import { Base64 } from "effect/encoding";
import { HttpServerResponse } from "effect/http";
import { describe, expect } from "vite-plus/test";
import { makeServerFixture } from "../client/testing/fixture.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { formPostResponse, SCRIPT } from "./FormPost.ts";

const ISSUER = "https://op.test";
const REDIRECT_URI = "https://rp.test/cb";

const { handler } = makeServerFixture({
  oidcProvider: {
    issuer: ISSUER,
    loginPage: `${ISSUER}/login`,
    formPostResponseMode: true,
    trustedClients: [{ clientId: "rp", name: "RP", redirectUris: [REDIRECT_URI] }],
  },
});

describe("response_mode=form_post", () => {
  it.live("answers with a page that posts the response, never a redirect", () =>
    Effect.gen(function* () {
      const query = new URLSearchParams({
        client_id: "rp",
        redirect_uri: REDIRECT_URI,
        response_type: "code",
        response_mode: "form_post",
        scope: "openid",
        prompt: "none",
        state: `"><script>alert(1)</script>`,
      });
      const answer = yield* Effect.promise(() =>
        handler(new Request(`${ISSUER}/oauth2/authorize?${query}`)),
      );
      expect(answer.status).toBe(200);
      expect(answer.headers.get("location")).toBeNull();
      expect(answer.headers.get("content-type")).toContain("text/html");
      expect(answer.headers.get("cache-control")).toBe("no-store");
      const page = yield* Effect.promise(() => answer.text());
      expect(page).toContain(`<form method="post" action="${REDIRECT_URI}">`);
      expect(page).toContain(`name="error" value="login_required"`);
      expect(page).toContain("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;");
      expect(page).not.toContain("<script>alert");
    }),
  );

  it.effect("the page's policy admits its own script", () =>
    Effect.gen(function* () {
      const digest = yield* Digest.Digest;
      const hash = yield* digest.digest(Digest.sha256, new TextEncoder().encode(SCRIPT));
      const page = HttpServerResponse.toWeb(formPostResponse({ action: REDIRECT_URI, fields: {} }));
      expect(page.headers.get("content-security-policy")).toContain(
        `script-src 'sha256-${Base64.encode(hash)}'`,
      );
    }).pipe(Effect.provide(testCryptoLayer)),
  );
});
