import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Equal from "effect/Equal";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import * as ClientIP from "./ClientIP.ts";
import { JwtKeyStore, JwtService } from "./Jwt.ts";
import { parseClaims } from "./OidcClaims.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { safeRedirect } from "./Redirect.ts";
import { decodeSessionCacheCookie, encodeSessionCacheCookie } from "./SessionCookieCache.ts";
import { FUZZ_TIMEOUT_MS, failingJsonSeeds, failingSeeds } from "./testing/Fuzz.ts";
import { memoryJwtKeyStore } from "./testing/MemoryStores.ts";
import { user } from "./testing/OidcProviderFixture.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const jwt = JwtService.layer({ issuer: "https://idp.test", audience: "api" }).pipe(
  Layer.provide(Layer.merge(Layer.succeed(JwtKeyStore, memoryJwtKeyStore()), testCryptoLayer)),
);

const isAddress = (header: string) => (config: ClientIP.TrustedProxyConfig) =>
  Option.match(
    ClientIP.resolveClientIP(
      { headers: { "x-forwarded-for": header }, remoteAddress: Option.some("10.0.0.9") },
      config,
    ),
    {
      onNone: () => true,
      onSome: (ip) => /^[0-9a-f:.]+$/.test(ip) && ClientIP.rateLimitAddressKey(ip) !== "",
    },
  );

describe("mutated credentials", () => {
  it.effect(
    "a JWT that verifies carries the claims that were signed",
    () =>
      Effect.gen(function* () {
        const service = yield* JwtService;
        const { token } = yield* service.sign(user, { role: "reader" });
        const claims = yield* service.verify(token);
        expect(
          yield* failingSeeds([token], (mutant) =>
            Effect.map(service.verify(mutant), (verified) => Equal.equals(verified, claims)),
          ),
        ).toEqual([]);
      }).pipe(Effect.provide(jwt)),
    FUZZ_TIMEOUT_MS,
  );

  it.effect.each([false, true])(
    "a cached-session cookie, encrypted: %s",
    (encrypt) =>
      Effect.gen(function* () {
        const at = DateTime.makeUnsafe(0);
        const cache = {
          maxAge: 300_000,
          secret: Redacted.make("0f3c9a7e5b1d42c8a6e9f0b3d7c1a5e8"),
          version: "",
          encrypt,
        };
        const session = {
          id: "s1",
          userId: user.id,
          expiresAt: DateTime.makeUnsafe(3_600_000),
          createdAt: at,
          lastActivityAt: at,
          attributes: {},
        };
        const cookie = Option.getOrElse(
          yield* encodeSessionCacheCookie({ session, user }, cache, 0, "s1"),
          () => "",
        );
        const decode = (text: string) => decodeSessionCacheCookie(text, cache, 0, "s1");
        expect(Option.isSome(yield* decode(cookie))).toBe(true);
        expect(
          yield* failingSeeds([cookie], (mutant) =>
            Effect.map(decode(mutant), (read) => mutant === cookie || Option.isNone(read)),
          ),
        ).toEqual([]);
      }).pipe(PlatformCrypto.provide),
    FUZZ_TIMEOUT_MS,
  );
});

describe("mutated request values", () => {
  it.effect(
    "a redirect target stays on the origin",
    () =>
      Effect.gen(function* () {
        const origin = "https://app.test";
        const targets = [
          "/dash?a=1#x",
          "//evil.test/x",
          "/\\evil.test",
          "https://evil.test/",
          "/./x/../y",
        ] as const;
        expect(
          yield* failingSeeds(targets, (target) =>
            Effect.sync(
              () => new URL(safeRedirect(target, "/"), `${origin}/a/b`).origin === origin,
            ),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );

  it.effect(
    "a forwarded client address is an address",
    () =>
      Effect.gen(function* () {
        const configs: ReadonlyArray<ClientIP.TrustedProxyConfig> = [
          { hopCount: 1 },
          { hopCount: 2 },
          { trustedProxyCidrs: ["10.0.0.0/8", "::1/128"] },
          { trustedHeader: "x-forwarded-for" },
        ];
        const headers = [
          "203.0.113.7, 10.0.0.1",
          "2001:db8::1, ::ffff:10.0.0.2",
          '"[2001:db8::1]:443"',
          "1.2.3.4:80,fe80::1%eth0",
        ] as const;
        expect(
          yield* failingSeeds(headers, (header) =>
            Effect.sync(() => configs.every(isAddress(header))),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );

  it.effect(
    "an OIDC claims parameter asks for no scope the client may not",
    () =>
      Effect.gen(function* () {
        const claims = {
          userinfo: { email: { essential: true }, phone_number: null },
          id_token: { sub: { value: "u1" }, acr: { essential: true, values: ["a"] } },
        };
        expect(
          yield* failingJsonSeeds([claims], (mutant) =>
            Effect.sync(() =>
              Option.match(
                parseClaims(encodeJson(mutant), (scope) => scope !== "phone"),
                {
                  onNone: () => true,
                  onSome: ({ idToken, userinfo }) =>
                    ![...idToken, ...userinfo].includes("phone_number"),
                },
              ),
            ),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});
