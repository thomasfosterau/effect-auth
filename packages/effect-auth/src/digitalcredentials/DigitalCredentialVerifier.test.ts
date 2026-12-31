import * as Array from "effect/Array";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Scope from "effect/Scope";
import * as TestClock from "effect/testing/TestClock";
import { Base64Url } from "effect/encoding";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import * as CryptoProfile from "../CryptoProfile.ts";
import { memoryOidcJwtReplayStore, OidcJwtReplayStore } from "../OidcProvider.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { atTestEpoch, TEST_EPOCH } from "../testing/TestEpoch.ts";
import {
  answerIso,
  answerOpenid4vp,
  answerText,
  deviceResponse,
  disclosureOf,
  issueMdoc,
  issueSdJwt,
  makeTestHolder,
  makeTestIssuer,
  type MdocOptions,
  presentSdJwt,
  type SdJwtOptions,
  type TestIssuer,
} from "../testing/TestWallet.ts";
import { basicConstraints, keyUsage } from "../testing/X509Builder.ts";
import * as Cbor from "./Cbor.ts";
import * as DigitalCredentials from "./index.ts";

const ORIGIN = "https://app.example";
const DAY = 24 * 60 * 60 * 1000;
const NS = DigitalCredentials.MDL_NAMESPACE;
const TEST = { purpose: "test" };

const licence = DigitalCredentials.mdocCredential({
  id: "mdl",
  doctype: DigitalCredentials.MDL_DOCTYPE,
  claims: [[NS, "family_name"], { path: [NS, "age_over_18"], values: [true] }],
});
const identityCard = DigitalCredentials.sdJwtVcCredential({
  id: "pid",
  types: ["https://credentials.example/pid"],
  claims: [["given_name"], { path: ["age_over_18"], values: [true] }],
});

const configFor = (
  issuer: TestIssuer,
  revocation: DigitalCredentials.CredentialRevocation = "none",
): DigitalCredentials.DigitalCredentialVerifierConfig => ({
  origins: [ORIGIN, "https://admin.example"],
  formats: [
    DigitalCredentials.mdoc({
      issuers: [{ id: "utopia", certificates: [issuer.root] }],
      revocation,
    }),
    DigitalCredentials.sdJwtVc({
      issuers: [
        {
          id: "example",
          issuer: "https://issuer.example",
          certificates: [issuer.root],
          jwks: [issuer.jwk],
        },
      ],
      revocation,
    }),
  ],
  requests: { age: { credentials: [licence, identityCard] } },
});

const verifierLayer = (config: DigitalCredentials.DigitalCredentialVerifierConfig) =>
  DigitalCredentials.DigitalCredentialVerifier.layer(config).pipe(
    Layer.provide(Layer.sync(OidcJwtReplayStore, memoryOidcJwtReplayStore)),
    Layer.provide(testCryptoLayer),
  );

/** A verifier trusting a fresh issuer, whose clock stands at the test epoch. */
const setup = (
  options: {
    readonly revocation?: DigitalCredentials.CredentialRevocation;
    readonly issuer?: TestIssuer;
  } = {},
) =>
  Effect.gen(function* () {
    yield* atTestEpoch;
    const issuer = options.issuer ?? (yield* makeTestIssuer(TEST_EPOCH));
    const context = yield* Effect.orDie(
      Layer.build(verifierLayer(configFor(issuer, options.revocation))),
    );
    const verifier = yield* Effect.provide(DigitalCredentials.DigitalCredentialVerifier, context);
    const begun = yield* verifier.begin("age", TEST);
    const [openid4vp, iso] = begun.requests;
    if (iso === undefined) return yield* Effect.die("the request offers no ISO protocol");

    return { issuer, verifier, begun, openid4vp, iso };
  });

type Setup = Effect.Success<ReturnType<typeof setup>>;

const reasonOf = <A, R>(
  self: Effect.Effect<A, { readonly _tag: string; readonly reason?: string }, R>,
): Effect.Effect<string, A, R> =>
  Effect.map(Effect.flip(self), (error) => error.reason ?? error._tag);

const run = <A, E>(
  self: Effect.Effect<A, E, Layer.Success<typeof testCryptoLayer> | Scope.Scope>,
) => Effect.provide(Effect.scoped(self), testCryptoLayer);

const LICENCE = { family_name: "Lovelace", age_over_18: true, portrait: "secret" };
const CARD = { given_name: "Ada", age_over_18: true, address: "secret" };
const SHOWN = { origin: ORIGIN };

/** Present an mdoc over ISO 18013-7. */
const presentLicence = (
  { issuer, verifier, begun, iso }: Setup,
  options: {
    readonly issue?: Partial<MdocOptions>;
    readonly from?: TestIssuer;
    readonly present?: Partial<Parameters<typeof deviceResponse>[2]>;
    readonly sealedFor?: string;
  } = {},
) =>
  Effect.gen(function* () {
    const mdoc = yield* issueMdoc(options.from ?? issuer, { elements: LICENCE, ...options.issue });
    const response = deviceResponse(mdoc, iso, { ...SHOWN, ...options.present });
    return yield* verifier.complete(
      begun.state,
      answerIso(iso, options.sealedFor ?? ORIGIN, response),
      TEST,
    );
  });

/** Present an SD-JWT VC over OpenID4VP. */
const presentCard = (
  { issuer, verifier, begun, openid4vp }: Setup,
  options: {
    readonly issue?: Partial<SdJwtOptions>;
    readonly from?: TestIssuer;
    readonly present?: Partial<Parameters<typeof presentSdJwt>[2]>;
  } = {},
) =>
  Effect.gen(function* () {
    const card = yield* issueSdJwt(options.from ?? issuer, { claims: CARD, ...options.issue });
    return yield* verifier.complete(
      begun.state,
      answerOpenid4vp(
        openid4vp,
        "pid",
        presentSdJwt(card, openid4vp, { ...SHOWN, now: TEST_EPOCH, ...options.present }),
      ),
      TEST,
    );
  });

describe("a verified presentation", () => {
  it.effect("carries the claims the policy names and none the wallet adds", () =>
    run(
      Effect.gen(function* () {
        const { credential } = yield* presentLicence(yield* setup());
        expect(credential).toMatchObject({ id: "mdl", issuerId: "utopia" });
        expect(credential.claims).toEqual([
          { path: [NS, "family_name"], value: "Lovelace" },
          { path: [NS, "age_over_18"], value: true },
        ]);
        const card = yield* presentCard(yield* setup(), { issue: { certificate: true } });
        expect(card.credential.claims).toEqual([
          { path: ["given_name"], value: "Ada" },
          { path: ["age_over_18"], value: true },
        ]);
        expect(card.credential.validUntil).toEqual(
          Option.some(DateTime.makeUnsafe(TEST_EPOCH + 30 * DAY)),
        );
      }),
    ),
  );

  it.effect("needs only the claims asked for to be disclosed", () =>
    run(
      Effect.gen(function* () {
        const shown = ["family_name", "given_name", "age_over_18"];
        const present = { disclose: shown };
        yield* presentLicence(yield* setup(), { present });
        yield* presentCard(yield* setup(), { present });
      }),
    ),
  );

  it.effect("may be an mdoc over OpenID4VP", () =>
    run(
      Effect.gen(function* () {
        const { issuer, verifier, begun, openid4vp } = yield* setup();
        const mdoc = yield* issueMdoc(issuer, { elements: LICENCE });
        const answer = answerOpenid4vp(
          openid4vp,
          "mdl",
          Base64Url.encode(deviceResponse(mdoc, openid4vp, SHOWN)),
        );
        const { credential } = yield* verifier.complete(begun.state, answer, TEST);
        expect(credential.format).toBe("mso_mdoc");
      }),
    ),
  );
});

describe("the request", () => {
  it.effect("asks for the policy's claims, saying which are kept", () =>
    run(
      Effect.gen(function* () {
        const { openid4vp, begun } = yield* setup();
        expect(openid4vp.data["dcql_query"]).toEqual({
          credentials: [
            {
              id: "mdl",
              format: "mso_mdoc",
              meta: { doctype_value: DigitalCredentials.MDL_DOCTYPE },
              claims: [
                { path: [NS, "family_name"], intent_to_retain: false },
                { path: [NS, "age_over_18"], values: [true], intent_to_retain: false },
              ],
            },
            {
              id: "pid",
              format: "dc+sd-jwt",
              meta: { vct_values: ["https://credentials.example/pid"] },
              claims: [{ path: ["given_name"] }, { path: ["age_over_18"], values: [true] }],
            },
          ],
          credential_sets: [{ options: [["mdl"], ["pid"]] }],
        });
        expect(begun.expiresAt).toEqual(DateTime.makeUnsafe(TEST_EPOCH + 5 * 60_000));
      }),
    ),
  );

  it.effect("never repeats a nonce or a key", () =>
    run(
      Effect.gen(function* () {
        const { verifier, openid4vp } = yield* setup();
        const again = Array.headNonEmpty((yield* verifier.begin("age", TEST)).requests);
        expect(again.data["nonce"]).not.toBe(openid4vp.data["nonce"]);
        expect(again.data["client_metadata"]).not.toEqual(openid4vp.data["client_metadata"]);
      }),
    ),
  );

  it.effect("is refused for an unknown policy and for a page that may not ask", () =>
    run(
      Effect.gen(function* () {
        const { verifier } = yield* setup();
        expect(yield* reasonOf(verifier.begin("everything", TEST))).toBe("request");
        expect(
          yield* reasonOf(verifier.begin("age", { ...TEST, origin: "https://evil.example" })),
        ).toBe("request");
      }),
    ),
  );
});

describe("the state", () => {
  it.effect("is good once, whether or not the first answer verified", () =>
    run(
      Effect.gen(function* () {
        const good = yield* setup();
        yield* presentCard(good);
        expect(yield* reasonOf(presentCard(good))).toBe("state");
        const failed = yield* setup();
        yield* Effect.flip(presentCard(failed, { present: { origin: "https://evil.example" } }));
        expect(yield* reasonOf(presentCard(failed))).toBe("state");
      }),
    ),
  );

  it.effect("is refused once expired", () =>
    run(
      Effect.gen(function* () {
        const held = yield* setup();
        yield* TestClock.adjust("5 minutes");
        expect(yield* reasonOf(presentCard(held))).toBe("state");
      }),
    ),
  );

  it.effect("serves only the purpose and the user it was made for", () =>
    run(
      Effect.gen(function* () {
        const { verifier, openid4vp } = yield* setup();
        const { state } = yield* verifier.begin("age", { purpose: "link", userId: "ada" });
        const answer = answerOpenid4vp(openid4vp, "pid", "");
        const refused = (expected: DigitalCredentials.PresentationPurpose) =>
          reasonOf(verifier.complete(state, answer, expected));
        expect(yield* refused({ purpose: "sign-in", userId: "ada" })).toBe("state");
        expect(yield* refused({ purpose: "link", userId: "eve" })).toBe("state");
        expect(yield* refused({ purpose: "link" })).toBe("state");
        // None of those spent it: only the ciphertext is wrong now.
        expect(yield* refused({ purpose: "link", userId: "ada" })).toBe("decryption");
      }),
    ),
  );

  it.effect("must be one this server sealed", () =>
    run(
      Effect.gen(function* () {
        const { verifier, begun, openid4vp } = yield* setup();
        const answer = answerOpenid4vp(openid4vp, "pid", "");
        const refused = (state: string) => reasonOf(verifier.complete(state, answer, TEST));
        expect(yield* refused(`${begun.state.slice(0, -4)}AAAA`)).toBe("state");
        // An unsealed state is never read as a legacy plaintext.
        expect(
          yield* refused(
            `{"nonce":"n","key":"AA","request":"age","origin":"${ORIGIN}","purpose":"test","expiresAt":9e15}`,
          ),
        ).toBe("state");
      }),
    ),
  );
});

describe("the response", () => {
  it.effect("must be encrypted to this request's key", () =>
    run(
      Effect.gen(function* () {
        const { verifier, begun, issuer } = yield* setup();
        const other = yield* verifier.begin("age", TEST);
        const card = yield* issueSdJwt(issuer, { claims: CARD });
        const theirs = Array.headNonEmpty(other.requests);
        const presented = presentSdJwt(card, theirs, { ...SHOWN, now: TEST_EPOCH });
        expect(
          yield* reasonOf(
            verifier.complete(begun.state, answerOpenid4vp(theirs, "pid", presented), TEST),
          ),
        ).toBe("decryption");
      }),
    ),
  );

  it.effect.each([
    ["another protocol", { protocol: "openid4vp-v1-signed", data: { response: "" } }, "protocol"],
    ["no response", { protocol: "openid4vp-v1-unsigned", data: {} }, "protocol"],
    ["no ISO response", { protocol: "org-iso-mdoc", data: {} }, "protocol"],
    ["bad CBOR", { protocol: "org-iso-mdoc", data: { response: "AAAA" } }, "protocol"],
    ["a JWS", { protocol: "openid4vp-v1-unsigned", data: { response: "a.b.c" } }, "decryption"],
  ] as const)("is refused with %s", ([, answer, reason]) =>
    run(
      Effect.gen(function* () {
        const { verifier, begun } = yield* setup();
        expect(yield* reasonOf(verifier.complete(begun.state, answer, TEST))).toBe(reason);
      }),
    ),
  );

  it.effect.each([
    ["no vp_token", {}],
    ["two credentials", { vp_token: { pid: ["a"], mdl: ["b"] } }],
    ["two presentations", { vp_token: { pid: ["a", "b"] } }],
    ["an unknown query", { vp_token: { other: ["a"] } }],
    ["a presentation that is no string", { vp_token: { pid: [{}] } }],
  ] as const)("is refused with %s", ([, payload]) =>
    run(
      Effect.gen(function* () {
        const { verifier, begun, openid4vp } = yield* setup();
        const answer = answerOpenid4vp(openid4vp, "pid", "", payload);
        expect(yield* reasonOf(verifier.complete(begun.state, answer, TEST))).toBe("protocol");
      }),
    ),
  );
});

const EVIL = "https://evil.example";
const DATE_STATUS = Cbor.map([[Cbor.text("status_list"), Cbor.int(4)]]);

describe("an mdoc is refused", () => {
  it.effect.each([
    ["bound to another origin", { present: { origin: EVIL } }, "device-binding"],
    ["encrypted under another origin", { sealedFor: EVIL }, "decryption"],
    ["signed by another key", { present: { holder: makeTestHolder() } }, "device-binding"],
    ["with a device MAC", { present: { deviceAuth: "mac" } }, "device-binding"],
    ["with a claim withheld", { present: { disclose: ["family_name"] } }, "claims"],
    [
      "with a value not accepted",
      { issue: { elements: { ...LICENCE, age_over_18: false } } },
      "claims",
    ],
    ["of another type", { issue: { doctype: "org.example.other" } }, "format"],
    ["expired", { issue: { validUntil: TEST_EPOCH - 60_000 } }, "expired"],
    ["not valid yet", { issue: { validFrom: TEST_EPOCH + 61_000 } }, "not-yet-valid"],
    ["signed outside its certificate's life", { issue: { signed: 0 } }, "untrusted"],
    ["with a guessable digest", { issue: { randomBytes: 15 } }, "malformed"],
    ["with two documents", { present: { copies: 2 } }, "format"],
    ["with an error status", { present: { status: 10 } }, "format"],
    [
      "with a changed element",
      {
        present: {
          // The last byte is the end of the element's value.
          tamper: (item: Uint8Array) =>
            item.with(item.length - 1, item.at(-1) === 0xf5 ? 0xf4 : 0x21),
        },
      },
      "digest",
    ],
  ] as const)("%s", ([, options, reason]) =>
    run(
      Effect.gen(function* () {
        expect(yield* reasonOf(presentLicence(yield* setup(), options))).toBe(reason);
      }),
    ),
  );

  it.effect("from an issuer outside the trust list", () =>
    run(
      Effect.gen(function* () {
        const from = yield* makeTestIssuer(TEST_EPOCH);
        expect(yield* reasonOf(presentLicence(yield* setup(), { from }))).toBe("untrusted");
      }),
    ),
  );

  it.effect("under a certificate that is no document signer's", () =>
    run(
      Effect.gen(function* () {
        const issuer = yield* makeTestIssuer(TEST_EPOCH, {
          leafExtensions: [basicConstraints(false), keyUsage(0)],
        });
        expect(yield* reasonOf(presentLicence(yield* setup({ issuer })))).toBe("untrusted");
        const caIssuer = yield* makeTestIssuer(TEST_EPOCH, {
          leafExtensions: [basicConstraints(true), keyUsage(0, 5)],
        });
        expect(yield* reasonOf(presentLicence(yield* setup({ issuer: caIssuer })))).toBe(
          "untrusted",
        );
      }),
    ),
  );
});

describe("an SD-JWT VC is refused", () => {
  const stranger = makeTestHolder();
  const undigested = disclosureOf("is_admin", true);
  it.effect.each([
    ["for another audience", { present: { origin: EVIL } }, "audience"],
    ["for another nonce", { present: { proof: { nonce: "replayed" } } }, "nonce"],
    ["without key binding", { present: { keyBinding: false } }, "device-binding"],
    ["signed by another key", { present: { holder: stranger } }, "device-binding"],
    ["over another presentation", { present: { proof: { sd_hash: "AA" } } }, "device-binding"],
    [
      "with an old proof",
      { present: { proof: { iat: TEST_EPOCH / 1000 - 361 } } },
      "device-binding",
    ],
    ["with an undated proof", { present: { proof: { iat: "now" } } }, "device-binding"],
    ["with another token's type", { present: { proofHeader: { typ: "JWT" } } }, "device-binding"],
    ["with no holder key", { issue: { open: { cnf: {} } } }, "device-binding"],
    ["with a claim withheld", { present: { disclose: ["given_name"] } }, "claims"],
    ["with a value not accepted", { issue: { claims: { ...CARD, age_over_18: false } } }, "claims"],
    [
      "with a claim the issuer did not sign",
      { present: { extraDisclosures: [undigested.encoded] } },
      "digest",
    ],
    ["with an unreadable disclosure", { present: { extraDisclosures: ["AAAA"] } }, "malformed"],
    [
      "with a disclosed claim that must be open",
      { issue: { claims: { ...CARD, status: {} } } },
      "malformed",
    ],
    ["with a claim disclosed twice", { issue: { open: { given_name: "Grace" } } }, "malformed"],
    [
      "of another type",
      { issue: { open: { vct: "https://credentials.example/other" } } },
      "format",
    ],
    ["that is a plain JWT", { issue: { header: { typ: "JWT" } } }, "format"],
    ["unsigned", { issue: { header: { alg: "none" } } }, "algorithm"],
    ["with an unknown digest", { issue: { open: { _sd_alg: "md5" } } }, "algorithm"],
    ["expired", { issue: { open: { exp: TEST_EPOCH / 1000 - 60 } } }, "expired"],
    ["not valid yet", { issue: { open: { nbf: TEST_EPOCH / 1000 + 61 } } }, "not-yet-valid"],
    ["with an unreadable expiry", { issue: { open: { exp: "never" } } }, "malformed"],
    ["from an unknown issuer", { issue: { open: { iss: EVIL } } }, "untrusted"],
    [
      "under a certificate of another issuer's name",
      { issue: { certificate: true, open: { iss: EVIL } } },
      "untrusted",
    ],
    ["with an unreadable chain", { issue: { header: { x5c: ["!"] } } }, "malformed"],
  ] as const)("%s", ([, options, reason]) =>
    run(
      Effect.gen(function* () {
        expect(yield* reasonOf(presentCard(yield* setup(), options))).toBe(reason);
      }),
    ),
  );

  it.effect("signed by a key outside the trust list", () =>
    run(
      Effect.gen(function* () {
        const from = yield* makeTestIssuer(TEST_EPOCH);
        const held = yield* setup();
        expect(yield* reasonOf(presentCard(held, { from }))).toBe("signature");
        const certified = yield* setup();
        expect(
          yield* reasonOf(presentCard(certified, { from, issue: { certificate: true } })),
        ).toBe("untrusted");
      }),
    ),
  );
});

describe("nested disclosures", () => {
  it.effect("are put back where their digests stand", () =>
    run(
      Effect.gen(function* () {
        const inner = disclosureOf("country", "UT");
        const held = yield* setup();
        const issue = { claims: { ...CARD, address: { _sd: [inner.digest], city: "X" } } };
        yield* presentCard(held, { issue, present: { extraDisclosures: [inner.encoded] } });
        // The inner disclosure alone, without the one that holds its digest.
        const orphan = yield* setup();
        expect(
          yield* reasonOf(
            presentCard(orphan, {
              issue,
              present: {
                disclose: ["given_name", "age_over_18"],
                extraDisclosures: [inner.encoded],
              },
            }),
          ),
        ).toBe("digest");
      }),
    ),
  );
});

/** JSON nested `levels` deep. */
const nest = (levels: number) => `${"[".repeat(levels)}1${"]".repeat(levels)}`;

describe("JSON nested past any credential", () => {
  it.effect("is refused like any other wrong answer", () =>
    run(
      Effect.gen(function* () {
        const deep = nest(20000);
        const disclosure = Base64Url.encode(`["salt","given_name",${deep}]`);
        expect(
          yield* reasonOf(
            presentCard(yield* setup(), { present: { extraDisclosures: [disclosure] } }),
          ),
        ).toBe("digest");
        const { verifier, begun, openid4vp } = yield* setup();
        const token = `${Base64Url.encode('{"alg":"ES256","typ":"dc+sd-jwt"}')}.${Base64Url.encode(`{"a":${deep}}`)}.AA~`;
        expect(
          yield* reasonOf(
            verifier.complete(begun.state, answerOpenid4vp(openid4vp, "pid", token), TEST),
          ),
        ).toBe("format");
        const other = yield* setup();
        const answer = answerText(other.openid4vp, `{"vp_token":${deep}}`);
        expect(yield* reasonOf(other.verifier.complete(other.begun.state, answer, TEST))).toBe(
          "protocol",
        );
      }),
    ),
  );
});

const judge = (
  certificate: DigitalCredentials.CredentialStatus,
  credential: DigitalCredentials.CredentialStatus,
): DigitalCredentials.CredentialRevocation => ({
  certificate: () => Effect.succeed(certificate),
  credential: () => Effect.succeed(credential),
});

describe("revocation", () => {
  it.effect("is asked about the issuer's certificate and the credential's status", () =>
    run(
      Effect.gen(function* () {
        const status = { issue: { status: DATE_STATUS } };
        const open = { issue: { open: { status: { status_list: 4 } }, certificate: true } };
        const outcome = (revocation: DigitalCredentials.CredentialRevocation, withStatus = true) =>
          Effect.all(
            [
              reasonOf(
                Effect.flatMap(setup({ revocation }), (held) =>
                  presentLicence(held, withStatus ? status : {}),
                ),
              ),
              reasonOf(
                Effect.flatMap(setup({ revocation }), (held) =>
                  presentCard(held, withStatus ? open : { issue: { certificate: true } }),
                ),
              ),
            ],
            { concurrency: 1 },
          );
        expect(yield* outcome(judge("revoked", "good"))).toEqual(["revoked", "revoked"]);
        expect(yield* outcome(judge("good", "revoked"))).toEqual(["revoked", "revoked"]);
        expect(yield* outcome(judge("good", "unknown"))).toEqual([
          "revocation-unknown",
          "revocation-unknown",
        ]);
        const held = yield* setup({ revocation: judge("good", "good") });
        yield* presentLicence(held, status);
        // A credential that states no status has none to judge.
        yield* presentCard(yield* setup({ revocation: judge("good", "revoked") }));
      }),
    ),
  );
});

const problem = (
  change: (
    config: DigitalCredentials.DigitalCredentialVerifierConfig,
    issuer: TestIssuer,
  ) => DigitalCredentials.DigitalCredentialVerifierConfig,
) =>
  Effect.gen(function* () {
    const issuer = yield* makeTestIssuer(TEST_EPOCH);
    return yield* reasonOf(Layer.build(verifierLayer(change(configFor(issuer), issuer))));
  });

const issuers = (
  list: (issuer: TestIssuer) => Array.NonEmptyReadonlyArray<DigitalCredentials.SdJwtVcIssuer>,
) =>
  problem((config, issuer) => ({
    ...config,
    formats: [
      DigitalCredentials.sdJwtVc({ issuers: list(issuer), revocation: "none" }),
      DigitalCredentials.mdoc({
        issuers: [{ id: "utopia", certificates: [issuer.root] }],
        revocation: "none",
      }),
    ],
  }));

const only = (
  credential: DigitalCredentials.CredentialRequest,
): DigitalCredentials.DigitalCredentialVerifierConfig["requests"] => ({
  age: { credentials: [credential] },
});

describe("the configuration", () => {
  it.effect.each([
    ["an origin with a path", { origins: [`${ORIGIN}/login`] }],
    [
      "a policy with two credentials of one id",
      { requests: { age: { credentials: [licence, licence] } } },
    ],
    ["a policy of a format nothing verifies", { requests: only({ ...licence, format: "jwt_vc" }) }],
    ["an id DCQL refuses", { requests: only({ ...licence, id: "m d l" }) }],
    ["an empty claim path", { requests: only({ ...identityCard, claims: [{ path: [] }] }) }],
    [
      "an mdoc path that names no element",
      { requests: only({ ...licence, claims: [{ path: [NS] }] }) },
    ],
    [
      "an account claim the policy does not ask for",
      { requests: only({ ...licence, account: { subject: [[NS, "document_number"]] } }) },
    ],
  ] as const)("refuses %s", ([, change]) =>
    run(
      Effect.gen(function* () {
        expect(yield* problem((config) => ({ ...config, ...change }))).toBe("config");
      }),
    ),
  );

  it.effect("refuses a trust list that cannot work", () =>
    run(
      Effect.gen(function* () {
        expect(yield* issuers(() => [{ id: "a" }])).toBe("config");
        expect(yield* issuers(({ jwk }) => [{ id: "a", jwks: [jwk] }])).toBe("config");
        expect(yield* issuers(() => [{ id: "a", certificates: ["nonsense"] }])).toBe("config");
        expect(yield* issuers(({ root }) => [{ id: "", certificates: [root] }])).toBe("config");
        expect(
          yield* issuers(({ root }) => [
            { id: "a", certificates: [root] },
            { id: "b", certificates: [root] },
          ]),
        ).toBe("config");
        expect(
          yield* issuers(({ root }) => [
            { id: "a", certificates: [root] },
            { id: "a", issuer: ORIGIN, jwks: [] },
          ]),
        ).toBe("config");
      }),
    ),
  );

  it.effect("dies under cnsa2, whose keys no wallet encrypts to", () =>
    run(
      Effect.gen(function* () {
        const issuer = yield* makeTestIssuer(TEST_EPOCH);
        const exit = yield* Effect.exit(
          Layer.build(verifierLayer(configFor(issuer))).pipe(
            Effect.provideService(CryptoProfile.CryptoProfile, "cnsa2"),
          ),
        );
        expect(
          Exit.isFailure(exit) &&
            Cause.squash(exit.cause) instanceof CryptoProfile.CryptoProfileError,
        ).toBe(true);
      }),
    ),
  );
});
