/** Every operation of the API, sent mutated queries and bodies by a signed-in user. */
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Logger from "effect/Logger";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { assert, describe, expect } from "vite-plus/test";
import {
  FIXTURE_ORIGIN,
  makeCookieJarFetch,
  makeServerFixture,
} from "../client/testing/fixture.ts";
import * as DigitalCredentials from "../digitalcredentials/index.ts";
import { FUZZ_TIMEOUT_MS, failingJsonSeeds, jsonMembers } from "../testing/Fuzz.ts";
import { type RequestSample, requestSamples } from "../testing/OpenApiSamples.ts";
import type * as Types from "../Types.ts";

/** RFC 7515 Appendix A.3's key, an issuer that signs nothing here. */
const ISSUER_JWK = {
  kty: "EC",
  crv: "P-256",
  x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
  y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
};

const PASSWORD = "correct horse battery staple";
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const Created = Schema.fromJsonString(
  Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
);

const samples = requestSamples({
  email: "ada@example.com",
  newEmail: "grace@example.com",
  password: PASSWORD,
  currentPassword: PASSWORD,
  newPassword: `${PASSWORD} again`,
  client_id: "rp",
  redirect_uri: "https://rp.test/cb",
  response_type: "code",
  response_mode: "query",
  scope: "openid",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  code_challenge_method: "S256",
  include: "",
  "page[offset]": "0",
  "page[limit]": "10",
});

/** `value`'s members as a query or form body. */
const formOf = (value?: Schema.Json): string =>
  new URLSearchParams(
    Record.map(jsonMembers(value), (member) =>
      Predicate.isString(member) ? member : encodeJson(member),
    ),
  ).toString();

const server = () =>
  makeServerFixture({
    features: true,
    organization: true,
    apiKeys: true,
    passkeys: true,
    wallets: {
      verifier: {
        formats: [
          DigitalCredentials.sdJwtVc({
            issuers: [{ id: "issuer", issuer: "https://issuer.test", jwks: [ISSUER_JWK] }],
            revocation: "none",
          }),
        ],
        requests: {
          // What a sample holds for text it has no better value for.
          abcdefgh12: {
            credentials: [
              DigitalCredentials.sdJwtVcCredential({
                id: "pid",
                types: ["https://issuer.test/pid"],
                claims: [["number"]],
                account: { subject: [["number"]] },
              }),
            ],
          },
        },
      },
    },
    multiSession: {},
    signUpAttributes: ["locale"],
    // A refused request logs why, which is thousands of lines here.
    layer: Logger.layer([]),
    oidcProvider: {
      issuer: FIXTURE_ORIGIN,
      loginPage: `${FIXTURE_ORIGIN}/login`,
      formPostResponseMode: true,
      par: {},
      trustedClients: [{ clientId: "rp", name: "RP", redirectUris: ["https://rp.test/cb"] }],
    },
  });

/** A signed-in user with an organization, whose session outlives the requests that end it. */
const signedIn = Effect.fn("signedIn")(function* () {
  const browse = makeCookieJarFetch(server().handler);
  const post = (path: string, attributes: Types.JsonObject) =>
    Effect.promise(() =>
      browse(`${FIXTURE_ORIGIN}${path}`, {
        method: "POST",
        headers: { "content-type": "application/vnd.api+json" },
        body: encodeJson({ data: { type: path.slice(1), attributes } }),
      }),
    );
  let accounts = 0;
  let organization = "";
  const signUp = Effect.fn("signUp")(function* () {
    accounts += 1;
    const email = accounts === 1 ? "ada@example.com" : `ada-${accounts}@example.com`;
    const answer = yield* post("/users", { email, password: PASSWORD });
    assert(answer.status === 201, "the sign-up is refused");
    const created = yield* post("/organizations", { name: "Acme", slug: `acme-${accounts}` });
    const body = yield* Effect.promise(() => created.text());
    organization = (yield* Schema.decodeEffect(Created)(body)).data.id;
  });
  yield* signUp();

  const send = Effect.fn("send")(function* (sample: RequestSample, mutant: Types.JsonObject) {
    const session = yield* Effect.promise(() => browse(`${FIXTURE_ORIGIN}/sessions`));
    if (session.status !== 200) yield* signUp();
    const { method, mediaType } = sample;
    const path = sample.path.replaceAll(
      /\{[^}]+\}/g,
      sample.path.startsWith("/organizations/") ? organization : "current",
    );
    const body = mediaType.includes("form")
      ? formOf(mutant["body"])
      : encodeJson(mutant["body"] ?? null);
    return yield* Effect.promise(() =>
      browse(`${FIXTURE_ORIGIN}${path}?${formOf(mutant["query"])}`, {
        method,
        redirect: "manual",
        ...(mediaType !== "" && { headers: { "content-type": mediaType }, body }),
      }),
    );
  });
  return { send };
});

/** `501` is an answer: the feature is not mounted. */
const isAnswer = ({ status }: Response) => status < 500 || status === 501;

describe("mutated HTTP requests", () => {
  it.live(
    "answers each with a status of its own, never a server error",
    () =>
      Effect.gen(function* () {
        const { send } = yield* signedIn();
        assert(Array.isReadonlyArrayNonEmpty(samples), "the API has no operations");
        const refused = yield* Effect.filter(samples, (sample) =>
          Effect.map(send(sample, sample), (response) => !isAnswer(response)),
        );
        expect(refused).toEqual([]);
        expect(
          yield* failingJsonSeeds(samples, (mutant, sample) =>
            Effect.map(send(sample, jsonMembers(mutant)), isAnswer),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});
