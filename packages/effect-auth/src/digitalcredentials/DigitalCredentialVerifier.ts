/**
 * The verifier: builds the request a page hands to
 * `navigator.credentials.get({ digital })` and judges what the wallet answers,
 * over OpenID4VP or ISO 18013-7. Everything the second step needs travels in
 * a sealed `state`, so only the replay store is written.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { type Digest, KeyAgreement, SecureRandom, type Signature } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { Jwk } from "effect/jose";
import * as Cipher from "../Cipher.ts";
import * as CryptoProfile from "../CryptoProfile.ts";
import type { AuthError } from "../Errors.ts";
import { lifetime } from "../Lifetime.ts";
import { OidcJwtReplayStore } from "../OidcProvider.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { keySets, RootSecret } from "../RootSecret.ts";
import type * as Types from "../Types.ts";
import * as Cbor from "./Cbor.ts";
import type {
  CredentialFormat,
  PresentationBinding,
  VerifiedCredential,
} from "./CredentialFormat.ts";
import {
  type CredentialRequest,
  dcqlQuery,
  MSO_MDOC,
  policyProblem,
  type RequestPolicy,
} from "./CredentialRequest.ts";
import { type DigitalCredentialError, fail } from "./DigitalCredentialError.ts";
import * as Encryption from "./Encryption.ts";
import * as Mdoc from "./Mdoc.ts";

/**
 * The exchange protocols a request may offer, by their Digital Credentials
 * API identifiers: OpenID4VP 1.0 (unsigned), which carries every format, and
 * ISO 18013-7 Annex C, which carries mdocs.
 *
 * @since 0.21.0
 * @category models
 */
export type DigitalCredentialProtocol = "openid4vp-v1-unsigned" | "org-iso-mdoc";

const OPENID4VP = "openid4vp-v1-unsigned";
const ISO_MDOC = "org-iso-mdoc";

/**
 * One entry of `navigator.credentials.get({ digital: { requests } })`.
 *
 * @since 0.21.0
 * @category models
 */
export interface DigitalCredentialRequest {
  readonly protocol: DigitalCredentialProtocol;
  readonly data: Types.JsonObject;
}

/**
 * What the browser's `DigitalCredential` carries back.
 *
 * @since 0.21.0
 * @category models
 */
export interface DigitalCredentialResponse {
  readonly protocol: string;
  readonly data: Types.JsonObject;
}

/**
 * What a presentation is for. A request serves only the purpose, and the
 * user, it was made for.
 *
 * @since 0.21.0
 * @category models
 */
export interface PresentationPurpose {
  /** `"sign-in"`, `"link"` and `"reauthenticate"` are `WalletSignInService`'s; name your own otherwise. */
  readonly purpose: string;
  /** The signed-in user it is for. */
  readonly userId?: string;
}

/**
 * A request to show the user's wallet.
 *
 * @since 0.21.0
 * @category models
 */
export interface PresentationRequest {
  /** Opaque and single-use; hand it back with the response. */
  readonly state: string;
  readonly requests: Array.NonEmptyReadonlyArray<DigitalCredentialRequest>;
  readonly expiresAt: DateTime.Utc;
}

/**
 * A presentation that passed every check.
 *
 * @since 0.21.0
 * @category models
 */
export interface VerifiedPresentation {
  /** The name of the request policy it satisfies. */
  readonly request: string;
  readonly policy: CredentialRequest;
  readonly credential: VerifiedCredential;
}

/**
 * Configuration for {@link DigitalCredentialVerifier.layer}.
 *
 * @since 0.21.0
 * @category models
 */
export interface DigitalCredentialVerifierConfig {
  /**
   * The origins (`https://app.example`) whose pages may ask. A wallet binds
   * its answer to the page's origin; the first is assumed when `begin` is
   * given none.
   */
  readonly origins: Array.NonEmptyReadonlyArray<string>;
  /** The formats accepted, each with its trust list: `mdoc(...)`, `sdJwtVc(...)`. */
  readonly formats: Array.NonEmptyReadonlyArray<
    Effect.Effect<CredentialFormat, DigitalCredentialError, Signature.Signature | Digest.Digest>
  >;
  /** What may be asked for, by name. A client names a policy and never its claims. */
  readonly requests: Record.ReadonlyRecord<string, RequestPolicy>;
  /**
   * The protocols offered, in order. Default both; `org-iso-mdoc` is offered
   * only when a policy accepts an mdoc.
   */
  readonly protocols?: Array.NonEmptyReadonlyArray<DigitalCredentialProtocol>;
  /** How long the user has to answer. Default 5 minutes. */
  readonly requestLifetime?: Duration.Input;
}

/**
 * Asks wallets for credentials and verifies what they present. Answers what
 * was proved and stores none of it.
 *
 * @since 0.21.0
 * @category services
 */
export class DigitalCredentialVerifier extends Context.Service<
  DigitalCredentialVerifier,
  {
    /** The policy named `request`, when one is configured. */
    readonly policy: (request: string) => Option.Option<RequestPolicy>;
    /** Start a request under the policy named `request`. */
    readonly begin: (
      request: string,
      options: PresentationPurpose & { readonly origin?: string },
    ) => Effect.Effect<PresentationRequest, DigitalCredentialError | AuthError>;
    /**
     * Verify the wallet's response to the request `state` came from. The state
     * is spent before anything is checked, so a response is good once.
     */
    readonly complete: (
      state: string,
      response: DigitalCredentialResponse,
      expected: PresentationPurpose,
    ) => Effect.Effect<VerifiedPresentation, DigitalCredentialError | AuthError>;
  }
>()("@effect-auth/DigitalCredentialVerifier") {
  /**
   * A layer over the `RootSecret`, which seals the state, and an
   * `OidcJwtReplayStore`, which spends it. Fails with a `config`
   * {@link DigitalCredentialError} for a trust list or policy that can't
   * work, and dies with `CryptoProfileError` under `cnsa2`: the protocols
   * encrypt to P-256.
   */
  static readonly layer = (
    config: DigitalCredentialVerifierConfig,
  ): Layer.Layer<
    DigitalCredentialVerifier,
    DigitalCredentialError,
    RootSecret | OidcJwtReplayStore
  > =>
    Layer.effect(DigitalCredentialVerifier, make(config)).pipe(
      Layer.provide(Layer.provideMerge(KeyAgreement.layerWebCrypto, PlatformCrypto.layer)),
    );
}

/** What the sealed state holds. */
const State = Schema.fromJsonString(
  Schema.Struct({
    nonce: Schema.String,
    /** PKCS#8, base64url. */
    key: Schema.Uint8ArrayFromBase64Url,
    request: Schema.String,
    origin: Schema.String,
    purpose: Schema.String,
    userId: Schema.optionalKey(Schema.String),
    /** Epoch milliseconds. */
    expiresAt: Schema.Finite,
  }),
);
type State = typeof State.Type;
const encodeState = Schema.encodeSync(State);
const decodeState = Schema.decodeUnknownEffect(State);
const decodePublicJwk = Schema.decodeUnknownEffect(Jwk.PublicJwk);

const SEAL_ROW = "state";

const isOrigin = (value: string): boolean =>
  Option.exists(
    Option.filter(Result.getSuccess(Result.try(() => new URL(value))), (url) =>
      ["https:", "http:"].includes(url.protocol),
    ),
    (url) => url.origin === value,
  );

const answersAnother = () =>
  fail("protocol", "The response is not one this request's protocol allows");

/** The one entry of `vp_token`, a single presentation of a single query. */
const onlyPresentation = (vpToken: Types.Json) =>
  Predicate.isObject(vpToken) && !Array.isArray(vpToken)
    ? Option.gen(function* () {
        const [entry, ...others] = Record.toEntries(vpToken);
        if (entry === undefined || Array.isReadonlyArrayNonEmpty(others))
          return yield* Option.none();
        const [id, presentations] = entry;
        if (!Array.isArray(presentations) || presentations.length !== 1)
          return yield* Option.none();

        const presentation = presentations[0];
        return Predicate.isString(presentation) ? { id, presentation } : yield* Option.none();
      })
    : Option.none();

/** The HPKE message of an Annex C response. */
const sealedResponse = (response: Uint8Array) =>
  Option.flatMap(Result.getSuccess(Cbor.decode(response)), (value) => {
    if (!Array.isArray(value) || value.length !== 2 || value[0] !== "dcapi") return Option.none();
    const body: unknown = value[1];
    if (!(body instanceof Map)) return Option.none();
    const enc: unknown = body.get("enc");
    const ciphertext: unknown = body.get("cipherText");
    return enc instanceof Uint8Array && ciphertext instanceof Uint8Array
      ? Option.some({ enc, ciphertext })
      : Option.none();
  });

const mdocsOf = (policy: RequestPolicy) =>
  Array.filter(policy.credentials, (credential) => credential.format === MSO_MDOC);

/** The base64url `encryptionInfo`, the same whenever it is built from one state. */
const isoEncryptionInfo = (nonce: string, key: Encryption.EncryptionKey): string =>
  Base64Url.encode(
    Mdoc.encryptionInfo(new TextEncoder().encode(nonce), Encryption.coordinates(key.publicKey)),
  );

const make = (config: DigitalCredentialVerifierConfig) =>
  Effect.gen(function* () {
    const profile = yield* CryptoProfile.CryptoProfile;
    if (profile === "cnsa2") {
      return yield* Effect.die(
        new CryptoProfile.CryptoProfileError({
          profile,
          message: "Wallets encrypt their responses to P-256 keys, which cnsa2 does not allow",
        }),
      );
    }
    const badOrigin = Array.findFirst(config.origins, (origin) => !isOrigin(origin));
    if (Option.isSome(badOrigin)) {
      return yield* fail("config", `${badOrigin.value} is not an origin`);
    }
    const formats = yield* Effect.forEach(config.formats, (format) => format, { concurrency: 1 });
    const formatNames = Array.map(formats, (format) => format.format);
    if (Array.dedupe(formatNames).length !== formatNames.length) {
      return yield* fail("config", "Two formats verify the same credentials");
    }
    const problem = Array.findFirst(Record.toEntries(config.requests), ([name, policy]) =>
      Option.map(policyProblem(policy, formatNames), (what) => `Request ${name}: ${what}`),
    );
    if (Option.isSome(problem)) return yield* fail("config", problem.value);

    const lifetimeMs = yield* lifetime(
      "DigitalCredentialVerifierConfig.requestLifetime",
      "5 minutes",
      config.requestLifetime,
    );
    const protocols = config.protocols ?? [OPENID4VP, ISO_MDOC];
    const replay = yield* OidcJwtReplayStore;
    const random = yield* SecureRandom.SecureRandom;
    const services = yield* Effect.context<Encryption.Services>();
    const rootSecret = yield* RootSecret;
    // Dies here, not at the first request, when the profile has no key to seal under.
    yield* keySets("digital-credential-request");
    // Never `sealerFor`: it would read an unsealed state, which anyone can write.
    const sealer = yield* Cipher.secretSealer({
      key: rootSecret.key("digital-credential-request"),
      ...(rootSecret.previousKeys !== undefined && {
        previousKeys: rootSecret.previousKeys("digital-credential-request"),
      }),
      purpose: "digital-credential-request",
      allowLegacyPlaintext: false,
    });

    const thumbprintOf = (key: Encryption.EncryptionKey) =>
      decodePublicJwk(Encryption.publicJwk(key.publicKey)).pipe(
        Effect.flatMap((jwk) => Jwk.thumbprint(jwk)),
        Effect.provide(services),
        Effect.orDie,
      );

    const capabilities = Record.fromEntries(
      Array.map(formats, (format) => [format.format, format.capabilities]),
    );

    const openid4vpRequest = (
      policy: RequestPolicy,
      nonce: string,
      key: Encryption.EncryptionKey,
      kid: string,
    ): DigitalCredentialRequest => ({
      protocol: OPENID4VP,
      data: {
        response_type: "vp_token",
        response_mode: "dc_api.jwt",
        nonce,
        dcql_query: dcqlQuery(policy),
        client_metadata: {
          jwks: {
            keys: [{ ...Encryption.publicJwk(key.publicKey), use: "enc", alg: "ECDH-ES", kid }],
          },
          encrypted_response_enc_values_supported: Encryption.CONTENT_ENCRYPTIONS,
          vp_formats_supported: Record.filter(capabilities, (_, format) =>
            policy.credentials.some((credential) => credential.format === format),
          ),
        },
      },
    });

    const isoRequest = (
      policy: RequestPolicy,
      nonce: string,
      key: Encryption.EncryptionKey,
    ): DigitalCredentialRequest => ({
      protocol: ISO_MDOC,
      data: {
        deviceRequest: Base64Url.encode(Mdoc.deviceRequest(mdocsOf(policy))),
        encryptionInfo: isoEncryptionInfo(nonce, key),
      },
    });

    const openState = (state: string, expected: PresentationPurpose) =>
      Effect.gen(function* () {
        const opened = yield* sealer.open(state, SEAL_ROW).pipe(
          Effect.flatMap(decodeState),
          Effect.mapError(() => fail("state", "The request state is not one this server issued")),
        );
        if (opened.purpose !== expected.purpose || opened.userId !== expected.userId) {
          return yield* fail("state", "The request was made for something else");
        }
        if ((yield* Clock.currentTimeMillis) >= opened.expiresAt) {
          return yield* fail("state", "The request has expired");
        }
        const isFirstUse = yield* replay.claim({
          key: `digital-credential:${opened.nonce}`,
          expiresAt: DateTime.makeUnsafe(opened.expiresAt),
        });

        return isFirstUse ? opened : yield* fail("state", "The request was already answered");
      });

    const verifyWith = (
      credential: CredentialRequest,
      presentation: string,
      binding: PresentationBinding,
    ) =>
      Effect.flatMap(
        Effect.fromOption(
          Array.findFirst(formats, (format) => format.format === credential.format),
          answersAnother,
        ),
        (format) =>
          Effect.map(format.verify(presentation, credential, binding), (verified) => ({
            policy: credential,
            credential: verified,
          })),
      );

    const completeOpenid4vp = (
      policy: RequestPolicy,
      state: State,
      key: Encryption.EncryptionKey,
      response: string,
    ) =>
      Effect.gen(function* () {
        const plaintext = yield* Encryption.decryptJwe(response, key);
        const { id, presentation } = yield* Effect.fromOption(
          Encryption.jsonObject(plaintext).pipe(
            Option.flatMap(Record.get("vp_token")),
            Option.flatMap(onlyPresentation),
          ),
          answersAnother,
        );
        const credential = yield* Effect.fromOption(
          Array.findFirst(policy.credentials, (candidate) => candidate.id === id),
          answersAnother,
        );
        const thumbprint = yield* Effect.fromResult(
          Base64Url.decode(yield* thumbprintOf(key)),
        ).pipe(Effect.orDie);
        return yield* verifyWith(credential, presentation, {
          protocol: "openid4vp",
          origin: state.origin,
          nonce: state.nonce,
          keyThumbprint: thumbprint,
        });
      });

    const completeIso = (
      policy: RequestPolicy,
      state: State,
      key: Encryption.EncryptionKey,
      response: string,
    ) =>
      Effect.gen(function* () {
        const sealed = yield* Effect.fromOption(
          Option.flatMap(Result.getSuccess(Base64Url.decode(response)), sealedResponse),
          answersAnother,
        );
        const binding: PresentationBinding = {
          protocol: "iso-mdoc",
          origin: state.origin,
          encryptionInfo: isoEncryptionInfo(state.nonce, key),
        };
        const plaintext = yield* Encryption.openHpke(
          sealed,
          key,
          yield* Mdoc.sessionTranscript(binding).pipe(Effect.orDie),
        );
        const docType = Mdoc.presentedDocType(plaintext);
        const credential = yield* Effect.fromOption(
          Array.findFirst(mdocsOf(policy), (candidate) =>
            Option.exists(docType, (type) => candidate.types.includes(type)),
          ),
          () => fail("format", "The wallet presented a document that was not asked for"),
        );
        return yield* verifyWith(credential, Base64Url.encode(plaintext), binding);
      });

    const policyOf = (request: string) => Record.get(config.requests, request);

    const requirePolicy = (request: string) =>
      Effect.fromOption(policyOf(request), () => fail("request", "No such request policy"));

    return {
      policy: policyOf,
      begin: Effect.fn("DigitalCredentialVerifier.begin")(function* (
        request: string,
        options: PresentationPurpose & { readonly origin?: string },
      ) {
        const policy = yield* requirePolicy(request);
        const origin = options.origin ?? config.origins[0];
        if (!config.origins.includes(origin)) {
          return yield* fail("request", "That origin may not ask for credentials");
        }
        const key = yield* Effect.provide(Encryption.generateKey, services);
        const nonce = Base64Url.encode(yield* random.randomBytes(32));
        const kid = yield* thumbprintOf(key);
        const offered = Array.flatMap(protocols, (protocol) =>
          protocol === OPENID4VP
            ? [openid4vpRequest(policy, nonce, key, kid)]
            : Array.isReadonlyArrayNonEmpty(mdocsOf(policy))
              ? [isoRequest(policy, nonce, key)]
              : [],
        );
        if (!Array.isReadonlyArrayNonEmpty(offered)) {
          return yield* fail("request", "No offered protocol carries the policy's credentials");
        }
        const expiresAt = (yield* Clock.currentTimeMillis) + lifetimeMs;
        const state = yield* sealer.seal(
          encodeState({
            nonce,
            key: key.privateKey,
            request,
            origin,
            purpose: options.purpose,
            ...(options.userId !== undefined && { userId: options.userId }),
            expiresAt,
          }),
          SEAL_ROW,
        );

        return { state, requests: offered, expiresAt: DateTime.makeUnsafe(expiresAt) };
      }),
      complete: Effect.fn("DigitalCredentialVerifier.complete")(function* (
        state: string,
        response: DigitalCredentialResponse,
        expected: PresentationPurpose,
      ) {
        const opened = yield* openState(state, expected);
        const policy = yield* requirePolicy(opened.request);
        const key = yield* Encryption.keyFromPrivate(opened.key).pipe(
          Effect.provide(services),
          Effect.mapError(() => fail("state", "The request state is not one this server issued")),
        );
        const sealed = response.data["response"];
        if (
          !Predicate.isString(sealed) ||
          !protocols.some((protocol) => protocol === response.protocol)
        ) {
          return yield* answersAnother();
        }
        const verified = yield* (response.protocol === OPENID4VP ? completeOpenid4vp : completeIso)(
          policy,
          opened,
          key,
          sealed,
        ).pipe(Effect.provide(services));

        return { request: opened.request, ...verified };
      }),
    } satisfies typeof DigitalCredentialVerifier.Service;
  });
