/**
 * An issuer of mdocs and SD-JWT VCs and a wallet that presents them, each
 * step open to the mistake a test needs. The wallet encrypts with
 * `node:crypto`, not the code under test. Internal test support.
 */
import { Buffer } from "node:buffer";
import {
  createCipheriv,
  createECDH,
  createHash,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign,
} from "node:crypto";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { KeyFormat, Signature } from "effect/crypto";
import { Base64, Base64Url } from "effect/encoding";
import * as Cbor from "../digitalcredentials/Cbor.ts";
import { MDL_DOCTYPE, MDL_NAMESPACE } from "../digitalcredentials/CredentialRequest.ts";
import type * as Types from "../Types.ts";
import * as X509Builder from "./X509Builder.ts";

const DAY = 24 * 60 * 60 * 1000;
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const utf8 = (text: string) => new TextEncoder().encode(text);
const sha256 = (data: Uint8Array) => new Uint8Array(createHash("sha256").update(data).digest());
const encodeText = (value: Types.Json) => Base64Url.encode(utf8(encodeJson(value)));

/** An issuer: a root to trust and a document signer beneath it. */
export interface TestIssuer {
  readonly root: Uint8Array;
  readonly leaf: Uint8Array;
  readonly signer: X509Builder.Signer;
  readonly jwk: Types.JsonObject;
  /** When its credentials start; they last 30 days. */
  readonly now: number;
}

/** An issuer whose certificates are good around `now`. */
export const makeTestIssuer = (
  now: number,
  options: { readonly leafExtensions?: ReadonlyArray<X509Builder.Extension> } = {},
): Effect.Effect<TestIssuer, never, Signature.Signature> =>
  Effect.gen(function* () {
    const root = yield* X509Builder.makeSigner("Test IACA Root");
    const signer = yield* X509Builder.makeSigner("Test Document Signer");
    const valid = { notBefore: now - DAY, notAfter: now + 365 * DAY };
    const {
      kty,
      crv,
      x: firstText,
      y: secondText,
    } = yield* Effect.orDie(KeyFormat.encode(KeyFormat.jwk, signer.keys.publicKey));

    return {
      root: yield* X509Builder.certificate({
        subject: root,
        issuer: root,
        ...valid,
        extensions: [X509Builder.basicConstraints(true), X509Builder.keyUsage(5, 6)],
      }),
      leaf: yield* X509Builder.certificate({
        subject: signer,
        issuer: root,
        ...valid,
        extensions: options.leafExtensions ?? [
          X509Builder.basicConstraints(false),
          X509Builder.keyUsage(0),
          X509Builder.extendedKeyUsage("1.0.18013.5.1.2"),
        ],
      }),
      signer,
      jwk: Record.filter({ kty, crv, x: firstText, y: secondText }, Predicate.isNotUndefined),
      now,
    };
  });

const signAs = (signer: X509Builder.Signer, message: Uint8Array) =>
  Signature.Signature.use((signature) =>
    Effect.orDie(signature.sign(signer.keys.privateKey, message)),
  );

/** A holder's key, which a credential is bound to. */
export interface TestHolder {
  /** PKCS#8, in PEM. */
  readonly privateKey: string;
  readonly x: Uint8Array;
  readonly y: Uint8Array;
}

export const makeTestHolder = (): TestHolder => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { x: firstText = "", y: secondText = "" } = publicKey.export({ format: "jwk" });
  return {
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
    x: new Uint8Array(Buffer.from(firstText, "base64url")),
    y: new Uint8Array(Buffer.from(secondText, "base64url")),
  };
};

const signHolder = (holder: TestHolder, message: Uint8Array) =>
  new Uint8Array(sign("sha256", message, { key: holder.privateKey, dsaEncoding: "ieee-p1363" }));

// ---------------------------------------------------------------------------
// mdoc
// ---------------------------------------------------------------------------

type ElementValue = string | number | boolean;

const cborOf = (value: ElementValue) =>
  Predicate.isString(value)
    ? Cbor.text(value)
    : Predicate.isNumber(value)
      ? Cbor.int(value)
      : Cbor.bool(value);

const PROTECTED_ES256 = Cbor.map([[Cbor.int(1), Cbor.int(-7)]]);

const signatureInput = (payload: Uint8Array) =>
  Cbor.array([
    Cbor.text("Signature1"),
    Cbor.bytes(PROTECTED_ES256),
    Cbor.bytes(new Uint8Array()),
    Cbor.bytes(payload),
  ]);

/** An mdoc as its holder keeps it. */
export interface TestMdoc {
  readonly doctype: string;
  readonly elements: ReadonlyArray<{ readonly name: string; readonly item: Uint8Array }>;
  readonly issuerAuth: Uint8Array;
  readonly holder: TestHolder;
}

export interface MdocOptions {
  readonly elements: Record.ReadonlyRecord<string, ElementValue>;
  readonly holder?: TestHolder;
  readonly doctype?: string;
  readonly signed?: number;
  readonly validFrom?: number;
  readonly validUntil?: number;
  /** A signed `status`, as encoded CBOR. */
  readonly status?: Uint8Array;
  /** The bytes of each element's `random`. Default 16. */
  readonly randomBytes?: number;
}

const element = (name: string, value: ElementValue, digestId: number, size: number) =>
  Cbor.map([
    [Cbor.text("digestID"), Cbor.int(digestId)],
    [Cbor.text("random"), Cbor.bytes(new Uint8Array(randomBytes(size)))],
    [Cbor.text("elementIdentifier"), Cbor.text(name)],
    [Cbor.text("elementValue"), cborOf(value)],
  ]);

const instant = (epochMs: number) =>
  Cbor.text(DateTime.formatIso(DateTime.makeUnsafe(epochMs)).replace(/\.\d+Z$/, "Z"));

/** Issue an mdoc, a driving licence by default. */
export const issueMdoc = (
  issuer: TestIssuer,
  options: MdocOptions,
): Effect.Effect<TestMdoc, never, Signature.Signature> =>
  Effect.gen(function* () {
    const holder = options.holder ?? makeTestHolder();
    const doctype = options.doctype ?? MDL_DOCTYPE;
    const elements = Array.map(Record.toEntries(options.elements), ([name, value], index) => ({
      name,
      item: Cbor.embedded(element(name, value, index, options.randomBytes ?? 16)),
    }));
    const object = Cbor.map([
      [Cbor.text("version"), Cbor.text("1.0")],
      [Cbor.text("digestAlgorithm"), Cbor.text("SHA-256")],
      [Cbor.text("docType"), Cbor.text(doctype)],
      [
        Cbor.text("valueDigests"),
        Cbor.map([
          [
            Cbor.text(MDL_NAMESPACE),
            Cbor.map(
              Array.map(elements, ({ item }, index) => [Cbor.int(index), Cbor.bytes(sha256(item))]),
            ),
          ],
        ]),
      ],
      [
        Cbor.text("deviceKeyInfo"),
        Cbor.map([
          [
            Cbor.text("deviceKey"),
            Cbor.map([
              [Cbor.int(1), Cbor.int(2)],
              [Cbor.int(-1), Cbor.int(1)],
              [Cbor.int(-2), Cbor.bytes(holder.x)],
              [Cbor.int(-3), Cbor.bytes(holder.y)],
            ]),
          ],
        ]),
      ],
      [
        Cbor.text("validityInfo"),
        Cbor.map([
          [Cbor.text("signed"), instant(options.signed ?? issuer.now)],
          [Cbor.text("validFrom"), instant(options.validFrom ?? issuer.now)],
          [Cbor.text("validUntil"), instant(options.validUntil ?? issuer.now + 30 * DAY)],
        ]),
      ],
      ...(options.status === undefined ? [] : [[Cbor.text("status"), options.status] as const]),
    ]);
    const payload = Cbor.embedded(object);
    return {
      doctype,
      elements,
      holder,
      issuerAuth: Cbor.array([
        Cbor.bytes(PROTECTED_ES256),
        Cbor.map([[Cbor.int(33), Cbor.bytes(issuer.leaf)]]),
        Cbor.bytes(payload),
        Cbor.bytes(yield* signAs(issuer.signer, signatureInput(payload))),
      ]),
    };
  });

/** A request entry as the page hands it to the wallet. */
export interface WalletRequest {
  readonly protocol: string;
  readonly data: Types.JsonObject;
}

const isObject = (value: Types.Json): value is Types.JsonObject => Predicate.isObjectOrArray(value);

/** Arrays included: an element answers to its index. */
const stepInto = (held: Option.Option<Types.Json>, step: string): Option.Option<Types.Json> =>
  Option.flatMap(Option.filter(held, isObject), Record.get(step));

/** The text at `path` in the request's data. */
const textAt = (request: WalletRequest, ...path: Array.NonEmptyReadonlyArray<string>): string =>
  Array.reduce(path, Option.some<Types.Json>(request.data), stepInto).pipe(
    Option.filter(Predicate.isString),
    Option.getOrElse(() => ""),
  );

const decodeBase64Url = (value: string) => new Uint8Array(Buffer.from(value, "base64url"));

/** The RFC 7638 thumbprint of the request's encryption key. */
const thumbprint = (request: WalletRequest) => {
  const jwk = (name: string) => textAt(request, "client_metadata", "jwks", "keys", "0", name);
  return sha256(
    utf8(`{"crv":"${jwk("crv")}","kty":"${jwk("kty")}","x":"${jwk("x")}","y":"${jwk("y")}"}`),
  );
};

const transcript = (request: WalletRequest, origin: string) => {
  const isIso = request.protocol === "org-iso-mdoc";
  const info = isIso
    ? Cbor.array([Cbor.text(textAt(request, "encryptionInfo")), Cbor.text(origin)])
    : Cbor.array([
        Cbor.text(origin),
        Cbor.text(textAt(request, "nonce")),
        Cbor.bytes(thumbprint(request)),
      ]);
  return Cbor.array([
    Cbor.nil,
    Cbor.nil,
    Cbor.array([Cbor.text(isIso ? "dcapi" : "OpenID4VPDCAPIHandover"), Cbor.bytes(sha256(info))]),
  ]);
};

/** How a wallet presents, each field a way to get it wrong. */
export interface PresentOptions {
  /** The page's origin, which the wallet binds its answer to. */
  readonly origin: string;
  /** The elements or claims shown. Default all. */
  readonly disclose?: ReadonlyArray<string>;
  /** Sign as someone else. */
  readonly holder?: TestHolder;
}

/** The `DeviceResponse` an mdoc wallet answers `request` with. */
export const deviceResponse = (
  mdoc: TestMdoc,
  request: WalletRequest,
  options: PresentOptions & {
    readonly status?: number;
    readonly copies?: number;
    readonly deviceAuth?: "mac";
    /** Change each disclosed item's encoding. */
    readonly tamper?: (item: Uint8Array) => Uint8Array;
  },
): Uint8Array => {
  const tamper = options.tamper ?? ((item: Uint8Array) => item);
  const shown = Array.filter(
    mdoc.elements,
    ({ name }) => options.disclose === undefined || options.disclose.includes(name),
  );
  const deviceNamespaces = Cbor.embedded(Cbor.map([]));
  const authentication = Cbor.embedded(
    Cbor.array([
      Cbor.text("DeviceAuthentication"),
      transcript(request, options.origin),
      Cbor.text(mdoc.doctype),
      deviceNamespaces,
    ]),
  );
  const deviceSignature = Cbor.array([
    Cbor.bytes(PROTECTED_ES256),
    Cbor.map([]),
    Cbor.nil,
    Cbor.bytes(signHolder(options.holder ?? mdoc.holder, signatureInput(authentication))),
  ]);
  const document = Cbor.map([
    [Cbor.text("docType"), Cbor.text(mdoc.doctype)],
    [
      Cbor.text("issuerSigned"),
      Cbor.map([
        [
          Cbor.text("nameSpaces"),
          Cbor.map([
            [Cbor.text(MDL_NAMESPACE), Cbor.array(Array.map(shown, ({ item }) => tamper(item)))],
          ]),
        ],
        [Cbor.text("issuerAuth"), mdoc.issuerAuth],
      ]),
    ],
    [
      Cbor.text("deviceSigned"),
      Cbor.map([
        [Cbor.text("nameSpaces"), deviceNamespaces],
        [
          Cbor.text("deviceAuth"),
          Cbor.map([
            [
              Cbor.text(options.deviceAuth === "mac" ? "deviceMac" : "deviceSignature"),
              deviceSignature,
            ],
          ]),
        ],
      ]),
    ],
  ]);
  return Cbor.map([
    [Cbor.text("version"), Cbor.text("1.0")],
    [Cbor.text("documents"), Cbor.array(Array.replicate(document, options.copies ?? 1))],
    [Cbor.text("status"), Cbor.int(options.status ?? 0)],
  ]);
};

// ---------------------------------------------------------------------------
// SD-JWT VC
// ---------------------------------------------------------------------------

/** An SD-JWT VC as its holder keeps it. */
export interface TestSdJwt {
  readonly jwt: string;
  readonly disclosures: ReadonlyArray<{ readonly name: string; readonly encoded: string }>;
  readonly holder: TestHolder;
}

export interface SdJwtOptions {
  /** The claims the holder may withhold. */
  readonly claims: Types.JsonObject;
  readonly holder?: TestHolder;
  /** Claims signed in the clear, over the defaults. */
  readonly open?: Types.JsonObject;
  /** Header members, over the defaults (`alg`, `typ`). */
  readonly header?: Types.JsonObject;
  /** Sign under the issuer's certificate instead of its bare key. */
  readonly certificate?: boolean;
}

const holderJwk = (holder: TestHolder): Types.JsonObject => ({
  kty: "EC",
  crv: "P-256",
  x: Base64Url.encode(holder.x),
  y: Base64Url.encode(holder.y),
});

/** A disclosure of `name`, and the digest that stands for it. */
export const disclosureOf = (name: string, value: Types.Json) => {
  const encoded = encodeText([Base64Url.encode(new Uint8Array(randomBytes(16))), name, value]);
  return { name, encoded, digest: Base64Url.encode(sha256(utf8(encoded))) };
};

/** Issue an SD-JWT VC of type `https://credentials.example/pid` from `https://issuer.example`. */
export const issueSdJwt = (
  issuer: TestIssuer,
  options: SdJwtOptions,
): Effect.Effect<TestSdJwt, never, Signature.Signature> =>
  Effect.gen(function* () {
    const holder = options.holder ?? makeTestHolder();
    const disclosures = Array.map(Record.toEntries(options.claims), ([name, value]) =>
      disclosureOf(name, value),
    );
    const header = {
      alg: "ES256",
      typ: "dc+sd-jwt",
      ...(options.certificate === true && { x5c: [Base64.encode(issuer.leaf)] }),
      ...options.header,
    };
    const payload = {
      iss: "https://issuer.example",
      vct: "https://credentials.example/pid",
      nbf: issuer.now / 1000,
      exp: (issuer.now + 30 * DAY) / 1000,
      cnf: { jwk: holderJwk(holder) },
      _sd: Array.map(disclosures, ({ digest }) => digest),
      _sd_alg: "sha-256",
      ...options.open,
    };
    const signed = `${encodeText(header)}.${encodeText(payload)}`;
    const signature = yield* signAs(issuer.signer, utf8(signed));

    return { jwt: `${signed}.${Base64Url.encode(signature)}`, disclosures, holder };
  });

/** The presentation an SD-JWT wallet answers `request` with. */
export const presentSdJwt = (
  credential: TestSdJwt,
  request: WalletRequest,
  options: PresentOptions & {
    /** When the holder signs, epoch milliseconds. */
    readonly now: number;
    /** Members of the key-binding JWT, over the right ones. */
    readonly proof?: Types.JsonObject;
    readonly proofHeader?: Types.JsonObject;
    readonly extraDisclosures?: ReadonlyArray<string>;
    readonly keyBinding?: false;
  },
): string => {
  const shown = Array.filter(
    credential.disclosures,
    ({ name }) => options.disclose === undefined || options.disclose.includes(name),
  );
  const presented = `${Array.join(
    [
      credential.jwt,
      ...Array.map(shown, ({ encoded }) => encoded),
      ...(options.extraDisclosures ?? []),
    ],
    "~",
  )}~`;
  if (options.keyBinding === false) return presented;
  const header = encodeText({ alg: "ES256", typ: "kb+jwt", ...options.proofHeader });
  const payload = encodeText({
    aud: `origin:${options.origin}`,
    nonce: textAt(request, "nonce"),
    iat: Math.floor(options.now / 1000),
    sd_hash: Base64Url.encode(sha256(utf8(presented))),
    ...options.proof,
  });
  const signature = signHolder(options.holder ?? credential.holder, utf8(`${header}.${payload}`));
  return `${presented}${header}.${payload}.${Base64Url.encode(signature)}`;
};

// ---------------------------------------------------------------------------
// Encryption to the verifier
// ---------------------------------------------------------------------------

const sealGcm = (key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array) => {
  const cipher = createCipheriv("aes-128-gcm", key, nonce).setAAD(aad);
  const ciphertext = Cbor.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, tag: new Uint8Array(cipher.getAuthTag()) };
};

/** An ephemeral key and the secret it shares with `peer`. */
const agree = (peer: Uint8Array) => {
  const ephemeral = createECDH("prime256v1");
  const point = new Uint8Array(ephemeral.generateKeys());
  return { point, secret: new Uint8Array(ephemeral.computeSecret(peer)) };
};

/** `plaintext` as the compact JWE OpenID4VP's `dc_api.jwt` mode asks for. */
const sealJwe = (request: WalletRequest, plaintext: Uint8Array): string => {
  const jwk = (name: string) =>
    decodeBase64Url(textAt(request, "client_metadata", "jwks", "keys", "0", name));
  const { point, secret } = agree(Cbor.concat([Uint8Array.of(4), jwk("x"), jwk("y")]));
  const header = encodeText({
    alg: "ECDH-ES",
    enc: "A128GCM",
    epk: {
      kty: "EC",
      crv: "P-256",
      x: Base64Url.encode(point.slice(1, 33)),
      y: Base64Url.encode(point.slice(33)),
    },
  });
  const key = sha256(
    Cbor.concat([
      Cbor.bigEndian(1, 4),
      secret,
      Cbor.bigEndian(7, 4),
      utf8("A128GCM"),
      Cbor.bigEndian(0, 4),
      Cbor.bigEndian(0, 4),
      Cbor.bigEndian(128, 4),
    ]),
  ).slice(0, 16);
  const nonce = new Uint8Array(randomBytes(12));
  const { ciphertext, tag } = sealGcm(key, nonce, plaintext, utf8(header));
  return `${header}..${Array.join(Array.map([nonce, ciphertext, tag], Base64Url.encode), ".")}`;
};

const hmac = (key: Uint8Array, data: Uint8Array) =>
  new Uint8Array(createHmac("sha256", key).update(data).digest());

/** RFC 9180 `SealBase` for one message, under the suite Annex C fixes. */
const sealHpke = (peer: Uint8Array, info: Uint8Array, plaintext: Uint8Array) => {
  const { point, secret } = agree(peer);
  const kem = Cbor.concat([utf8("KEM"), Uint8Array.of(0, 0x10)]);
  const suite = Cbor.concat([utf8("HPKE"), Uint8Array.of(0, 0x10, 0, 1, 0, 1)]);
  const extract = (id: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
    hmac(salt, Cbor.concat([utf8("HPKE-v1"), id, utf8(label), ikm]));
  const expand = (
    id: Uint8Array,
    prk: Uint8Array,
    label: string,
    context: Uint8Array,
    size: number,
  ) =>
    hmac(
      prk,
      Cbor.concat([
        Cbor.bigEndian(size, 2),
        utf8("HPKE-v1"),
        id,
        utf8(label),
        context,
        Uint8Array.of(1),
      ]),
    ).slice(0, size);
  const none = new Uint8Array();
  const shared = expand(
    kem,
    extract(kem, none, "eae_prk", secret),
    "shared_secret",
    Cbor.concat([point, peer]),
    32,
  );
  const context = Cbor.concat([
    Uint8Array.of(0),
    extract(suite, none, "psk_id_hash", none),
    extract(suite, none, "info_hash", info),
  ]);
  const prk = extract(suite, shared, "secret", none);
  const { ciphertext, tag } = sealGcm(
    expand(suite, prk, "key", context, 16),
    expand(suite, prk, "base_nonce", context, 12),
    plaintext,
    none,
  );
  return { enc: point, ciphertext: Cbor.concat([ciphertext, tag]) };
};

/** Answer an OpenID4VP request with whatever `plaintext` is. */
export const answerText = (request: WalletRequest, plaintext: string) => ({
  protocol: "openid4vp-v1-unsigned",
  data: { response: sealJwe(request, utf8(plaintext)) },
});

/** Answer an OpenID4VP request with `presentation` for the query `id`. */
export const answerOpenid4vp = (
  request: WalletRequest,
  id: string,
  presentation: string,
  payload: Types.JsonObject = { vp_token: { [id]: [presentation] } },
) => answerText(request, encodeJson(payload));

/** Answer an ISO 18013-7 request with an encoded `DeviceResponse`. */
export const answerIso = (request: WalletRequest, origin: string, response: Uint8Array) => {
  // The recipient key is the only 32-byte pair in `encryptionInfo`, after its -2 and -3 labels.
  const info = decodeBase64Url(textAt(request, "encryptionInfo"));
  const firstBytes = info.slice(-32);
  const secondBytes = info.slice(-67, -35);
  const sealed = sealHpke(
    Cbor.concat([Uint8Array.of(4), secondBytes, firstBytes]),
    transcript(request, origin),
    response,
  );
  return {
    protocol: "org-iso-mdoc",
    data: {
      response: Base64Url.encode(
        Cbor.array([
          Cbor.text("dcapi"),
          Cbor.map([
            [Cbor.text("enc"), Cbor.bytes(sealed.enc)],
            [Cbor.text("cipherText"), Cbor.bytes(sealed.ciphertext)],
          ]),
        ]),
      ),
    },
  };
};
