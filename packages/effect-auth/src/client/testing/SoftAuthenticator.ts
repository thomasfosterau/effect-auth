/**
 * A software authenticator: the two WebAuthn ceremonies over Ed25519 keys held
 * in memory, for driving the passkey calls without a browser. Its
 * attestations are `none`-format and its keys never leave the process.
 */
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import type { PasskeyAssertion, PasskeyAttestation, PasskeyCredentials } from "../Client.ts";

/** Options for {@link makeSoftAuthenticator}. */
export interface SoftAuthenticatorOptions {
  /** The page origin the ceremonies run on, e.g. `"https://app.example.com"`. */
  readonly origin: string;
  /** Whether each ceremony verifies the user (the UV flag). Default `true`. */
  readonly userVerified?: boolean;
  /** Whether new credentials are backup eligible, as synced passkeys are. Default `false`. */
  readonly backupEligible?: boolean;
  /** Whether new credentials report `prf.enabled` when asked for the PRF extension. Default `false`. */
  readonly prf?: boolean;
}

/** A credential the authenticator holds. */
export interface SoftCredential {
  /** The credential id, base64url. */
  readonly id: string;
  readonly rpId: string;
  /** The user handle the relying party gave it, base64url. */
  readonly userHandle: string;
}

/** A {@link PasskeyCredentials} whose authenticator lives in memory. */
export interface SoftAuthenticator extends PasskeyCredentials {
  /** The credentials it holds, oldest first. */
  readonly credentials: () => ReadonlyArray<SoftCredential>;
  /** Change whether later ceremonies verify the user. */
  readonly setUserVerified: (userVerified: boolean) => void;
}

/** A refusal, as the browser raises one (`NotAllowedError`, `InvalidStateError`, …). */
const refusal = (name: string, message: string) => new DOMException(message, name);

const ED25519 = -8;

/** `CollectedClientData` (WebAuthn §5.8.1), as the browser serializes it. */
const encodeClientData = Schema.encodeSync(
  Schema.fromJsonString(
    Schema.Struct({
      type: Schema.Literals(["webauthn.create", "webauthn.get"]),
      challenge: Schema.String,
      origin: Schema.String,
    }),
  ),
);

/** Authenticator-data flag bits (WebAuthn §6.1). */
const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const AT = 0x40;

const cborHead = (major: number, length: number): ReadonlyArray<number> =>
  length < 24 ? [(major << 5) | length] : [(major << 5) | 24, length];
const cborBytes = (bytes: Uint8Array): ReadonlyArray<number> => [
  ...cborHead(2, bytes.length),
  ...bytes,
];
const cborText = (text: string): ReadonlyArray<number> => {
  const bytes = new TextEncoder().encode(text);
  return [...cborHead(3, bytes.length), ...bytes];
};

const concat = (...parts: ReadonlyArray<ArrayLike<number>>): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(Array.flatMap(parts, (part) => globalThis.Array.from(part)));

const sha256 = async (bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> =>
  new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));

const bytesOf = (source: BufferSource): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(
    source instanceof ArrayBuffer
      ? new Uint8Array(source)
      : new Uint8Array(source.buffer, source.byteOffset, source.byteLength),
  );

const counterBytes = (counter: number): ReadonlyArray<number> => [
  (counter >>> 24) & 0xff,
  (counter >>> 16) & 0xff,
  (counter >>> 8) & 0xff,
  counter & 0xff,
];

interface HeldCredential extends SoftCredential {
  readonly rawId: Uint8Array<ArrayBuffer>;
  readonly privateKey: CryptoKey;
  counter: number;
}

/**
 * Make a software authenticator for `origin`: pass it as `credentials` to
 * `createAuthClient` and `client.passkeys.register()` / `signIn()` run
 * against it. Ed25519 only, `none` attestation, every credential
 * discoverable.
 */
export const makeSoftAuthenticator = (options: SoftAuthenticatorOptions): SoftAuthenticator => {
  const held: HeldCredential[] = [];
  let userVerified = options.userVerified ?? true;
  let issued = 0;
  const backupFlag = options.backupEligible === true ? BE : 0;
  const defaultRpId = new URL(options.origin).hostname;

  const clientData = (type: "webauthn.create" | "webauthn.get", challenge: BufferSource) =>
    new TextEncoder().encode(
      encodeClientData({
        type,
        challenge: Base64Url.encode(bytesOf(challenge)),
        origin: options.origin,
      }),
    );

  const create: PasskeyCredentials["create"] = async ({ publicKey, mediation }) => {
    const rpId = publicKey.rp.id ?? defaultRpId;
    // A conditional creation shows no prompt, so it proves neither presence
    // nor verification (WebAuthn Level 3 §5.1.3).
    const conditional = mediation === "conditional";
    if (conditional && publicKey.authenticatorSelection?.userVerification === "required") {
      throw refusal("ConstraintError", "A conditional creation cannot verify the user");
    }
    if (!publicKey.pubKeyCredParams.some((param) => param.alg === ED25519)) {
      throw refusal("NotSupportedError", "The authenticator signs only with Ed25519");
    }
    const excluded = Array.map(publicKey.excludeCredentials ?? [], (credentialDescriptor) =>
      Base64Url.encode(bytesOf(credentialDescriptor.id)),
    );
    if (
      held.some((credential) => credential.rpId === rpId && Array.contains(excluded, credential.id))
    ) {
      throw refusal(
        "InvalidStateError",
        "The authenticator already holds a passkey for this account",
      );
    }
    const keys = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const bytes = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", keys.publicKey));
    // A COSE_Key map: kty 1 (OKP), alg -8 (EdDSA), crv 6 (Ed25519), x.
    const cose = concat([0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21], cborBytes(bytes));
    issued += 1;
    const rawId = concat(new TextEncoder().encode("soft-passkey-"), counterBytes(issued));
    const authenticatorData = concat(
      await sha256(new TextEncoder().encode(rpId)),
      [(conditional ? 0 : UP | (userVerified ? UV : 0)) | backupFlag | AT],
      counterBytes(0),
      new Uint8Array(16),
      [rawId.length >> 8, rawId.length & 0xff],
      rawId,
      cose,
    );
    const attestationObject = concat(
      [0xa3],
      cborText("fmt"),
      cborText("none"),
      cborText("attStmt"),
      [0xa0],
      cborText("authData"),
      [0x59, authenticatorData.length >> 8, authenticatorData.length & 0xff],
      authenticatorData,
    );
    held.push({
      id: Base64Url.encode(rawId),
      rpId,
      userHandle: Base64Url.encode(bytesOf(publicKey.user.id)),
      rawId,
      privateKey: keys.privateKey,
      counter: 0,
    });
    const attestation: PasskeyAttestation = {
      rawId: rawId.buffer,
      response: {
        attestationObject: attestationObject.buffer,
        clientDataJSON: clientData("webauthn.create", publicKey.challenge).buffer,
      },
      ...(publicKey.extensions?.prf !== undefined && {
        getClientExtensionResults: () => ({ prf: { enabled: options.prf === true } }),
      }),
    };
    return Option.some(attestation);
  };

  const get: PasskeyCredentials["get"] = async ({ publicKey }) => {
    const rpId = publicKey.rpId ?? defaultRpId;
    const allowed = (publicKey.allowCredentials ?? []).map((credentialDescriptor) =>
      Base64Url.encode(bytesOf(credentialDescriptor.id)),
    );
    const credential = held.find(
      (candidate) =>
        candidate.rpId === rpId &&
        (Array.isReadonlyArrayEmpty(allowed) || allowed.includes(candidate.id)),
    );
    if (credential === undefined) {
      throw refusal("NotAllowedError", "The authenticator holds no passkey for this site");
    }
    credential.counter += 1;
    const authenticatorData = concat(
      await sha256(new TextEncoder().encode(rpId)),
      [UP | (userVerified ? UV : 0) | backupFlag],
      counterBytes(credential.counter),
    );
    const clientDataJSON = clientData("webauthn.get", publicKey.challenge);
    const signature = await globalThis.crypto.subtle.sign(
      "Ed25519",
      credential.privateKey,
      concat(authenticatorData, await sha256(clientDataJSON)),
    );
    const assertion: PasskeyAssertion = {
      rawId: credential.rawId.buffer,
      response: {
        authenticatorData: authenticatorData.buffer,
        clientDataJSON: clientDataJSON.buffer,
        signature,
      },
    };
    return Option.some(assertion);
  };

  return {
    create,
    get,
    credentials: () => held.map(({ id, rpId, userHandle }) => ({ id, rpId, userHandle })),
    setUserVerified: (next) => {
      userVerified = next;
    },
  };
};
