/**
 * The bindings that map a smartcard (PIV/CAC) client certificate to a user,
 * apart from `ClientCertificate.ts` so the flows that sweep a user's
 * credentials (first proof, deletion) can import the store without the
 * sign-in service.
 *
 * @since 0.13.0
 * @module ClientCertificateStore
 */
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";

/**
 * What a binding matches in a verified certificate: its SHA-256 fingerprint
 * (one certificate), its FASC-N or card UUID (one PIV card, across its
 * certificates), or its Microsoft user principal name (one directory
 * account, across cards).
 *
 * @since 0.13.0
 * @category models
 */
export type ClientCertificateBindingKind = "fingerprint" | "fasc-n" | "uuid" | "upn";

/**
 * One binding: the certificate value `value` of kind `kind` signs in as
 * `userId`. Values are normalized: lower-case hex for a fingerprint or
 * FASC-N, a lower-case UUID without its `urn:uuid:` prefix, a lower-case UPN.
 *
 * @since 0.13.0
 * @category models
 */
export interface ClientCertificateBinding {
  readonly id: string;
  readonly userId: string;
  readonly kind: ClientCertificateBindingKind;
  readonly value: string;
  readonly createdAt: DateTime.Utc;
  /** A label for the user's own list, such as the card's holder name. */
  readonly name?: string;
}

/**
 * Persistence for {@link ClientCertificateBinding}s, unique per
 * `(kind, value)`: `create` fails with `AuthError` when another binding holds
 * the pair. A miss is `Option.none()`.
 *
 * @since 0.13.0
 * @category services
 */
export class ClientCertificateStore extends Context.Service<
  ClientCertificateStore,
  {
    readonly create: (
      binding: ClientCertificateBinding,
    ) => Effect.Effect<ClientCertificateBinding, Errors.AuthError>;
    /** The binding of `(kind, value)`, compared exactly. */
    readonly findByValue: (
      kind: ClientCertificateBindingKind,
      value: string,
    ) => Effect.Effect<Option.Option<ClientCertificateBinding>, Errors.AuthError>;
    readonly listByUserId: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<ClientCertificateBinding>, Errors.AuthError>;
    readonly delete: (id: string) => Effect.Effect<void, Errors.AuthError>;
    /** Remove every binding `userId` holds: deleting the user, or a first proof of their address, does. */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/ClientCertificateStore") {}
