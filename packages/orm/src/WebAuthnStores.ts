/**
 * `ChallengeStore` and `CredentialStore` over effect-orm. A challenge's
 * ceremony and a credential's backup flags, AAGUID, attestation and PRF
 * support are columns of their rows, so each write is one statement.
 */

import * as Arr from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import { Base64Url } from "effect/encoding";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, lt } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { presentKeys, queryRunner, routed, rowsAs, writeOptional } from "./internal.ts";

/** What `ChallengeStore` takes. */
export interface ChallengeTables {
  readonly webauthnChallenges: CoreTables["webauthnChallenges"];
}

/** What `CredentialStore` takes. */
export interface CredentialTables {
  readonly webauthnCredentials: CoreTables["webauthnCredentials"];
}

/** Stored bytes back as bytes; text that is not base64url fails the read. */
const bytes = (encoded: string, label: string): Effect.Effect<Uint8Array, Auth.Errors.AuthError> =>
  Result.match(Base64Url.decode(encoded), {
    onFailure: (cause) =>
      Effect.fail(
        new Auth.Errors.AuthError({ message: `${label}: stored bytes are not base64url`, cause }),
      ),
    onSuccess: Effect.succeed,
  });

interface ChallengeRow {
  readonly challenge: string;
  readonly ceremony: string;
  readonly userId: Option.Option<string>;
  readonly expiresAt: DateTime.Utc;
}

// A challenge whose ceremony this version does not know reads as missing.
const decode =
  (label: string) =>
  (
    rows: ReadonlyArray<unknown>,
  ): Effect.Effect<Option.Option<Auth.MultiFactor.WebAuthnChallenge>, Auth.Errors.AuthError> =>
    Option.match(Arr.head(rowsAs<ChallengeRow>()(rows)), {
      onNone: () => Effect.succeedNone,
      onSome: (row) => {
        const { ceremony } = row;
        return Auth.MultiFactor.isWebAuthnCeremony(ceremony)
          ? Effect.map(bytes(row.challenge, label), (challenge) =>
              Option.some({
                challenge,
                ceremony,
                expiresAt: row.expiresAt,
                ...presentKeys({ userId: row.userId }),
              }),
            )
          : Effect.succeedNone;
      },
    });

/** `ChallengeStore` over `tables`. */
export const makeChallengeStore = (
  tables: ChallengeTables,
): Effect.Effect<typeof Auth.MultiFactor.ChallengeStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.webauthnChallenges;
    const column = {
      challenge: table.challenge,
      ceremony: table.ceremony,
      userId: table.userId,
      expiresAt: table.expiresAt,
    };

    return {
      create: (challenge) => {
        const values = {
          ceremony: challenge.ceremony,
          userId: writeOptional(challenge.userId),
          expiresAt: challenge.expiresAt,
        };
        return query("challenge.create", (db) =>
          db
            .insert(table)
            .values({ challenge: Base64Url.encode(challenge.challenge), ...values })
            .onConflictDoUpdate({ target: table.challenge, set: values }),
        ).pipe(Effect.as(challenge));
      },
      get: (challenge) =>
        query("challenge.get", (db) =>
          read(
            db
              .select(column)
              .from(table)
              .where(eq(table.challenge, Base64Url.encode(challenge)))
              .limit(1),
          ).asEffect(),
        ).pipe(Effect.flatMap(decode("challenge.get"))),
      delete: (challenge) =>
        query("challenge.delete", (db) =>
          db.deleteFrom(table).where(eq(table.challenge, Base64Url.encode(challenge))),
        ).pipe(Effect.asVoid),
      // Of concurrent consumers, only the one whose delete removed the row gets it.
      consume: (challenge) =>
        query("challenge.consume", (db) =>
          db
            .deleteFrom(table)
            .where(eq(table.challenge, Base64Url.encode(challenge)))
            .returning(column),
        ).pipe(Effect.flatMap(decode("challenge.consume"))),
    };
  });

interface CredentialRow {
  readonly id: string;
  readonly userId: string;
  readonly publicKey: string;
  readonly algorithm: number;
  readonly counter: number;
  readonly createdAt: DateTime.Utc;
  readonly name: Option.Option<string>;
  readonly transports: Option.Option<ReadonlyArray<string>>;
  readonly backupEligible: Option.Option<boolean>;
  readonly backupState: Option.Option<boolean>;
  readonly aaguid: Option.Option<string>;
  readonly attestationFormat: Option.Option<string>;
  readonly attestationTrust: Option.Option<string>;
  readonly prfEnabled: Option.Option<boolean>;
}

const decodeTrust = Schema.decodeUnknownResult(
  Schema.Literals(["none", "self", "unanchored", "anchored"]),
);

/** A credential row read; a trust level this version does not know fails the read. */
const toCredential = (
  row: CredentialRow,
  label: string,
): Effect.Effect<Auth.MultiFactor.WebAuthnCredential, Auth.Errors.AuthError> =>
  Effect.gen(function* () {
    const publicKey = yield* bytes(row.publicKey, label);
    const attestation = yield* Effect.transposeOption(
      Option.map(
        Option.all({ format: row.attestationFormat, trust: row.attestationTrust }),
        ({ format, trust: rawTrust }) =>
          Effect.map(
            Result.match(decodeTrust(rawTrust), {
              onFailure: (cause) =>
                Effect.fail(
                  new Auth.Errors.AuthError({
                    message: `${label}: unknown attestation trust`,
                    cause,
                  }),
                ),
              onSuccess: Effect.succeed,
            }),
            (trust) => ({ format, trust }),
          ),
      ),
    );
    return {
      id: row.id,
      userId: row.userId,
      publicKey,
      algorithm: row.algorithm,
      counter: row.counter,
      createdAt: row.createdAt,
      ...presentKeys({
        name: row.name,
        transports: row.transports,
        backupEligible: row.backupEligible,
        backupState: row.backupState,
        aaguid: row.aaguid,
        attestation,
        prfEnabled: row.prfEnabled,
      }),
    };
  });

const many = (label: string) => (rows: ReadonlyArray<unknown>) =>
  Effect.forEach(rowsAs<CredentialRow>()(rows), (row) => toCredential(row, label), {
    concurrency: 1,
  });

const one = (label: string) => (rows: ReadonlyArray<unknown>) =>
  Effect.map(many(label)(rows), Arr.head);

const credentialValues = (credential: Auth.MultiFactor.WebAuthnCredential) => ({
  userId: credential.userId,
  publicKey: Base64Url.encode(credential.publicKey),
  algorithm: credential.algorithm,
  counter: credential.counter,
  createdAt: credential.createdAt,
  name: writeOptional(credential.name),
  transports: writeOptional(credential.transports),
  backupEligible: writeOptional(credential.backupEligible),
  backupState: writeOptional(credential.backupState),
  aaguid: writeOptional(credential.aaguid),
  attestationFormat: writeOptional(credential.attestation?.format),
  attestationTrust: writeOptional(credential.attestation?.trust),
  prfEnabled: writeOptional(credential.prfEnabled),
});

/** `CredentialStore` over `tables`. */
export const makeCredentialStore = (
  tables: CredentialTables,
): Effect.Effect<typeof Auth.MultiFactor.CredentialStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.webauthnCredentials;
    const column = {
      id: table.id,
      userId: table.userId,
      publicKey: table.publicKey,
      algorithm: table.algorithm,
      counter: table.counter,
      createdAt: table.createdAt,
      name: table.name,
      transports: table.transports,
      backupEligible: table.backupEligible,
      backupState: table.backupState,
      aaguid: table.aaguid,
      attestationFormat: table.attestationFormat,
      attestationTrust: table.attestationTrust,
      prfEnabled: table.prfEnabled,
    };
    const byId = (id: string, label: string) =>
      query(label, (db) =>
        read(db.select(column).from(table).where(eq(table.id, id)).limit(1)).asEffect(),
      ).pipe(Effect.flatMap(one(label)));

    return {
      create: (credential) =>
        query("credential.create", (db) =>
          db.insert(table).values({ id: credential.id, ...credentialValues(credential) }),
        ).pipe(Effect.as(credential)),
      get: (credentialId) => byId(credentialId, "credential.get"),
      // The credential's `id` is the base64url WebAuthn credential id, so the
      // discoverable sign-in's lookup is the same read.
      getByCredentialId: (credentialId) => byId(credentialId, "credential.getByCredentialId"),
      // An update of a deleted credential recreates nothing.
      update: (credential) =>
        query("credential.update", (db) =>
          db.update(table).set(credentialValues(credential)).where(eq(table.id, credential.id)),
        ).pipe(Effect.as(credential)),
      rename: (credentialId, name) =>
        query("credential.rename", (db) =>
          db.update(table).set({ name }).where(eq(table.id, credentialId)).returning(column),
        ).pipe(Effect.flatMap(one("credential.rename"))),
      // The compare-and-set is `counterAdvances`: a higher counter, or zero
      // from an authenticator that keeps none.
      recordAuthentication: (credentialId, use) =>
        query("credential.recordAuthentication", (db) =>
          db
            .update(table)
            .set({
              counter: use.counter,
              backupEligible: use.backupEligible,
              backupState: use.backupState,
            })
            .where(
              and(
                eq(table.id, credentialId),
                use.counter === 0 ? eq(table.counter, 0) : lt(table.counter, use.counter),
              ),
            )
            .returning(column),
        ).pipe(Effect.flatMap(one("credential.recordAuthentication"))),
      delete: (credentialId) =>
        query("credential.delete", (db) =>
          db.deleteFrom(table).where(eq(table.id, credentialId)),
        ).pipe(Effect.asVoid),
      listByUserId: (userId) =>
        query("credential.listByUserId", (db) =>
          read(db.select(column).from(table).where(eq(table.userId, userId))).asEffect(),
        ).pipe(Effect.flatMap(many("credential.listByUserId"))),
      deleteByUserId: (userId) =>
        query("credential.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(table.userId, userId)),
        ).pipe(Effect.asVoid),
    };
  });

/** `ChallengeStore` as a layer. */
export const challengeLayer = (
  tables: ChallengeTables,
): Layer.Layer<Auth.MultiFactor.ChallengeStore, never, OrmDatabase> =>
  Layer.effect(Auth.MultiFactor.ChallengeStore, makeChallengeStore(tables));

/** `CredentialStore` as a layer. */
export const credentialLayer = (
  tables: CredentialTables,
): Layer.Layer<Auth.MultiFactor.CredentialStore, never, OrmDatabase> =>
  Layer.effect(Auth.MultiFactor.CredentialStore, makeCredentialStore(tables));
