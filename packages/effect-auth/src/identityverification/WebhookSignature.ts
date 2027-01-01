/**
 * The `t=<unix seconds>,v1=<hex HMAC-SHA256 of "t.body">` webhook signature
 * that Stripe and Persona share. While a secret rotates, Stripe repeats `v1`
 * and Persona repeats the whole set after a space.
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import type { Mac } from "effect/crypto";
import { Hex } from "effect/encoding";
import { Headers } from "effect/http";
import * as Cipher from "../Cipher.ts";
import type * as Errors from "../Errors.ts";
import { timingSafeEqualBytes } from "../TokenHash.ts";
import { IdentityVerificationError, type WebhookDelivery } from "./Provider.ts";

/** One `v1` and the timestamp it signs, as the header spells it. */
interface Candidate {
  readonly timestamp: string;
  readonly signature: Uint8Array;
}

/** More than any rotation sends; the rest would only cost HMACs. */
const MAX_CANDIDATES = 8;

const parseHeader = (header: string): ReadonlyArray<Candidate> =>
  Array.take(
    Array.reduce(
      header.split(/[\s,]+/),
      { timestamp: Option.none<string>(), candidates: Array.empty<Candidate>() },
      ({ timestamp, candidates }, entry) => {
        if (/^t=\d{1,12}$/.test(entry))
          return { timestamp: Option.some(entry.slice(2)), candidates };
        if (!/^v1=[\da-f]{64}$/i.test(entry)) return { timestamp, candidates };
        const signature = Option.getSuccess(Hex.decode(entry.slice(3)));
        return {
          timestamp,
          candidates: [
            ...candidates,
            ...Option.toArray(
              Option.zipWith(timestamp, signature, (at, bytes) => ({
                timestamp: at,
                signature: bytes,
              })),
            ),
          ],
        };
      },
    ).candidates,
    MAX_CANDIDATES,
  );

/**
 * What {@link verifyWebhookSignature} checks a delivery against.
 *
 * @since 0.22.0
 * @category models
 */
export interface WebhookSignatureOptions {
  /** The header that carries the signature. */
  readonly header: string;
  /** The endpoint's signing secret, or during a rotation every one still in use. */
  readonly secret: Redacted.Redacted | ReadonlyArray<Redacted.Redacted>;
  /** Refuse a signature made longer ago than this, or further ahead. Omitted, any age passes. */
  readonly tolerance?: Duration.Input;
}

const refused = (message: string) =>
  new IdentityVerificationError({ reason: "webhook-signature", message });

/**
 * Check a webhook signed the way Stripe and Persona do (`t=…,v1=…` over
 * `t.body` with HMAC-SHA256), for an {@link IdentityVerificationProvider} of
 * your own. Any one signature under any one secret is enough.
 *
 * @since 0.22.0
 * @category webhooks
 */
export const verifyWebhookSignature = Effect.fn("verifyWebhookSignature")(function* (
  delivery: WebhookDelivery,
  options: WebhookSignatureOptions,
): Effect.fn.Return<void, IdentityVerificationError | Errors.AuthError, Mac.Mac> {
  const header = Headers.get(Headers.fromInput(delivery.headers), options.header);
  const candidates = Option.match(header, { onNone: () => [], onSome: parseHeader });
  const signed = yield* Effect.filter(
    Array.cartesian(candidates, Array.ensure(options.secret)),
    ([{ timestamp, signature }, secret]) =>
      Effect.map(
        Cipher.hmac("sha256", Redacted.value(secret), `${timestamp}.${delivery.body}`),
        (expected) => timingSafeEqualBytes(expected, signature),
      ),
    { concurrency: 1 },
  );
  if (!Array.isReadonlyArrayNonEmpty(signed)) return yield* refused("Webhook signature refused");
  const { tolerance } = options;
  const now = yield* Clock.currentTimeMillis;
  const fresh =
    tolerance === undefined ||
    Array.some(
      signed,
      ([{ timestamp }]) => Math.abs(now - Number(timestamp) * 1000) <= Duration.toMillis(tolerance),
    );

  return yield* fresh ? Effect.void : refused("Webhook signature is stale");
});
