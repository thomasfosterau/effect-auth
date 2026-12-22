/** `session_state` (OpenID Connect Session Management §2). Internal to `OidcProvider.ts`. */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { Digest } from "effect/crypto";

/** The origin a client's page at `uri` has; `None` where it has none a message could come from. */
export const originOf = (uri: string): Option.Option<string> =>
  Option.liftPredicate(new URL(uri).origin, (origin) => origin !== "null");

/**
 * What the client's iframe hands back to the provider's, which computes it
 * again from the browser's state (`http/CheckSession.ts` holds that script).
 */
export const sessionState = (
  digest: Digest.Digest["Service"],
  parts: {
    readonly clientId: string;
    readonly origin: string;
    readonly browserState: string;
    readonly salt: string;
  },
): Effect.Effect<string> =>
  Effect.map(
    digest.digestHex(
      Digest.sha256,
      new TextEncoder().encode(
        `${parts.clientId} ${parts.origin} ${parts.browserState} ${parts.salt}`,
      ),
    ),
    (hash) => `${hash}.${parts.salt}`,
  );
