import * as Effect from "effect/Effect";
import * as Hooks from "../Hooks.ts";
import { OidcProviderService } from "../OidcProvider.ts";

/**
 * Tells the OIDC provider's clients when a session ends (Back-Channel Logout),
 * through `OidcProviderService.sessionsEnded`: a sign-out, a revocation or an
 * eviction, but not a session that expires. Needs
 * `OidcProviderConfig.logout` and an `OidcSessionClientStore`; without them it
 * does nothing. A failure never fails the sign-out.
 *
 * @since 0.20.0
 */
export const OidcLogoutPlugin = Hooks.makePlugin(
  Effect.map(OidcProviderService, (provider) => ({
    afterSessionsEnded: Hooks.Hooks.tap(provider.sessionsEnded),
  })),
  { isolateTaps: true },
);
