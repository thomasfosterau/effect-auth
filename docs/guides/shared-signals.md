# Shared Signals: CAEP and RISC events

A session outlives the facts it was issued on. The [Shared Signals Framework](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) (SSF) lets one party tell another when those facts change: an identity provider reports that a session was revoked or an account disabled ([CAEP](https://openid.net/specs/openid-caep-1_0-final.html), [RISC](https://openid.net/specs/openid-risc-1_0-final.html)), and the application ends its own sessions at once rather than when they expire.

`@thomasfosterau/effect-auth/SharedSignals` does both sides. They are independent: mount one, or both.

| Side                | Service          | HTTP endpoints                                                                                                         |
| ------------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Receive from an IdP | `SsfReceiver`    | `POST /ssf/events`                                                                                                     |
| Send to others      | `SsfTransmitter` | `GET /.well-known/ssf-configuration`, `/ssf/streams`, `/ssf/status`, `/ssf/subjects/{add,remove}`, `/ssf/verification` |

Each side's endpoints answer `404` until its service is in the layer you hand `Http.make`.

## Receive events

```ts
import { FetchHttpClient } from "effect/http";
import { Layer, Redacted } from "effect";
import { SsfReceiver } from "@thomasfosterau/effect-auth/SharedSignals";

const receiver = SsfReceiver.layer({
  transmitters: [
    {
      issuer: "https://idp.example",
      jwksUri: "https://idp.example/jwks",
      // The `aud` the transmitter names this application by.
      audience: "https://app.example",
      // The `authorization_header` you gave it when you created the stream.
      authorizationHeader: Redacted.make("Bearer …"),
      // Speak only for these addresses. Omitted, any verified address.
      emailDomains: ["acme.example"],
    },
  ],
}).pipe(Layer.provide(Layer.mergeAll(stores, replayStore, sessionService, FetchHttpClient.layer)));
```

Create the stream at the transmitter with `https://<your app>/<prefix>/ssf/events` as its push endpoint. The receiver checks each token's signature against the transmitter's key set, its `typ`, `iss`, `aud`, age and `jti`, and refuses one that fails with the [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935) error.

For a transmitter that is polled ([RFC 8936](https://www.rfc-editor.org/rfc/rfc8936)) instead, set `poll.endpointUrl` and run `poll(issuer)` on a schedule, again at once while it answers `moreAvailable`.

### What each event does

| Event                                                      | Default                                                                              | Option                   |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------ | ------------------------ |
| CAEP `session-revoked`                                     | Revokes the session it names if the user holds it here, else all the user's sessions | `onSessionRevoked`       |
| RISC `account-disabled`                                    | Revokes all the user's sessions; `"ban"` also bans them and revokes keys and grants  | `onAccountDisabled`      |
| RISC `account-enabled`                                     | Lifts a ban this transmitter's `account-disabled` made earlier, and no other         | `onAccountEnabled`       |
| RISC `credential-compromise`, `credential-change-required` | Revokes all the user's sessions                                                      | `onCredentialCompromise` |
| CAEP `credential-change`                                   | Nothing                                                                              | `onCredentialChange`     |
| CAEP `assurance-level-change`                              | Nothing                                                                              | `onAssuranceLevelChange` |
| SSF verification                                           | Accepted; answer `false` to refuse a `state` you did not send                        | `onVerification`         |

Each option takes a handler, `(event, user, context) => Effect`. If it fails, the transmitter is answered a `500` and sends the event again, so make a handler safe to repeat. An event of another type, or about nobody known here, is logged and accepted.

Events can arrive out of order, so a ban records when its `account-disabled` happened (`attributes.banEventAt`: the event's `event_timestamp`, else the `iat`), and an older `account-enabled` does not lift it. The other way round fails closed: an `account-disabled` that arrives after a newer `account-enabled` still bans, until the transmitter or an administrator lifts it.

`"ban"` applies to administrators too. Leave it off unless you trust the transmitter to lock anyone out.

### Whom an event is about

| Subject                 | Names                                                                                                         |
| ----------------------- | ------------------------------------------------------------------------------------------------------------- |
| `email`, `phone_number` | The user holding that address **verified**. An unverified one never matches, or whoever typed it could be hit |
| `iss_sub`               | The user linked to that account at the IdP, by OAuth or by an SSO connection with the same issuer             |
| `opaque`                | The same, as the transmitter's own subject id                                                                 |

Linked accounts need an `OAuthAccountStore` (and, for SSO, an `SsoProviderStore`) in context. If you link the IdP under an OAuth provider name, set `provider: "google"`; if its Shared Signals issuer differs from its OIDC issuer, name the latter in `subjectIssuers`.

A transmitter can sign out every user its subjects can name, so set `emailDomains` for one that speaks for a single customer.

## Send events

```ts
import { Layer, Redacted } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";
import { SharedSignalsPlugin, SsfTransmitter } from "@thomasfosterau/effect-auth/SharedSignals";

const transmitter = SsfTransmitter.layer({
  // The origin plus `Http.make`'s prefix.
  issuer: "https://app.example/api/auth",
  receivers: [{ id: "acme", audience: "https://acme.example", token: Redacted.make(acmeToken) }],
}).pipe(Layer.provide(Layer.mergeAll(jwtService, stores, streamStore, FetchHttpClient.layer)));

const hooks = Auth.Hooks.composePlugins([SharedSignalsPlugin]).pipe(Layer.provide(transmitter));
```

Hand each receiver its `token` out of band. With it the receiver creates its own stream, adds the users it wants to hear about, and asks for a verification event. Events are signed with the `JwtService`'s keys and pushed; polling is not offered to receivers.

`SharedSignalsPlugin` sends `session-revoked` whenever `SessionService` ends sessions early (a sign-out, a revocation, an eviction, a ban), and `credential-change` when a password or second factor changes. It does not pass on sessions `SsfReceiver` ended, so two applications can signal each other without a loop. Send any other event yourself, and list its type in `events`:

```ts
const banAndTell = Effect.gen(function* () {
  yield* admin.banUser(actor, userId, { reason });
  const ssf = yield* SsfTransmitter;
  yield* ssf.emit({ _tag: EventType.RiscAccountDisabled }, { userId });
});
```

A receiver hears only about users it added, unless `defaultSubjects: "ALL"`. Adding a subject that names nobody succeeds too, so a receiver cannot test which addresses have accounts.

### Delivery

`emit` stores the event and returns; the push happens in the background, so a slow or failing receiver never delays the request. A failed push is retried up to 5 times with a doubling wait. **Run `flush` on a schedule**, every minute or so: it sends what those retries could not, what a stopped process left behind, and nothing twice when two instances run it. An event no receiver took within `maxAge` (7 days) is dropped and logged.

On Workers, provide a `DeliveryScheduler` over `waitUntil`, as for [detached sends](./sign-in-methods.md#delivery).

Receivers choose the URL this server calls, so it must be `https` and must not name a private or internal host. `allowPrivateEndpoints` lifts that for development.

## Route the discovery document

SSF puts the well-known segment between the host and the issuer's path. For the issuer `https://app.example/api/auth`, receivers fetch

```
https://app.example/.well-known/ssf-configuration/api/auth
```

which is outside the prefix `Http.make` serves. Rewrite it to `/api/auth/.well-known/ssf-configuration`, where the handler answers. With no prefix there is nothing to do.

## Storage

The stores are `SsfStreamStore` (transmitter) and `SsfReplayStore` (receiver). `SsfStreamStore.create` takes the receiver's stream limit and must check it and insert in one atomic step. `layerMemory` on each suits development and tests: it forgets streams and applied events on restart. [`@thomasfosterau/effect-auth-orm`](https://github.com/thomasfosterau/effect-auth/tree/trunk/packages/orm) has both for PostgreSQL, SQLite and D1, over tables `Preset.migrate` creates. They are outside `Preset.layer`:

```ts
import { Portable, Preset, SharedSignalsStores } from "@thomasfosterau/effect-auth-orm";

const ssfStores = Layer.merge(
  SharedSignalsStores.streamLayer(Portable.tables),
  SharedSignalsStores.replayLayer(Portable.tables),
).pipe(Layer.provide(Preset.clientLayer()));
```

`Preset.purgeExpired` deletes the receiver's old records. A store of your own runs `ssfStreamStoreConformance` and `ssfReplayStoreConformance` from `@thomasfosterau/effect-auth/testing`.
