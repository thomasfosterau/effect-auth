# Identity verification (KYC)

A verified email says who can read an inbox, not who someone is. `@thomasfosterau/effect-auth/IdentityVerification` sends a signed-in user to a vendor that checks their identity document, records the outcome on the user, and gates operations on it.

Two vendors ship: [Stripe Identity](https://docs.stripe.com/identity) and [Persona](https://docs.withpersona.com). Another implements [one interface](#another-vendor). To check a credential the user already holds in a wallet, with no vendor, see [wallet credentials](digital-credentials.md).

## Set up

```ts
import { Config, Effect, Layer } from "effect";
import { FetchHttpClient } from "effect/http";
import {
  IdentityVerificationService,
  stripeIdentity,
} from "@thomasfosterau/effect-auth/IdentityVerification";

const identityVerification = Layer.unwrap(
  Effect.gen(function* () {
    return IdentityVerificationService.layer(
      stripeIdentity({
        apiKey: yield* Config.Redacted("STRIPE_IDENTITY_KEY"),
        webhookSecret: yield* Config.Redacted("STRIPE_IDENTITY_WEBHOOK_SECRET"),
      }),
    );
  }),
).pipe(Layer.provide(Layer.mergeAll(userServiceStore, identifierStore, FetchHttpClient.layer)));
```

It needs no table: the state lives in the user's attributes. The service reads the `IdentifierStore` when there is one, and then refuses to verify an account whose address nobody has proved.

**Stripe Identity** checks a document and a matching selfie by default. Change that with `document`, or name a flow made in the Dashboard with `verificationFlow`. Send the webhook endpoint the `identity.verification_session.*` events; `redacted` must be selected by name.

**Persona** takes `persona({ apiKey, webhookSecret, templateId })`. Send the webhook the `inquiry.*` events. Persona's `completed` means only that the user reached the last screen, so a user counts as verified once the inquiry is `approved`, by a workflow or a reviewer. Set `completedAs: "approved"` only for a template whose last screen nobody reaches without passing every check.

## Send the user

```ts
const begin = Effect.gen(function* () {
  const user = yield* SessionContext.requireCurrentUser;
  const verification = yield* IdentityVerificationService;
  const { url } = yield* verification.start({
    userId: user.id,
    returnUrl: "https://app.example/verified",
  });
  return HttpServerResponse.redirect(Redacted.value(url));
});
```

Vendors bill per verification, so `start` carries on with one the user left unfinished, and fails with an `IdentityVerificationError` whose `reason` is `already-verified`, `in-progress` or `declined` rather than open another. Pass `restart: true` to open one anyway, for instance once an approval is too old for you. Two calls at once can still open two; rate-limit the route.

Choose `returnUrl` on the server, and read nothing into the user's arrival there. On that page, `refresh(userId)` asks the vendor how it went, since the webhook may still be on its way.

For Stripe's embedded modal, give the browser `clientSecret` instead of redirecting.

## Receive the webhook

Mount a `POST` route that passes on the headers and the raw body. A body parsed and written out again no longer matches its signature.

```ts
import { Effect, Option } from "effect";
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http";

const webhook = HttpRouter.add(
  "POST",
  "/webhooks/identity",
  Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest;
    const verification = yield* IdentityVerificationService;
    const update = yield* verification.handleWebhook({
      headers: request.headers,
      body: yield* request.text,
    });
    if (Option.isSome(update) && update.value.changed) {
      yield* Effect.log(`${update.value.user.id} is now ${update.value.status}`);
    }
    return HttpServerResponse.empty({ status: 200 });
  }).pipe(
    Effect.catchTags({
      IdentityVerificationError: () => Effect.succeed(HttpServerResponse.empty({ status: 400 })),
      // The vendor delivers it again.
      AuthError: () => Effect.succeed(HttpServerResponse.empty({ status: 500 })),
    }),
  ),
);
```

A webhook only says which verification to look at. The service reads that verification from the vendor's API and records what it finds, so a late, repeated or replayed event does no harm, and it ignores a verification it did not start for that user.

During a secret rotation, pass both secrets as `webhookSecret`.

## Require it

```ts
const withdraw = Effect.gen(function* () {
  const user = yield* SessionContext.requireCurrentUser;
  yield* requireVerified(user, { maxAge: "365 days" }); // IdentityVerificationError, "not-verified"
  // …
});
```

`isVerified(user, now, options)` is the same check as a predicate. Both read the user they are given: with the [session cookie cache](../SECURITY.md#the-session-cookie-cache-is-an-authorization-bound) on, that user can be a few minutes old, so read it again from the `UserServiceStore` where a withdrawn approval must count at once.

An approval is withdrawn when the vendor later declines, fails or reopens the verification that gave it. An unfinished or failed second attempt leaves it alone.

## Statuses

| Status       | Stripe Identity                     | Persona                         |
| ------------ | ----------------------------------- | ------------------------------- |
| `pending`    | `requires_input`                    | `created`, `pending`            |
| `processing` | `processing`                        | `completed`, any unknown status |
| `review`     |                                     | `needs_review`                  |
| `approved`   | `verified`                          | `approved`                      |
| `failed`     | `requires_input` and a `last_error` | `failed`                        |
| `declined`   |                                     | `declined`                      |
| `expired`    |                                     | `expired`                       |
| `canceled`   | `canceled`                          |                                 |

`attemptOf(user)` answers the latest verification, with Stripe's `last_error` code as its `reason`.

## Personal data

The library stores the vendor's id, the status and the time, and never a name, a document or a date of birth. The HTTP tier hides the attempt (`identityVerification`) from clients; the approval (`identityVerified`) stays visible.

- `person(userId)` reads the name and, where allowed, the date of birth from the vendor when you need them. Stripe gives the date of birth only to a restricted key that may read detailed results: use one, and set `birthDate: true`.
- `redact(userId)` has the vendor erase what it holds for the user's latest and approved verifications. Deleting a user does not do this. Call `redact` first, since the user's row holds the only record of the ids.

One person can verify two accounts: nothing here compares the people behind them.

## Another vendor

Implement `IdentityVerificationProvider`: `create`, `resume`, `retrieve`, `person`, `redact` and `webhook`. Map a status you don't know to `processing`, never to `approved`. `verifyWebhookSignature` checks the `t=…,v1=…` HMAC-SHA256 signature that many vendors use.
