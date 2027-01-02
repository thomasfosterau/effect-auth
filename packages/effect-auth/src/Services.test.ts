import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Duration from "effect/Duration";
import * as DateTime from "effect/DateTime";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import { type EmailMessage, EmailSender } from "./Delivery.ts";
import { PasswordPolicyError } from "./Errors.ts";
import * as HttpServer from "./http/HttpServer.ts";
import { PasswordResetService } from "./password/PasswordReset.ts";
import * as Services from "./Services.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";
import * as MemoryStores from "./testing/MemoryStores.ts";
import { testRootSecretLayer } from "./testing/RootSecret.ts";

const PASSWORD = "correct horse battery staple";
const EMAIL = "ada@example.com";

const links = {
  verifyEmail: "https://app.example/verify?from=email",
  resetPassword: "https://app.example/reset",
};

/** The standard services over the memory stores, and the emails they send. */
const setup = (config: Partial<Services.ServicesConfig> = {}) => {
  const outbox: Array<EmailMessage> = [];
  const layer = Services.layer({
    sessions: "consumer",
    links,
    rootSecret: testRootSecretLayer,
    ...config,
  }).pipe(
    Layer.provideMerge(MemoryStores.layer),
    Layer.provide(
      Layer.succeed(EmailSender, {
        send: (message) => Effect.sync(() => void outbox.push(message)),
      }),
    ),
    Layer.provideMerge(inlineDeliveryScheduler),
  );
  return { outbox, layer };
};

/** The `token` query parameter of a message's link. */
const linkOf = (message: EmailMessage) => new URL(message.params.url ?? "");

describe("Services.layer", () => {
  it.effect("is every service the HTTP handler requires, and starts under strict", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const { dispose } = yield* Effect.promise(() =>
        HttpServer.makeAsync({
          services: layer,
          strict: true,
          trustedProxy: { trustedHeader: "x-forwarded-for" },
        }),
      );
      yield* Effect.promise(dispose);
    }),
  );

  it.effect("holds a sign-up until the link it emails verifies the address", () => {
    const { outbox, layer } = setup({ emailPassword: { requireEmailVerification: true } });
    return Effect.gen(function* () {
      const auth = yield* AuthLifecycleService;
      const held = yield* auth.signUp({ email: EMAIL, password: PASSWORD });
      expect(held.session).toBeUndefined();

      const message = Array.getUnsafe(outbox, 0);
      expect(message.purpose).toBe("email-verification");
      const link = linkOf(message);
      expect(`${link.origin}${link.pathname}`).toBe("https://app.example/verify");
      expect(link.searchParams.get("from")).toBe("email");
      expect(link.searchParams.get("token")).toBe(message.params.token);

      const { session } = yield* auth.verifyEmail({ token: link.searchParams.get("token") ?? "" });
      assert(session);
    }).pipe(Effect.provide(layer));
  });

  it.effect("holds a reset to the password policy sign-up has", () => {
    const { outbox, layer } = setup({ emailPassword: { minPasswordLength: 20 } });
    return Effect.gen(function* () {
      yield* (yield* AuthLifecycleService).signUp({ email: EMAIL, password: PASSWORD });
      const resets = yield* PasswordResetService;
      yield* resets.requestPasswordReset(EMAIL);
      const link = linkOf(Array.getUnsafe(outbox, 0));
      expect(link.pathname).toBe("/reset");
      const error = yield* Effect.flip(
        resets.resetPassword(link.searchParams.get("token") ?? "", "nineteen-characters"),
      );
      expect(error).toBeInstanceOf(PasswordPolicyError);
    }).pipe(Effect.provide(layer));
  });

  it.effect.each([
    { sessions: "consumer", days: 30 },
    { sessions: "sensitive", days: 1 },
  ] as const)("gives a $sessions session $days days", ({ sessions, days }) =>
    Effect.gen(function* () {
      const { session } = yield* (yield* AuthLifecycleService).signUp({
        email: EMAIL,
        password: PASSWORD,
      });
      assert(session);
      expect(
        Duration.toDays(DateTime.distance(session.createdAt, session.expiresAt)),
      ).toBeLessThanOrEqual(days);
    }).pipe(Effect.provide(setup({ sessions }).layer)),
  );

  it.effect.each(["", "/verify", "javascript:alert(1)"])("refuses %j as a link", (verifyEmail) =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.scoped(Layer.build(setup({ links: { ...links, verifyEmail } }).layer)),
      );
      assert(Exit.isFailure(exit));
      expect(Cause.squash(exit.cause)).toMatchObject({
        _tag: "ServicesLinkError",
        link: "verifyEmail",
      });
    }),
  );
});
