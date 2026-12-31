/**
 * Integration: the security notices `SecurityNoticePlugin` sends from the
 * real password and multi-factor services over the in-memory stores.
 */
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { EmailSender, type EmailMessage } from "../Delivery.ts";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { AuthError } from "../Errors.ts";
import { composePlugins, Hooks, makePlugin } from "../Hooks.ts";
import { IdentifierStore } from "../Identifier.ts";
import { MultiFactorGateLayer, MultiFactorService } from "../multifactor/MultiFactor.ts";
import { generateTotp } from "../multifactor/Otp.ts";
import * as Password from "../password/Password.ts";
import { PasswordHasher } from "../password/Password.ts";
import { SessionService } from "../SessionService.ts";
import { inlineDeliveryScheduler } from "../testing/Delivery.ts";
import * as Testing from "../testing/MemoryStores.ts";
import { type SecurityNoticeConfig, SecurityNoticePlugin } from "./SecurityNotice.ts";
import { atTestEpoch } from "../testing/TestEpoch.ts";

const email = "ada@example.com";
const password = "correct horse battery staple";

/** The password and TOTP services with the notices on, recording every email into `sent`. */
const services = (
  sent: Array<EmailMessage>,
  config: SecurityNoticeConfig = {},
  extra: ReadonlyArray<Layer.Layer<Hooks, never, Hooks>> = [],
) => {
  const stores = Layer.mergeAll(
    Testing.layer,
    Layer.succeed(PasswordHasher)(Password.pbkdf2Hasher({ iterations: 1000 })),
    Layer.succeed(EmailSender, {
      send: (message) => Effect.sync(() => void sent.push(message)),
    }),
  );
  const hooks = composePlugins<EmailSender | IdentifierStore>([
    SecurityNoticePlugin(config),
    ...extra,
  ]).pipe(Layer.provide(Hooks.Unthrottled), Layer.provideMerge(stores));
  return MultiFactorGateLayer.pipe(
    Layer.provideMerge(EmailPasswordService.layer()),
    Layer.provideMerge(MultiFactorService.layer({ issuer: "Test" })),
    Layer.provideMerge(
      SessionService.layer({
        sessionExpiresIn: { activePeriod: 3_600_000, idlePeriod: 3_600_000 },
      }),
    ),
    Layer.provideMerge(hooks),
    Layer.provideMerge(inlineDeliveryScheduler),
  );
};

/** Sign Ada up with a verified address, answering with her user id. */
const signUpAda = (verified = true) =>
  Effect.gen(function* () {
    const emailPassword = yield* EmailPasswordService;
    const { user } = yield* emailPassword.signUp({ email, password });
    if (verified) {
      const identifiers = yield* IdentifierStore;
      const [identifier] = yield* identifiers.listByUser(user.id);
      assert(identifier !== undefined, "sign-up claims the address");
      yield* identifiers.setVerified(identifier.id, yield* DateTime.now);
    }

    return user.id;
  });

/** Enable and confirm TOTP for `userId`, answering with the secret. */
const enrol = (userId: string) =>
  Effect.gen(function* () {
    const multiFactor = yield* MultiFactorService;
    const { secret } = yield* multiFactor.enable(userId, password);
    yield* multiFactor.confirmEnable(userId, yield* generateTotp(secret));

    return secret;
  });

const purposes = (sent: ReadonlyArray<EmailMessage>) => sent.map((message) => message.purpose);

describe("SecurityNoticePlugin", () => {
  it.effect(
    "tells the verified address about a password change, with no token in the message",
    () =>
      Effect.gen(function* () {
        const sent: Array<EmailMessage> = [];
        yield* Effect.gen(function* () {
          const userId = yield* signUpAda();
          const emailPassword = yield* EmailPasswordService;
          yield* emailPassword.changePassword({
            userId,
            currentPassword: password,
            newPassword: "another horse battery staple",
          });
        }).pipe(Effect.provide(services(sent, { reviewUrl: "https://example.com/security" })));
        expect(sent).toEqual([
          {
            to: email,
            purpose: "security-notice:password-changed",
            params: { firstPassword: "false", url: "https://example.com/security" },
          },
        ]);
      }),
  );

  it.effect("sends nothing to an unverified address", () =>
    Effect.gen(function* () {
      const sent: Array<EmailMessage> = [];
      yield* Effect.gen(function* () {
        const userId = yield* signUpAda(false);
        const emailPassword = yield* EmailPasswordService;
        yield* emailPassword.changePassword({
          userId,
          currentPassword: password,
          newPassword: "another horse battery staple",
        });
      }).pipe(Effect.provide(services(sent)));
      expect(sent).toEqual([]);
    }),
  );

  it.effect("tells the user about each second-factor change", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const sent: Array<EmailMessage> = [];
      yield* Effect.gen(function* () {
        const userId = yield* signUpAda();
        yield* enrol(userId);
        const multiFactor = yield* MultiFactorService;
        yield* multiFactor.regenerateBackupCodes(userId, password);
        yield* multiFactor.disable(userId, password);
      }).pipe(Effect.provide(services(sent)));
      expect(sent.map((message) => message.params)).toEqual([
        { kind: "totp", change: "added" },
        { kind: "backup-codes", change: "regenerated" },
        { kind: "totp", change: "removed" },
      ]);
      expect(Array.dedupe(purposes(sent))).toEqual(["security-notice:multi-factor-changed"]);
    }),
  );

  it.effect("tells the user once per cooldown that a correct password met a wrong code", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const sent: Array<EmailMessage> = [];
      yield* Effect.gen(function* () {
        const userId = yield* signUpAda();
        yield* enrol(userId);
        sent.length = 0;
        const emailPassword = yield* EmailPasswordService;
        const multiFactor = yield* MultiFactorService;
        const { secondFactor } = yield* emailPassword.signIn({ email, password });
        assert(secondFactor !== undefined, "a second factor is required");
        yield* Effect.flip(multiFactor.verifyTotp(secondFactor.token, "000000x"));
        yield* Effect.flip(multiFactor.verifyBackupCode(secondFactor.token, "nope-nope"));
        // An unknown challenge names no account: nobody to tell.
        yield* Effect.flip(multiFactor.verifyTotp("no-such-challenge", "123456"));
      }).pipe(Effect.provide(services(sent)));
      expect(sent).toEqual([
        { to: email, purpose: "security-notice:second-factor-failed", params: { method: "totp" } },
      ]);
    }),
  );

  it.effect("leaves out a notice that is turned off", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const sent: Array<EmailMessage> = [];
      yield* Effect.gen(function* () {
        const userId = yield* signUpAda();
        yield* enrol(userId);
      }).pipe(Effect.provide(services(sent, { notices: { "multi-factor-changed": false } })));
      expect(sent).toEqual([]);
    }),
  );

  it.effect("never fails the change when a hook does", () =>
    Effect.gen(function* () {
      const sent: Array<EmailMessage> = [];
      const failing = makePlugin({
        afterChangePassword: () => Effect.fail(new AuthError({ message: "the hook is down" })),
      });
      const outcome = yield* Effect.gen(function* () {
        const userId = yield* signUpAda();
        const emailPassword = yield* EmailPasswordService;
        yield* emailPassword.changePassword({
          userId,
          currentPassword: password,
          newPassword: "another horse battery staple",
        });

        return Option.some("changed");
      }).pipe(Effect.provide(services(sent, {}, [failing])));
      expect(outcome).toEqual(Option.some("changed"));
      expect(purposes(sent)).toEqual(["security-notice:password-changed"]);
    }),
  );
});
