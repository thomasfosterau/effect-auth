import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as AuthLifecycle from "./AuthLifecycle.ts";
import { EmailOtpService, EmailOtpUserStore } from "./email/EmailOtp.ts";
import { EmailPasswordService, EmailPasswordStore } from "./email/EmailPassword.ts";
import { Hooks } from "./Hooks.ts";
import { EmailVerificationRedemptionDocument } from "./http/HttpApi.ts";
import { IdentifierStore } from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import { SessionService } from "./SessionService.ts";
import * as Testing from "./testing/index.ts";
import { UserService } from "./User.ts";
import { expectDieTag } from "./testing/ResultAssertions.ts";

const passwordOf = (email: string) => `${email}-correct-horse`;

const codeVerification = () => {
  const sent: Array<{ readonly email: string; readonly code: string }> = [];
  const stores = Layer.mergeAll(
    Testing.memoryStores,
    Hooks.Default,
    PasswordHasher.layer({ iterations: 1 }),
    Testing.inlineDeliveryScheduler,
  );
  const services = AuthLifecycle.AuthLifecycleService.layer({
    verification: "code",
    requireEmailVerification: true,
  }).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        EmailPasswordService.layer(),
        EmailOtpService.layer({
          sendVerificationOtp: (email, code) => Effect.sync(() => void sent.push({ email, code })),
        }),
        UserService.layer(),
      ),
    ),
    Layer.provideMerge(SessionService.layer(Testing.defaultSessionConfig)),
    Layer.provideMerge(
      Layer.effect(
        EmailOtpUserStore,
        Effect.map(EmailPasswordStore, (store) => ({ createUser: store.createUser })),
      ),
    ),
    Layer.provideMerge(stores),
  );
  const lastCode = (email: string) => sent.findLast((message) => message.email === email)?.code;
  return { services, sent, lastCode };
};

const signUp = Effect.fn(function* (email: string) {
  const lifecycle = yield* AuthLifecycle.AuthLifecycleService;
  return yield* lifecycle.signUp({ email, password: passwordOf(email) });
});

const verifyEmailCode = Effect.fn(function* (input: AuthLifecycle.VerifyEmailCodeInput) {
  const lifecycle = yield* AuthLifecycle.AuthLifecycleService;
  return yield* lifecycle.verifyEmailCode(input);
});

const isVerified = (email: string) =>
  Effect.gen(function* () {
    const identifiers = yield* IdentifierStore;

    return Option.exists(yield* identifiers.getByValue("email", email), (id) => id.verified);
  });

describe('AuthLifecycleService with verification: "code"', () => {
  it.effect(
    "sends a code at sign-up, and the code proves the address and signs its holder in",
    () =>
      Effect.gen(function* () {
        const { services, sent, lastCode } = codeVerification();
        const outcome = yield* Effect.gen(function* () {
          const signedUp = yield* signUp("ada@example.com");
          const code = lastCode("ada@example.com") ?? "";
          const verified = yield* verifyEmailCode({ email: "ada@example.com", code });
          const passwords = yield* EmailPasswordStore;

          return {
            signedUp,
            verified,
            stillHasPassword: Option.isSome(yield* passwords.getPasswordHash(signedUp.user.id)),
            isVerified: yield* isVerified("ada@example.com"),
          };
        }).pipe(Effect.provide(services));
        expect(outcome.signedUp.needsEmailVerification).toBe(true);
        expect(outcome.signedUp.session).toBeUndefined();
        expect(sent).toHaveLength(1);
        expect(sent[0]?.code).toMatch(/^\d{8}$/);
        expect(outcome.verified.user.id).toBe(outcome.signedUp.user.id);
        expect(outcome.verified.session).toBeDefined();
        expect(outcome.isVerified).toBe(true);
        // The first proof clears whatever password the sign-up chose.
        expect(outcome.stillHasPassword).toBe(false);
      }),
  );

  it.effect("refuses a wrong code and a spent one alike", () =>
    Effect.gen(function* () {
      const { services, lastCode } = codeVerification();
      const outcome = yield* Effect.gen(function* () {
        yield* signUp("ada@example.com");
        const code = lastCode("ada@example.com") ?? "";
        const wrongCode = code === "000000" ? "111111" : "000000";
        const wrong = yield* Effect.flip(
          verifyEmailCode({ email: "ada@example.com", code: wrongCode }),
        );
        yield* verifyEmailCode({ email: "ada@example.com", code });
        const spent = yield* Effect.flip(verifyEmailCode({ email: "ada@example.com", code }));

        return { wrong, spent };
      }).pipe(Effect.provide(services));
      expect(outcome.wrong._tag).toBe("EmailVerificationError");
      expect(outcome.spent._tag).toBe("EmailVerificationError");
    }),
  );

  it.effect(
    "refuses a code entered in another user's session, unspent, so its holder can still use it",
    () =>
      Effect.gen(function* () {
        const { services, lastCode } = codeVerification();
        const outcome = yield* Effect.gen(function* () {
          const ada = yield* signUp("ada@example.com");
          const eve = yield* signUp("eve@example.com");
          const code = lastCode("ada@example.com") ?? "";
          const refused = yield* Effect.flip(
            verifyEmailCode({ email: "ada@example.com", code, requesterId: eve.user.id }),
          );
          const afterRefusal = yield* isVerified("ada@example.com");
          const verified = yield* verifyEmailCode({
            email: "ada@example.com",
            code,
            requesterId: ada.user.id,
          });

          return { refused, afterRefusal, verified, ada };
        }).pipe(Effect.provide(services));
        expect(outcome.refused).toMatchObject({
          _tag: "EmailVerificationError",
          message: "Invalid or expired verification code",
        });
        expect(outcome.afterRefusal).toBe(false);
        expect(outcome.verified.user.id).toBe(outcome.ada.user.id);
      }),
  );

  it.effect("dies at build without EmailOtpService", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        AuthLifecycle.AuthLifecycleService.pipe(
          Effect.provide(
            AuthLifecycle.AuthLifecycleService.layer({ verification: "code" }).pipe(
              Layer.provideMerge(UserService.layer()),
              Layer.provideMerge(EmailPasswordService.layer()),
              Layer.provideMerge(SessionService.layer(Testing.defaultSessionConfig)),
              Layer.provideMerge(
                Layer.mergeAll(
                  Testing.memoryStores,
                  Hooks.Default,
                  PasswordHasher.layer({ iterations: 1 }),
                ),
              ),
            ),
          ),
        ),
      );
      expectDieTag(exit, "AuthLifecycleConfigError");
      assertDefect(exit, "AuthLifecycleConfigError");
    }),
  );
});

const assertDefect = (exit: Exit.Exit<unknown, unknown>, tag: string) => {
  const defect = Exit.isFailure(exit) ? Cause.squash(exit.cause) : undefined;
  expect(defect).toMatchObject({ _tag: tag });
};

const decodeRedemption = Schema.decodeUnknownResult(EmailVerificationRedemptionDocument);
const redemptionBody = (attributes: Readonly<Record<string, string>>) => ({
  data: { type: "email-verification-redemptions", attributes },
});

describe("POST /email-verifications/redemptions payload", () => {
  it("takes a link's token or an address and its code", () => {
    expect(decodeRedemption(redemptionBody({ token: "t" }))._tag).toBe("Success");
    expect(
      decodeRedemption(redemptionBody({ email: "ada@example.com", code: "123456" }))._tag,
    ).toBe("Success");
  });

  it("refuses a code without its address", () => {
    expect(decodeRedemption(redemptionBody({ code: "123456" }))._tag).toBe("Failure");
  });
});
