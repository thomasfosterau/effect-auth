import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as EmailService from "@thomasfosterau/effect-connect/EmailService";
import * as ConnectErrors from "@thomasfosterau/effect-connect/Errors";
import * as SmsService from "@thomasfosterau/effect-connect/SmsService";
import {
  EmailSender,
  SmsSender,
  defaultEmailRender,
  defaultSmsRender,
  emailCallbacks,
  smsCallbacks,
  type EmailMessage,
  type SmsMessage,
} from "./Delivery.ts";
import { AuthError, MagicLinkError } from "./Errors.ts";
import {
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
  type IdentifierType,
} from "./Identifier.ts";
import type * as Types from "./Types.ts";

const user = (attributes: Types.Attributes = {}): Types.User => ({
  id: "u1",
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  attributes,
});

/** An in-memory IdentifierStore pre-seeded with identifiers for user `u1`. */
const identifierStoreWith = (
  ...entries: Array<{ type: IdentifierType; value: string; verified?: boolean }>
) => {
  const records = MutableHashMap.empty<string, Identifier>();
  Array.forEach(entries, (entry) => {
    const identifier = makeIdentifier({
      userId: "u1",
      type: entry.type,
      value: entry.value,
      verified: entry.verified ?? true,
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(records, identifier.id, identifier);
  });
  return memoryIdentifierStore(records);
};

const captureEmailSender = () => {
  const sent: EmailMessage[] = [];
  const sender: typeof EmailSender.Service = {
    send: (message) => Effect.sync(() => void sent.push(message)),
  };
  return { sent, sender };
};

const failingEmailSender: typeof EmailSender.Service = {
  send: () => Effect.fail(new AuthError({ message: "provider down" })),
};

describe("emailCallbacks", () => {
  it.effect("routes every email flow through the sender with stable purposes", () =>
    Effect.gen(function* () {
      const { sent, sender } = captureEmailSender();
      const cb = emailCallbacks(
        sender,
        identifierStoreWith({ type: "email", value: "alice@example.com" }),
      );

      yield* cb.sendVerificationEmail("a@example.com", "tok-1");
      yield* cb.sendMagicLink("b@example.com", "tok-2");
      yield* cb.sendVerificationOtp("c@example.com", "123456", "sign-in");
      yield* cb.sendResetPassword("d@example.com", "tok-3");
      yield* cb.sendChangeEmailVerification({
        user: user(),
        newEmail: "new@example.com",
        token: "tok-4",
      });
      yield* cb.sendDeleteAccountVerification({
        user: user(),
        email: Option.some("alice@example.com"),
        token: "tok-5",
      });
      yield* cb.sendSecondFactorOtp(user(), "654321");
      yield* cb.sendExistingAccountNotice("e@example.com");
      yield* cb.sendEmailChangeNotice({
        user: user(),
        oldEmail: "alice@example.com",
        newEmail: "new@example.com",
      });

      expect(sent).toEqual([
        { to: "a@example.com", purpose: "email-verification", params: { token: "tok-1" } },
        { to: "b@example.com", purpose: "magic-link", params: { token: "tok-2" } },
        { to: "c@example.com", purpose: "email-otp:sign-in", params: { otp: "123456" } },
        { to: "d@example.com", purpose: "password-reset", params: { token: "tok-3" } },
        { to: "new@example.com", purpose: "change-email", params: { token: "tok-4" } },
        { to: "alice@example.com", purpose: "delete-account", params: { token: "tok-5" } },
        { to: "alice@example.com", purpose: "second-factor-otp", params: { otp: "654321" } },
        { to: "e@example.com", purpose: "existing-account", params: {} },
        {
          to: "alice@example.com",
          purpose: "email-change-requested",
          params: { newEmail: "new@example.com" },
        },
      ]);
    }),
  );

  it.effect("fails when the user has no email identifier for email-bound deliveries", () =>
    Effect.gen(function* () {
      const { sent, sender } = captureEmailSender();
      const cb = emailCallbacks(sender, identifierStoreWith());

      // These fail before ever reaching the sender (no address to dispatch
      // to), so — unlike a send failure — they still surface synchronously.
      const otpError = yield* Effect.flip(cb.sendSecondFactorOtp(user(), "1"));
      expect(otpError).toBeInstanceOf(AuthError);
      expect(otpError.message).toMatch(/no email/);

      const deleteError = yield* Effect.flip(
        cb.sendDeleteAccountVerification({ user: user(), email: Option.none(), token: "t" }),
      );
      expect(deleteError).toBeInstanceOf(AuthError);
      expect(deleteError.message).toMatch(/no email/);

      expect(sent).toEqual([]);
    }),
  );

  it.effect("awaits the send, so a failed send fails the caller", () =>
    Effect.gen(function* () {
      const cb = emailCallbacks(failingEmailSender, identifierStoreWith());

      const error = yield* Effect.flip(cb.sendMagicLink("a@example.com", "t"));

      // The error `MagicLinkConfig` takes, so the callback needs no adapting.
      expect(error).toBeInstanceOf(MagicLinkError);
      expect(error.message).toBe("provider down");
      expect(error.cause).toBeInstanceOf(AuthError);
    }),
  );
});

describe("smsCallbacks", () => {
  it.effect("routes phone OTP and second-factor OTP through the sender", () =>
    Effect.gen(function* () {
      const sent: SmsMessage[] = [];
      const sender: typeof SmsSender.Service = {
        send: (message) => Effect.sync(() => void sent.push(message)),
      };
      const cb = smsCallbacks(
        sender,
        identifierStoreWith({ type: "phone", value: "+15559876543" }),
      );

      yield* cb.sendPhoneOtp("+15551234567", "111222", "sign-in");
      yield* cb.sendSecondFactorOtp(user(), "333444");

      expect(sent).toEqual([
        { to: "+15551234567", purpose: "phone-otp:sign-in", params: { otp: "111222" } },
        { to: "+15559876543", purpose: "second-factor-otp", params: { otp: "333444" } },
      ]);
    }),
  );

  it.effect("fails when the user has no phone number for second-factor OTP", () =>
    Effect.gen(function* () {
      const sender: typeof SmsSender.Service = { send: () => Effect.void };
      const cb = smsCallbacks(sender, identifierStoreWith());

      const error = yield* Effect.flip(cb.sendSecondFactorOtp(user(), "1"));
      expect(error).toBeInstanceOf(AuthError);
      expect(error.message).toMatch(/no phone number/);
    }),
  );
});

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

describe("logging transports", () => {
  it.effect("send nothing and log the recipient and purpose, never the params", () =>
    Effect.gen(function* () {
      const lines: unknown[] = [];
      const capture = Logger.layer([Logger.make(({ message }) => void lines.push(message))]);

      yield* Effect.gen(function* () {
        const email = yield* EmailSender;
        const sms = yield* SmsSender;
        yield* email.send({
          to: "a@example.com",
          purpose: "magic-link",
          params: { token: "secret-token" },
        });
        yield* sms.send({
          to: "+61400000000",
          purpose: "phone-otp:sign-in",
          params: { otp: "123456" },
        });
      }).pipe(Effect.provide(Layer.mergeAll(EmailSender.logging, SmsSender.logging, capture)));

      const logged = encodeJson(lines);
      expect(lines).toHaveLength(2);
      expect(logged).toContain("a@example.com");
      expect(logged).toContain("magic-link");
      expect(logged).toContain("phone-otp:sign-in");
      expect(logged).not.toContain("secret-token");
      expect(logged).not.toContain("123456");
    }),
  );
});

describe("defaultEmailRender", () => {
  it("uses a purpose-keyed subject and includes the OTP in the body", () => {
    const rendered = defaultEmailRender({
      to: "user@example.com",
      purpose: "email-otp:sign-in",
      params: { otp: "123456" },
    });
    expect(rendered.subject).toBe("Your verification code");
    expect(rendered.text).toContain("123456");
  });

  it("puts a url ahead of a bare token, and falls back to the token", () => {
    const withUrl = defaultEmailRender({
      to: "user@example.com",
      purpose: "magic-link",
      params: { token: "tok_abc", url: "https://example.com/verify?token=tok_abc" },
    });
    expect(withUrl.text).toContain("https://example.com/verify?token=tok_abc");
    expect(withUrl.text).not.toContain("Your token:");
    const tokenOnly = defaultEmailRender({
      to: "user@example.com",
      purpose: "password-reset",
      params: { token: "reset-token" },
    });
    expect(tokenOnly.text).toContain("reset-token");
  });

  it("tells the holder of an address that someone tried to sign up with it", () => {
    const rendered = defaultEmailRender({ to: "a@b.com", purpose: "existing-account", params: {} });
    expect(rendered.subject).toBe("Someone tried to sign up with your email address");
    expect(rendered.text).toContain("reset your password");
  });

  it("tells the current address which address an email change asks for", () => {
    const rendered = defaultEmailRender({
      to: "a@b.com",
      purpose: "email-change-requested",
      params: { newEmail: "new@example.com" },
    });
    expect(rendered.subject).toBe("Your email address is being changed");
    expect(rendered.text).toContain("new@example.com");
    expect(rendered.text).toContain("change your password");
  });

  it("falls back for unknown purposes and empty params", () => {
    const rendered = defaultEmailRender({ to: "a@b.com", purpose: "custom", params: {} });
    expect(rendered.subject).toBe("Action required");
    expect(rendered.text).toBe("Please continue in the app.");
  });
});

describe("defaultSmsRender", () => {
  it("leads OTP purposes with a verification line and the code", () => {
    expect(
      defaultSmsRender({ to: "+61400000000", purpose: "phone-otp:sign-in", params: { otp: "1" } }),
    ).toBe("Your verification code: 1");
    expect(defaultSmsRender({ to: "+61400000000", purpose: "custom", params: {} })).toBe("Message");
  });
});

describe("effect-connect bridges", () => {
  const magicLink: EmailMessage = {
    to: "ada@example.com",
    purpose: "magic-link",
    params: { token: "t" },
  };

  it.effect("renders and sends an email through the EmailService", () =>
    Effect.gen(function* () {
      const layer = EmailSender.layerConnect({
        from: { email: "noreply@example.com", name: "App" },
        render: (message) => ({ subject: message.purpose, html: "<p>hi</p>" }),
      }).pipe(Layer.provideMerge(EmailService.EmailService.layerRecording()));

      const sent = yield* Effect.gen(function* () {
        yield* (yield* EmailSender).send(magicLink);
        return yield* (yield* EmailService.Recording).sent;
      }).pipe(Effect.provide(layer));

      expect(sent).toMatchObject([
        {
          from: { email: "noreply@example.com", name: "App" },
          to: [{ email: "ada@example.com" }],
          subject: "magic-link",
          html: "<p>hi</p>",
        },
      ]);
    }),
  );

  it.effect("fails a provider error as an AuthError carrying it", () =>
    Effect.gen(function* () {
      const providerError = new ConnectErrors.EmailSendError({
        provider: "resend",
        message: "rejected",
        reason: new ConnectErrors.Rejected({ status: Option.some(422) }),
      });
      const sender = EmailSender.fromConnect(
        { send: () => Effect.fail(providerError), sendBatch: () => Effect.fail(providerError) },
        { from: { email: "noreply@example.com" } },
      );

      const error = yield* Effect.flip(sender.send(magicLink));

      expect(error).toBeInstanceOf(AuthError);
      expect(error.message).toBe("Email delivery via resend failed: rejected");
      expect(error.cause).toBe(providerError);
    }),
  );

  it.effect(
    "renders and sends an SMS through the SmsService, with the provider's sender by default",
    () =>
      Effect.gen(function* () {
        const layer = SmsSender.layerConnect().pipe(
          Layer.provideMerge(SmsService.SmsService.layerRecording()),
        );
        const message: SmsMessage = {
          to: "+61412345678",
          purpose: "second-factor-otp",
          params: { otp: "654321" },
        };

        const sent = yield* Effect.gen(function* () {
          yield* (yield* SmsSender).send(message);
          return yield* (yield* SmsService.Recording).sent;
        }).pipe(Effect.provide(layer));

        expect(sent).toMatchObject([
          { to: "+61412345678", body: "Your verification code: 654321" },
        ]);
      }),
  );

  it.effect("fails an SMS provider error as an AuthError", () =>
    Effect.gen(function* () {
      const providerError = new ConnectErrors.SmsSendError({
        provider: "twilio",
        message: "unreachable",
        reason: new ConnectErrors.TransportFailure(),
      });
      const sender = SmsSender.fromConnect(
        { send: () => Effect.fail(providerError), sendBatch: () => Effect.fail(providerError) },
        { from: "App" },
      );

      const error = yield* Effect.flip(
        sender.send({ to: "+61412345678", purpose: "custom", params: {} }),
      );

      expect(error.message).toBe("SMS delivery via twilio failed: unreachable");
      expect(error.cause).toBe(providerError);
    }),
  );

  it.effect(
    "refuses an unsendable email before the provider, without its content in the error",
    () =>
      Effect.gen(function* () {
        const layer = EmailSender.layerConnect({
          from: { email: "noreply@example.com" },
          render: ({ params }) => ({ subject: `Your code: ${params.otp}\nBcc: eve@example.com` }),
        }).pipe(Layer.provideMerge(EmailService.EmailService.layerRecording()));

        const { error, sent } = yield* Effect.gen(function* () {
          const failure = yield* Effect.flip(
            (yield* EmailSender).send({
              to: "ada@example.com",
              purpose: "second-factor-otp",
              params: { otp: "654321" },
            }),
          );
          const messages = yield* (yield* EmailService.Recording).sent;

          return { error: failure, sent: messages };
        }).pipe(Effect.provide(layer));

        expect(error.message).toBe("Email not sent: The email message is invalid");
        const { cause } = error;
        assert(cause instanceof ConnectErrors.EmailValidationError);
        expect(cause.issues.join("\n")).toContain("subject");
        expect(cause.issues.join("\n")).not.toContain("654321");
        expect(sent).toEqual([]);
      }),
  );

  it.effect("refuses an SMS to a number that is not E.164 before the provider", () =>
    Effect.gen(function* () {
      const layer = SmsSender.layerConnect().pipe(
        Layer.provideMerge(SmsService.SmsService.layerRecording()),
      );

      const { error, sent } = yield* Effect.gen(function* () {
        const failure = yield* Effect.flip(
          (yield* SmsSender).send({
            to: "0412 345 678",
            purpose: "second-factor-otp",
            params: { otp: "654321" },
          }),
        );
        const messages = yield* (yield* SmsService.Recording).sent;

        return { error: failure, sent: messages };
      }).pipe(Effect.provide(layer));

      expect(error.message).toBe("SMS not sent: The SMS message is invalid");
      expect(error.cause).toBeInstanceOf(ConnectErrors.SmsValidationError);
      expect(sent).toEqual([]);
    }),
  );
});
