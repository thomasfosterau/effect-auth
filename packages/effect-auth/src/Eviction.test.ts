import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { ApiKeyStore } from "./ApiKey.ts";
import { EmailPasswordService } from "./email/EmailPassword.ts";
import { EmailVerificationStore } from "./email/EmailVerification.ts";
import { firstProofServices, proveAddress } from "./FirstProof.ts";
import { IdentifierStore } from "./Identifier.ts";
import { PasswordResetService } from "./password/PasswordReset.ts";
import { SessionService } from "./SessionService.ts";
import { makeFixture, PW } from "./testing/HttpFixture.ts";
import { memoryApiKeyStore } from "./testing/MemoryStores.ts";
import { purgeUser } from "./UserPurge.ts";

const EMAIL = "late@example.com";
const NEW_PASSWORD = "another-strong-password-9";

/**
 * The services with an `ApiKeyStore` added after they are built, as an
 * application that mounts API keys in a later layer does.
 */
const lateServices = (fixture: ReturnType<typeof makeFixture>) =>
  Layer.succeed(ApiKeyStore, memoryApiKeyStore()).pipe(Layer.provideMerge(fixture.services));

/** A new user holding one API key. */
const userWithKey = Effect.fn("userWithKey")(function* () {
  const { user } = yield* (yield* EmailPasswordService).signUp({ email: EMAIL, password: PW });
  const keys = yield* ApiKeyStore;
  yield* keys.create({
    id: "key",
    start: "abcdef",
    keyHash: "hash",
    userId: user.id,
    enabled: true,
    metadata: {},
    createdAt: DateTime.makeUnsafe(0),
    updatedAt: DateTime.makeUnsafe(0),
  });

  return { userId: user.id, held: keys.listByUserId(user.id) };
});

describe("API keys whose store is added after the services that revoke them", () => {
  it.effect("go on a password change", () =>
    Effect.gen(function* () {
      const { userId, held } = yield* userWithKey();
      yield* (yield* EmailPasswordService).changePassword({
        userId,
        currentPassword: PW,
        newPassword: NEW_PASSWORD,
      });
      expect(yield* held).toEqual([]);
    }).pipe(Effect.provide(lateServices(makeFixture()))),
  );

  it.effect("go on a password reset", () => {
    const fixture = makeFixture();
    return Effect.gen(function* () {
      const { held } = yield* userWithKey();
      const resets = yield* PasswordResetService;
      yield* resets.requestPasswordReset(EMAIL);
      yield* resets.resetPassword(Array.getUnsafe(fixture.sentResetTokens, 0), NEW_PASSWORD);
      expect(yield* held).toEqual([]);
    }).pipe(Effect.provide(lateServices(fixture)));
  });

  it.effect("go when the user is deleted", () =>
    Effect.gen(function* () {
      const { userId, held } = yield* userWithKey();
      yield* purgeUser(
        {
          identifiers: Option.none(),
          revokeSessions: () => Effect.void,
          deleteUser: () => Effect.void,
        },
        userId,
      );
      expect(yield* held).toEqual([]);
    }).pipe(Effect.provide(lateServices(makeFixture()))),
  );

  it.effect("go on a first proof, which keeps the verifications sent to that address", () =>
    Effect.gen(function* () {
      const { userId, held } = yield* userWithKey();
      const identifiers = yield* IdentifierStore;
      const swept: Array<string> = [];
      const services = yield* firstProofServices({
        identifiers,
        passwords: { clearPasswordHash: () => Effect.void },
        sessions: yield* SessionService,
      });
      const address = Array.getUnsafe(yield* identifiers.listByUser(userId), 0);
      expect(address.verified).toBe(false);
      yield* proveAddress(services, address).pipe(
        Effect.provide(
          Layer.mock(EmailVerificationStore, {
            deleteByUserId: (id) => Effect.sync(() => void swept.push(id)),
          }),
        ),
      );
      expect(yield* held).toEqual([]);
      expect(swept).toEqual([]);
    }).pipe(Effect.provide(lateServices(makeFixture()))),
  );
});
