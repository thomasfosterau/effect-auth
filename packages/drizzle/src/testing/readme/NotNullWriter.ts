// README:begin
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { SecureRandom } from "effect/crypto";
import * as Auth from "@thomasfosterau/effect-auth";

// `email` NOT NULL: the row can't be inserted without the address.
const createUser: (typeof Auth.Email.EmailPasswordStore.Service)["createUser"] = (input) =>
  Effect.gen(function* () {
    const email = input.identifier;
    if (email?.type !== "email") {
      return yield* new Auth.Errors.AuthError({ message: "A user needs an email address" });
    }
    const id = SecureRandom.uuidV4Unsafe();
    const now = yield* DateTime.now;
    const stamp = DateTime.toDateUtc(now);
    yield* Effect.tryPromise({
      try: () =>
        db.insert(appUsers).values({
          userId: id,
          name: input.name ?? null,
          email: email.value,
          emailVerified: email.verified,
          emailVerifiedAt: Option.getOrNull(
            Option.map(Option.fromUndefinedOr(email.verifiedAt), DateTime.toDateUtc),
          ), // only if the table maps it
          createdAt: stamp,
          updatedAt: stamp,
        }),
      catch: (cause) => new Auth.Errors.AuthError({ message: "insert into users failed", cause }),
    });

    // A plain INSERT: when it succeeds, this call created the user.
    const user = {
      id,
      ...(input.name !== undefined && { name: input.name }),
      createdAt: now,
      updatedAt: now,
      attributes: {},
    };
    return { user, created: true };
  });
// README:end

import { db, notNullUsers as appUsers } from "./tables.ts";

/** The Drizzle guide's NOT NULL writer. */
export { createUser };
