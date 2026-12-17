import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Auth from "@thomasfosterau/effect-auth";
import { afterAll, beforeAll, describe, expect } from "vite-plus/test";
import * as SignUpUserStores from "./SignUpUserStores.ts";
import { engines, runtime } from "./testing/Engines.ts";

engines.forEach(({ label, tables, database }) => {
  const stores = runtime(
    Layer.mergeAll(
      SignUpUserStores.oauthUserLayer(tables),
      SignUpUserStores.magicLinkUserLayer(tables),
    ),
    database,
  );
  beforeAll(() => stores.runPromise(Effect.void));
  afterAll(() => stores.dispose());

  describe(`${label}: sign-up user stores`, () => {
    it.effect("OAuthUserStore creates, reads back and updates a user", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.OAuth.OAuthUserStore;
            const { user, created } = yield* store.createUser({
              name: "Ada",
              attributes: { plan: "pro" },
            });
            expect(created).toBe(true);
            expect(yield* store.getUser(user.id)).toEqual(user);
            const updateUser = yield* Effect.fromNullishOr(store.updateUser);
            const updated = yield* updateUser(user.id, { image: "https://x.test/a.png" });
            expect(updated.name).toBe("Ada");
            expect(updated.image).toBe("https://x.test/a.png");
            expect(updated.attributes).toEqual({ plan: "pro" });
          }),
        ),
      ),
    );

    it.effect("OAuthUserStore fails a missing user with UserNotFoundError", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.OAuth.OAuthUserStore;
            const missing = yield* Effect.flip(store.getUser("no-such-user"));
            expect(missing._tag).toBe("UserNotFoundError");
            const updateUser = yield* Effect.fromNullishOr(store.updateUser);
            const failed = yield* Effect.flip(updateUser("no-such-user", { name: "x" }));
            expect(failed._tag).toBe("AuthError");
          }),
        ),
      ),
    );

    it.effect("MagicLinkUserStore gives every sign-up a fresh user", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.MagicLink.MagicLinkUserStore;
            const first = yield* store.createUser({});
            const second = yield* store.createUser({});
            expect(first.created && second.created).toBe(true);
            expect(first.user.id).not.toBe(second.user.id);
          }),
        ),
      ),
    );
  });
});
