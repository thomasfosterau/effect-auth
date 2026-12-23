/**
 * The link between a user and their subject at an identity provider, for a
 * sign-in that receives an ID token alone and so has no provider token to keep.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type { AuthError } from "./Errors.ts";
import type { OAuthAccountStore } from "./oauth/OAuth.ts";

/** Who is who: `subject` at `provider` is `userId`. */
export interface SubjectLink {
  readonly id: string;
  readonly provider: string;
  readonly subject: string;
  readonly userId: string;
  readonly email: string;
}

/**
 * Record `link`. A concurrent first sign-in that linked the subject to the
 * same user is a success; to anyone else, a refusal.
 */
export const linkSubject = (
  links: typeof OAuthAccountStore.Service,
  { email, id, provider, subject, userId }: SubjectLink,
): Effect.Effect<void, AuthError> =>
  Effect.gen(function* () {
    const now = yield* DateTime.now;
    yield* links
      .create({
        id,
        userId,
        provider,
        providerId: subject,
        email,
        accessToken: "",
        createdAt: now,
        updatedAt: now,
      })
      .pipe(
        Effect.catchTag("AuthError", (error) =>
          Effect.flatMap(links.get(provider, subject), (raced) =>
            Option.exists(raced, (link) => link.userId === userId)
              ? Effect.void
              : Effect.fail(error),
          ),
        ),
      );
  });
