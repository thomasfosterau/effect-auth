/**
 * What an OIDC authentication request asks of the user's sign-in (OIDC Core
 * §3.1.2.1): the pure half of `OidcProviderService.authorize`'s `prompt`,
 * `max_age` and `id_token_hint` handling. Internal.
 */
import * as Array from "effect/Array";
import * as HashSet from "effect/HashSet";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import type * as Types from "./Types.ts";

/** The `prompt` values the provider implements. */
export const OIDC_PROMPTS = ["none", "login", "consent", "select_account", "create"] as const;
type OidcPrompt = (typeof OIDC_PROMPTS)[number];

/** The page a request sends the user to before it can go on. */
export type SignInPrompt = Extract<OidcPrompt, "login" | "select_account" | "create">;

/** The known values of a space-separated `prompt`; others are ignored. */
export const parsePrompts = (prompt = ""): ReadonlyArray<OidcPrompt> => {
  const asked = HashSet.fromIterable(prompt.split(" "));
  return OIDC_PROMPTS.filter((known) => HashSet.has(asked, known));
};

/** Whether `prompt` and `max_age` are well formed: `none` stands alone, an age is whole seconds. */
export const validSignInParameters = (
  prompts: ReadonlyArray<OidcPrompt>,
  maxAge: Option.Option<number>,
): boolean =>
  !(prompts.includes("none") && prompts.length > 1) &&
  Option.match(maxAge, {
    onNone: () => true,
    onSome: (age) => Number.isSafeInteger(age) && age >= 0,
  });

/** Whether a proof made at `at` is older than `max_age` allows; zero always asks for a new one. */
const isStale = (at: number, maxAge: Option.Option<number>, now: number): boolean =>
  Option.exists(maxAge, (age) => age === 0 || now - at > age * 1000);

/**
 * The page the user must see before the request goes on, or `None`.
 * `startedAt` is when this same request first sent them to sign in: a proof
 * made since then answers `prompt=login` and `max_age`, and coming back
 * answers `select_account` and `create`. A session with no known proof time
 * answers neither `login` nor `max_age`.
 */
export const requiredSignIn = (input: {
  readonly prompts: ReadonlyArray<OidcPrompt>;
  readonly maxAge: Option.Option<number>;
  readonly authentication: Option.Option<Types.SessionAuthentication>;
  readonly startedAt: Option.Option<number>;
  readonly now: number;
}): Option.Option<SignInPrompt> => {
  const { authentication, maxAge, now, prompts, startedAt } = input;
  const provedSince = Option.exists(authentication, ({ at }) =>
    Option.exists(startedAt, (started) => at >= started),
  );
  const mustProve =
    prompts.includes("login") ||
    (Option.isSome(maxAge) && Option.isNone(authentication)) ||
    Option.exists(authentication, ({ at }) => isStale(at, maxAge, now));
  if (mustProve && !provedSince) return Option.some("login");
  if (Option.isSome(startedAt)) return Option.none();
  return Array.findFirst(["create", "select_account"] as const, (page) => prompts.includes(page));
};

/** RFC 8176 `amr` values for the library's sign-in methods; one not listed has none. */
const METHOD_REFERENCES: Record.ReadonlyRecord<string, ReadonlyArray<string>> = {
  password: ["pwd"],
  passkey: ["pop"],
  "client-certificate": ["sc"],
  "digital-credential": ["pop"],
  "phone-otp": ["otp", "sms"],
  "email-otp": ["otp"],
  totp: ["otp", "mfa"],
  "backup-code": ["otp", "mfa"],
  "otp-second-factor": ["otp", "mfa"],
};

/** The default `assurance`: `amr` from {@link METHOD_REFERENCES}, and no `acr`. */
export const defaultAssurance = (methods: ReadonlyArray<string>) => ({
  amr: Array.dedupe(
    methods.flatMap((method) => Option.getOrElse(Record.get(METHOD_REFERENCES, method), () => [])),
  ),
});
