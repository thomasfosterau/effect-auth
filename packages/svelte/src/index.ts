/**
 * Svelte bindings for the effect-auth client: {@link atomStore} adapts any Atom
 * to Svelte's store contract, so the session Atoms work with `$store`, and
 * unstyled form components for sign-in, sign-up, re-authentication, password reset, magic links,
 * email codes and passkeys reach the client through {@link setAuthClient}.
 *
 * @example The session as Svelte stores
 * ```svelte
 * <script>
 *   import * as Option from "effect/Option";
 *   const session = sessionStore(registry, auth);
 * </script>
 * {#if Option.isSome($session.data)}Signed in as {$session.data.value.user.email}{/if}
 * ```
 *
 * @module effect-auth-svelte
 */
import type {
  SessionAtoms,
  SessionListState,
  SessionState,
} from "@thomasfosterau/effect-auth/client/atoms";
import type { Atom, AtomRegistry } from "effect/reactivity";

export { authClientKey, getAuthClient, setAuthClient } from "./context.ts";

export { default as SignInForm } from "./forms/SignInForm.svelte";
export { default as SignUpForm } from "./forms/SignUpForm.svelte";
export { default as PasswordResetRequestForm } from "./forms/PasswordResetRequestForm.svelte";
export { default as PasswordResetConfirmForm } from "./forms/PasswordResetConfirmForm.svelte";
export { default as MagicLinkForm } from "./forms/MagicLinkForm.svelte";
export { default as EmailOtpForm } from "./forms/EmailOtpForm.svelte";
export { default as ReauthenticateForm } from "./forms/ReauthenticateForm.svelte";
export { default as PasskeySignInForm } from "./forms/PasskeySignInForm.svelte";
export { default as PasskeyRegistrationForm } from "./forms/PasskeyRegistrationForm.svelte";
export { default as PasskeyUpgrade } from "./forms/PasskeyUpgrade.svelte";

export type {
  AuthFormBaseProps,
  AuthFormClasses,
  AuthSuccess,
  EmailOtpPurpose,
  FormFailure,
  PasskeyView,
  SecondFactorChallenge,
  StatusResponse,
} from "./forms/internal.ts";
export type {
  EmailOtpFormProps,
  EmailOtpLabels,
  MagicLinkFormProps,
  MagicLinkLabels,
  PasskeyRegistrationFormProps,
  PasskeyRegistrationLabels,
  PasskeySignInFormProps,
  PasskeySignInLabels,
  PasskeyUpgradeLabels,
  PasskeyUpgradeProps,
  PasswordResetConfirmFormProps,
  PasswordResetConfirmLabels,
  PasswordResetRequestFormProps,
  PasswordResetRequestLabels,
  ReauthenticateFormProps,
  ReauthenticateLabels,
  SendCaptchaProps,
  SignInFormProps,
  SignInLabels,
  SignUpFormProps,
  SignUpLabels,
} from "./forms/props.ts";

/** Svelte's readable-store contract. */
export interface Readable<T> {
  readonly subscribe: (run: (value: T) => void) => () => void;
}

/**
 * An Atom as a Svelte readable store over `registry`. Subscribing mounts the
 * Atom and calls `run` at once with its value, then on every change;
 * unsubscribing unmounts it. No state is held here: the registry is the store.
 */
export const atomStore = <A>(
  registry: AtomRegistry.AtomRegistry,
  atom: Atom.Atom<A>,
): Readable<A> => ({
  subscribe: (run) => registry.subscribe(atom, run, { immediate: true }),
});

/**
 * The session as a readable store: `atoms.state` through {@link atomStore}.
 * The first subscription starts the session read; session-changing calls on
 * the client refetch it while it is subscribed.
 */
export const sessionStore = (
  registry: AtomRegistry.AtomRegistry,
  atoms: SessionAtoms,
): Readable<SessionState> => atomStore(registry, atoms.state);

/** The state {@link listSessionsStore} emits. */
export type ListSessionsState = SessionListState;

/** A readable store over the user's active sessions, with a refetch handle. */
export interface ListSessionsStore extends Readable<ListSessionsState> {
  /** Re-read the list (after revoking a session, say). */
  readonly refetch: () => void;
}

/**
 * The signed-in user's sessions as a readable store: `atoms.sessionsState`
 * through {@link atomStore}. The first subscription starts the read, a session
 * change refetches it through the Atom graph, and `refetch()` refreshes it.
 */
export const listSessionsStore = (
  registry: AtomRegistry.AtomRegistry,
  atoms: SessionAtoms,
): ListSessionsStore => ({
  ...atomStore(registry, atoms.sessionsState),
  refetch: () => registry.refresh(atoms.sessions),
});
