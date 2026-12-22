/**
 * The props, label sets and default copy of the bundled form components, in a
 * `.ts` module because a Svelte instance script cannot export types.
 *
 * @module forms/props
 */
import type * as Option from "effect/Option";
import type {
  AuthFormBaseProps,
  AuthSuccess,
  PasskeyView,
  EmailOtpPurpose,
  SecondFactorChallenge,
  StatusResponse,
} from "./internal.ts";

/** The second-factor callback of the forms that sign in. */
export interface SecondFactorProps {
  /**
   * Called instead of `onSuccess` when the server answers with a second-factor
   * challenge (`202`): the account has multi-factor on and no session exists
   * yet. Redeem the challenge with `client.multiFactor.continueChallenge`.
   * Without it, such an answer calls neither callback.
   */
  readonly onSecondFactor?: (challenge: SecondFactorChallenge) => void;
}

/** Every visible string `SignInForm` renders. */
export interface SignInLabels extends Record<string, string> {
  readonly email: string;
  readonly username: string;
  readonly password: string;
  readonly submit: string;
  readonly submitPending: string;
  /** Shown when the server's error carries no message of its own. */
  readonly error: string;
}

/** @internal */
export const SIGN_IN_LABELS: SignInLabels = {
  email: "Email",
  username: "Username",
  password: "Password",
  submit: "Sign in",
  submitPending: "Signing in…",
  error: "Sign-in failed. Please check your details and try again.",
};

/** Props for `SignInForm`. */
export interface SignInFormProps extends AuthFormBaseProps<AuthSuccess>, SecondFactorProps {
  /**
   * Which identifier to sign in with. `"email"` (the default) calls
   * `client.signIn`; `"username"` calls `client.signInUsername`, which the
   * server only answers when the username module is configured.
   */
  readonly variant?: "email" | "username";
  readonly labels?: Partial<SignInLabels>;
}

/** Every visible string `SignUpForm` renders. */
export interface SignUpLabels extends Record<string, string> {
  readonly email: string;
  readonly password: string;
  readonly name: string;
  readonly submit: string;
  readonly submitPending: string;
  readonly error: string;
}

/** @internal */
export const SIGN_UP_LABELS: SignUpLabels = {
  email: "Email",
  password: "Password",
  name: "Name",
  submit: "Create account",
  submitPending: "Creating account…",
  error: "Sign-up failed. Please check your details and try again.",
};

/** Props for `SignUpForm`. */
export interface SignUpFormProps extends AuthFormBaseProps<AuthSuccess> {
  /**
   * Render the display-name field. On by default because the client's sign-up
   * payload carries an optional `name`; a blank name is omitted from the
   * request rather than sent as `""`.
   */
  readonly showName?: boolean;
  readonly labels?: Partial<SignUpLabels>;
}

/** Every visible string `PasswordResetRequestForm` renders. */
export interface PasswordResetRequestLabels extends Record<string, string> {
  readonly email: string;
  readonly submit: string;
  readonly submitPending: string;
  /** Rendered in a `role="status"` element once the request succeeds. */
  readonly success: string;
  readonly error: string;
}

/** @internal */
export const PASSWORD_RESET_REQUEST_LABELS: PasswordResetRequestLabels = {
  email: "Email",
  submit: "Send reset link",
  submitPending: "Sending…",
  success: "If that email has an account, a reset link is on its way.",
  error: "Could not send the reset link. Please try again.",
};

/** Props for `PasswordResetRequestForm`. */
export interface PasswordResetRequestFormProps
  extends AuthFormBaseProps<StatusResponse>, SendCaptchaProps {
  readonly labels?: Partial<PasswordResetRequestLabels>;
}

/** Every visible string `PasswordResetConfirmForm` renders. */
export interface PasswordResetConfirmLabels extends Record<string, string> {
  readonly password: string;
  readonly confirmPassword: string;
  readonly submit: string;
  readonly submitPending: string;
  /** Client-side failure when the two password fields disagree. */
  readonly mismatch: string;
  readonly success: string;
  readonly error: string;
}

/** @internal */
export const PASSWORD_RESET_CONFIRM_LABELS: PasswordResetConfirmLabels = {
  password: "New password",
  confirmPassword: "Confirm new password",
  submit: "Reset password",
  submitPending: "Resetting…",
  mismatch: "Those passwords do not match.",
  success: "Your password has been reset.",
  error: "Could not reset your password. The link may have expired.",
};

/** Props for `PasswordResetConfirmForm`. */
export interface PasswordResetConfirmFormProps extends AuthFormBaseProps<StatusResponse> {
  /** The single-use token from the reset email, usually a URL query parameter. */
  readonly token: string;
  readonly labels?: Partial<PasswordResetConfirmLabels>;
}

/** Every visible string `ReauthenticateForm` renders. */
export interface ReauthenticateLabels extends Record<string, string> {
  readonly password: string;
  /** The label of the code input, for `method` `"totp"` or `"email-otp"`. */
  readonly code: string;
  readonly submit: string;
  readonly submitPending: string;
  readonly success: string;
  readonly error: string;
}

/** @internal */
export const REAUTHENTICATE_LABELS: ReauthenticateLabels = {
  password: "Current password",
  code: "Code",
  submit: "Confirm it's you",
  submitPending: "Checking…",
  success: "Thanks, you can continue.",
  error: "That didn't match. Please try again.",
};

/** Props for `ReauthenticateForm`. */
export interface ReauthenticateFormProps extends AuthFormBaseProps<StatusResponse> {
  /**
   * The proof to ask for: the current password (the default), a code from
   * the user's authenticator app (`"totp"`), or an email code the app has
   * sent with `client.emailOtp.send({ email, purpose: "sign-in" })` (`"email-otp"`).
   */
  readonly method?: "password" | "totp" | "email-otp";
  readonly labels?: Partial<ReauthenticateLabels>;
}

/** Every visible string `MagicLinkForm` renders. */
export interface MagicLinkLabels extends Record<string, string> {
  readonly email: string;
  readonly submit: string;
  readonly submitPending: string;
  readonly success: string;
  readonly error: string;
}

/** @internal */
export const MAGIC_LINK_LABELS: MagicLinkLabels = {
  email: "Email",
  submit: "Email me a sign-in link",
  submitPending: "Sending…",
  success: "Check your inbox for your sign-in link.",
  error: "Could not send the sign-in link. Please try again.",
};

/** Props for `MagicLinkForm`. */
/**
 * The captcha token for a code or link send, read when the form submits. Pass
 * it when the server's `CaptchaPlugin` guards sends (its `sendCode` endpoint,
 * on by default): render your captcha widget beside the form and return its
 * current token, or `None` before it has one (the server then refuses the
 * send). Omit it when sends are not captcha-guarded.
 */
export interface SendCaptchaProps {
  readonly captchaToken?: () => Option.Option<string>;
}

export interface MagicLinkFormProps extends AuthFormBaseProps<StatusResponse>, SendCaptchaProps {
  readonly labels?: Partial<MagicLinkLabels>;
}

/** Every visible string `EmailOtpForm` renders. */
export interface EmailOtpLabels extends Record<string, string> {
  readonly email: string;
  readonly code: string;
  readonly sendSubmit: string;
  readonly sendPending: string;
  readonly verifySubmit: string;
  readonly verifyPending: string;
  /** Shown above the code field once the code has been sent. */
  readonly sent: string;
  /** Button that returns to the email step. */
  readonly restart: string;
  readonly sendError: string;
  readonly verifyError: string;
}

/** @internal */
export const EMAIL_OTP_LABELS: EmailOtpLabels = {
  email: "Email",
  code: "Sign-in code",
  sendSubmit: "Email me a code",
  sendPending: "Sending…",
  verifySubmit: "Sign in",
  verifyPending: "Verifying…",
  sent: "We emailed you a sign-in code.",
  restart: "Use a different email",
  sendError: "Could not send the code. Please try again.",
  verifyError: "That code was not accepted. Please try again.",
};

/** Props for `EmailOtpForm`. */
export interface EmailOtpFormProps
  extends AuthFormBaseProps<AuthSuccess>, SendCaptchaProps, SecondFactorProps {
  /**
   * What the emailed code is for. Defaults to `"sign-in"`, the only purpose
   * whose verification issues a session.
   */
  readonly purpose?: EmailOtpPurpose;
  readonly labels?: Partial<EmailOtpLabels>;
}

/** Every visible string `PasskeySignInForm` renders. */
export interface PasskeySignInLabels extends Record<string, string> {
  readonly submit: string;
  readonly submitPending: string;
  readonly error: string;
}

/** @internal */
export const PASSKEY_SIGN_IN_LABELS: PasskeySignInLabels = {
  submit: "Sign in with a passkey",
  submitPending: "Waiting for your passkey…",
  error: "Passkey sign-in failed. Please try again.",
};

/** Props for `PasskeySignInForm`. */
export interface PasskeySignInFormProps extends AuthFormBaseProps<AuthSuccess>, SecondFactorProps {
  /**
   * Also offer the passkeys in the browser's autofill from the moment the
   * form mounts, where the browser supports it: put
   * `autocomplete="username webauthn"` on the page's username or email input.
   * Pressing the button or leaving the page cancels the autofill request.
   */
  readonly conditional?: boolean;
  readonly labels?: Partial<PasskeySignInLabels>;
}

/** Every visible string `PasskeyRegistrationForm` renders. */
export interface PasskeyRegistrationLabels extends Record<string, string> {
  readonly name: string;
  readonly submit: string;
  readonly submitPending: string;
  readonly success: string;
  readonly error: string;
}

/** @internal */
export const PASSKEY_REGISTRATION_LABELS: PasskeyRegistrationLabels = {
  name: "Passkey name (optional)",
  submit: "Add a passkey",
  submitPending: "Waiting for your passkey…",
  success: "Passkey added.",
  error: "Could not add the passkey. Please try again.",
};

/** Props for `PasskeyRegistrationForm`. */
export interface PasskeyRegistrationFormProps extends AuthFormBaseProps<PasskeyView> {
  /** Hide the name field (the passkey is then unnamed). Default `true`, shown. */
  readonly showName?: boolean;
  readonly labels?: Partial<PasskeyRegistrationLabels>;
}

/** Every visible string `PasskeyUpgrade` renders. */
export interface PasskeyUpgradeLabels extends Record<string, string> {
  readonly prompt: string;
  readonly submit: string;
  readonly submitPending: string;
  readonly dismiss: string;
  readonly error: string;
}

/** @internal */
export const PASSKEY_UPGRADE_LABELS: PasskeyUpgradeLabels = {
  prompt: "Sign in faster next time with a passkey.",
  submit: "Add a passkey",
  submitPending: "Waiting for your passkey…",
  dismiss: "Not now",
  error: "Could not add the passkey. Please try again.",
};

/** Props for `PasskeyUpgrade`. */
export interface PasskeyUpgradeProps extends AuthFormBaseProps<PasskeyView> {
  /**
   * Called when no passkey is added: the user declined the prompt, or there was
   * nothing to offer (they hold a passkey, or the browser supports none).
   */
  readonly onDismiss?: () => void;
  readonly labels?: Partial<PasskeyUpgradeLabels>;
}
