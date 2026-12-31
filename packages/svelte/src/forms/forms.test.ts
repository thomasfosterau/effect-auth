import { afterEach, assert, describe, it, expect, vi } from "vite-plus/test";
import * as Option from "effect/Option";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import {
  type AuthClient,
  createAuthClient,
  definePlugin,
} from "@thomasfosterau/effect-auth/client";
import { authClientKey } from "../context.ts";
import EmailOtpForm from "./EmailOtpForm.svelte";
import MagicLinkForm from "./MagicLinkForm.svelte";
import PasskeyRegistrationForm from "./PasskeyRegistrationForm.svelte";
import PasskeySignInForm from "./PasskeySignInForm.svelte";
import PasskeyUpgrade from "./PasskeyUpgrade.svelte";
import PasswordResetConfirmForm from "./PasswordResetConfirmForm.svelte";
import PasswordResetRequestForm from "./PasswordResetRequestForm.svelte";
import ReauthenticateForm from "./ReauthenticateForm.svelte";
import SignInForm from "./SignInForm.svelte";
import SignUpForm from "./SignUpForm.svelte";
import type {
  AuthSuccess,
  PasskeyView,
  SecondFactorChallenge,
  StatusResponse,
} from "./internal.ts";

const EMAIL = "alice@svelte.test";
const PW = "password-123-strong";

const now = Date.now();
const authSuccess: AuthSuccess = {
  user: { id: "user-1", email: EMAIL, createdAt: now, updatedAt: now, attributes: {} },
  needsEmailVerification: false,
};
const ok: StatusResponse = { status: true };

/**
 * Only the handful of methods a given form touches are stubbed: these tests are
 * about the components, and the client package has its own suite for the
 * requests themselves.
 */
/** A member as a stub may supply it: a method as is, a namespace as any subset of its members. */
type StubOf<T> = T extends (...args: infer A) => infer R
  ? (...args: A) => R
  : { readonly [K in keyof T]?: StubOf<T[K]> };

/** Any subset of the client's members; the code under test touches only the ones a test supplies. */
type ClientStub = StubOf<AuthClient>;

/** A request no stub answers: a test that reaches the network fails. */
const unstubbed: typeof globalThis.fetch = () => Promise.reject(new Error("unstubbed request"));

/** A real client whose members the stub's replace, so a call no test supplies fails. */
const stub = (methods: ClientStub): AuthClient =>
  createAuthClient({ baseUrl: "http://svelte.test", fetch: unstubbed }).extend(
    definePlugin(() => methods),
  );

const inputLabelled = (label: string): HTMLInputElement => {
  const element = screen.getByLabelText(label);
  assert.instanceOf(element, HTMLInputElement);
  return element;
};

const buttonNamed = (name: string): HTMLButtonElement => {
  const element = screen.getByRole("button", { name });
  assert.instanceOf(element, HTMLButtonElement);
  return element;
};

/** Put a client in Svelte context, the way `setAuthClient` does. */
const withClient = (client: AuthClient) => new Map<unknown, unknown>([[authClientKey, client]]);

/** A promise plus the handles to settle it, for holding a form pending. */
const deferred = <T>() => {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
};

const formOf = (container: HTMLElement): HTMLFormElement => {
  const form = container.querySelector("form");
  if (form === null) throw new Error("the component rendered no <form>");
  return form;
};

/** Type into a labelled input. */
const type = (label: string | RegExp, value: string) =>
  fireEvent.input(screen.getByLabelText(label), { target: { value } });

describe("SignInForm", () => {
  it("signs in with the email in context's client and fires onSuccess", async () => {
    const calls: unknown[] = [];
    const seen: AuthSuccess[] = [];
    const client = stub({
      signIn: (payload) => {
        calls.push(payload);
        return Promise.resolve(authSuccess);
      },
    });

    const { container } = render(SignInForm, {
      props: { onSuccess: (result: AuthSuccess) => seen.push(result) },
      context: withClient(client),
    });

    await type("Email", EMAIL);
    await type("Password", PW);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls).toEqual([{ email: EMAIL, password: PW }]));
    expect(seen).toEqual([authSuccess]);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("hands a second-factor challenge to onSecondFactor, never onSuccess", async () => {
    const challenge = { token: "challenge-1", expiresAt: now + 60_000 };
    const succeeded: AuthSuccess[] = [];
    const challenged: SecondFactorChallenge[] = [];
    const client = stub({
      signIn: () => Promise.resolve({ needsEmailVerification: false, secondFactor: challenge }),
    });

    const { container } = render(SignInForm, {
      props: {
        onSuccess: (result: AuthSuccess) => succeeded.push(result),
        onSecondFactor: (next: SecondFactorChallenge) => challenged.push(next),
      },
      context: withClient(client),
    });

    await type("Email", EMAIL);
    await type("Password", PW);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(challenged).toEqual([challenge]));
    expect(succeeded).toEqual([]);
  });

  it("renders accessible markup with the documented class hooks", () => {
    const { container } = render(SignInForm, {
      props: { client: stub({}), class: "my-card" },
    });

    const form = formOf(container);
    expect(form.className).toBe("ea-form ea-sign-in my-card");
    expect(form.dataset["variant"]).toBe("email");
    expect(container.querySelectorAll(".ea-field").length).toBe(2);
    expect(screen.getByLabelText("Email").getAttribute("autocomplete")).toBe("email");
    expect(screen.getByLabelText("Password").getAttribute("autocomplete")).toBe("current-password");
    expect(screen.getByRole("button", { name: "Sign in" }).getAttribute("type")).toBe("submit");
  });

  it('switches to signInUsername under variant="username"', async () => {
    const calls: unknown[] = [];
    const client = stub({
      signInUsername: (payload) => {
        calls.push(payload);
        return Promise.resolve(authSuccess);
      },
      signIn: () => Promise.reject(new Error("the email method must not be used")),
    });

    const { container } = render(SignInForm, {
      props: { variant: "username", client },
    });

    const username = screen.getByLabelText("Username");
    expect(username.getAttribute("autocomplete")).toBe("username");
    await fireEvent.input(username, { target: { value: "alice" } });
    await type("Password", PW);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls).toEqual([{ username: "alice", password: PW }]));
  });

  it('renders a role="alert" with the server\'s message and fires onError', async () => {
    const failure = new Error("Invalid email or password.");
    const seen: unknown[] = [];
    const { container } = render(SignInForm, {
      props: {
        client: stub({ signIn: () => Promise.reject(failure) }),
        onError: (error: Error) => seen.push(error),
      },
    });

    await fireEvent.submit(formOf(container));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Invalid email or password.");
    expect(alert.className).toBe("ea-error");
    expect(seen).toEqual([failure]);
    expect(screen.getByLabelText("Email").getAttribute("aria-invalid")).toBe("true");
  });

  it("falls back to the label copy when the failure carries no message", async () => {
    const { container } = render(SignInForm, {
      props: { client: stub({ signIn: () => Promise.reject(new Error("")) }) },
    });

    await fireEvent.submit(formOf(container));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Sign-in failed. Please check your details and try again.");
  });

  it("disables the submit button and marks the form busy while pending", async () => {
    const gate = deferred<AuthSuccess>();
    const { container } = render(SignInForm, {
      props: { client: stub({ signIn: () => gate.promise }) },
    });

    const form = formOf(container);
    expect(form.getAttribute("aria-busy")).toBeNull();

    await fireEvent.submit(form);

    const button = buttonNamed("Signing in…");
    expect(button.disabled).toBe(true);
    expect(form.getAttribute("aria-busy")).toBe("true");
    expect(inputLabelled("Email").disabled).toBe(true);

    gate.resolve(authSuccess);
    await waitFor(() => expect(buttonNamed("Sign in").disabled).toBe(false));
    expect(form.getAttribute("aria-busy")).toBeNull();
  });

  it("takes every visible string from the labels prop", () => {
    render(SignInForm, {
      props: { client: stub({}), labels: { email: "Work email", submit: "Continue" } },
    });

    expect(screen.getByLabelText("Work email")).toBeInstanceOf(HTMLInputElement);
    expect(screen.getByRole("button", { name: "Continue" })).toBeInstanceOf(HTMLButtonElement);
    // Unspecified labels keep their defaults.
    expect(screen.getByLabelText("Password")).toBeInstanceOf(HTMLInputElement);
  });

  it("throws when no client is in context and none is passed", () => {
    expect(() => render(SignInForm, { props: {} })).toThrow(/No auth client in context/);
  });
});

describe("SignUpForm", () => {
  it("omits a blank name and trims a filled one", async () => {
    const calls: unknown[] = [];
    const client = stub({
      signUp: (payload) => {
        calls.push(payload);
        return Promise.resolve(authSuccess);
      },
    });
    const { container } = render(SignUpForm, { props: {}, context: withClient(client) });

    expect(screen.getByLabelText("Password").getAttribute("autocomplete")).toBe("new-password");
    expect(inputLabelled("Name").required).toBe(false);

    await type("Email", EMAIL);
    await type("Password", PW);
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(calls[0]).toEqual({ email: EMAIL, password: PW }));

    await type("Name", "  Alice  ");
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(calls[1]).toEqual({ email: EMAIL, password: PW, name: "Alice" }));
  });

  it("hides the name field under showName={false}", () => {
    render(SignUpForm, { props: { client: stub({}), showName: false } });
    expect(screen.queryByLabelText("Name")).toBeNull();
  });

  it('reports a failure through role="alert"', async () => {
    const { container } = render(SignUpForm, {
      props: { client: stub({ signUp: () => Promise.reject(new Error("Email already in use.")) }) },
    });

    await fireEvent.submit(formOf(container));
    expect((await screen.findByRole("alert")).textContent).toBe("Email already in use.");
  });
});

describe("PasswordResetRequestForm", () => {
  it('sends the email and renders a role="status" acknowledgement', async () => {
    const calls: unknown[] = [];
    const seen: StatusResponse[] = [];
    const client = stub({
      passwordResetRequest: (payload) => {
        calls.push(payload);
        return Promise.resolve(ok);
      },
    });

    const { container } = render(PasswordResetRequestForm, {
      props: { onSuccess: (result: StatusResponse) => seen.push(result) },
      context: withClient(client),
    });

    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls).toEqual([{ email: EMAIL }]));
    expect(seen).toEqual([ok]);
    const status = await screen.findByRole("status");
    expect(status.textContent).toBe("If that email has an account, a reset link is on its way.");
  });

  it("sends the captcha token the getter returns at submit time", async () => {
    const calls: unknown[] = [];
    const client = stub({
      passwordResetRequest: (payload) => {
        calls.push(payload);
        return Promise.resolve(ok);
      },
    });
    const { container } = render(PasswordResetRequestForm, {
      props: { captchaToken: () => Option.some("captcha-ok") },
      context: withClient(client),
    });

    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));

    await waitFor(() =>
      expect(calls).toStrictEqual([{ email: EMAIL, captchaToken: "captcha-ok" }]),
    );
  });
});

describe("PasswordResetConfirmForm", () => {
  it("submits the token with the new password once the entries match", async () => {
    const calls: unknown[] = [];
    const client = stub({
      passwordResetConfirm: (payload) => {
        calls.push(payload);
        return Promise.resolve(ok);
      },
    });

    const { container } = render(PasswordResetConfirmForm, {
      props: { token: "reset-token" },
      context: withClient(client),
    });

    await type("New password", "new-password-1");
    await type("Confirm new password", "new-password-1");
    await fireEvent.submit(formOf(container));

    await waitFor(() =>
      expect(calls).toEqual([{ token: "reset-token", newPassword: "new-password-1" }]),
    );
    expect((await screen.findByRole("status")).textContent).toBe("Your password has been reset.");
  });

  it("blocks a mismatch in the browser and marks only the confirmation invalid", async () => {
    let called = false;
    const { container } = render(PasswordResetConfirmForm, {
      props: {
        token: "reset-token",
        client: stub({
          passwordResetConfirm: () => {
            called = true;
            return Promise.resolve(ok);
          },
        }),
      },
    });

    await type("New password", "new-password-1");
    await type("Confirm new password", "new-password-2");
    await fireEvent.submit(formOf(container));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Those passwords do not match.");
    expect(called).toBe(false);
    expect(screen.getByLabelText("Confirm new password").getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByLabelText("New password").getAttribute("aria-invalid")).toBeNull();

    // Correcting the confirmation lets the next submit through.
    await type("Confirm new password", "new-password-1");
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(called).toBe(true));
  });
});

describe("MagicLinkForm", () => {
  it("requests a link and confirms it was sent", async () => {
    const calls: unknown[] = [];
    const client = stub({
      magicLink: {
        send: (payload) => {
          calls.push(payload);
          return Promise.resolve(ok);
        },
      },
    });

    const { container } = render(MagicLinkForm, { props: {}, context: withClient(client) });

    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls).toEqual([{ email: EMAIL }]));
    expect((await screen.findByRole("status")).textContent).toBe(
      "Check your inbox for your sign-in link.",
    );
  });

  it("sends the captcha token the getter returns at submit time", async () => {
    const calls: unknown[] = [];
    const client = stub({
      magicLink: {
        send: (payload) => {
          calls.push(payload);
          return Promise.resolve(ok);
        },
      },
    });
    let token = Option.none<string>();
    const { container } = render(MagicLinkForm, {
      props: { captchaToken: () => token },
      context: withClient(client),
    });

    await type("Email", EMAIL);
    // The widget solves after the form rendered; the form reads the token on submit.
    token = Option.some("captcha-ok");
    await fireEvent.submit(formOf(container));

    await waitFor(() =>
      expect(calls).toStrictEqual([{ email: EMAIL, captchaToken: "captcha-ok" }]),
    );
  });

  it('reports a failure through role="alert" and fires onError', async () => {
    const failure = new Error("Magic link is not configured.");
    const seen: unknown[] = [];
    const { container } = render(MagicLinkForm, {
      props: {
        client: stub({ magicLink: { send: () => Promise.reject(failure) } }),
        onError: (cause: Error) => seen.push(cause),
      },
    });

    await fireEvent.submit(formOf(container));
    expect((await screen.findByRole("alert")).textContent).toBe("Magic link is not configured.");
    expect(seen).toEqual([failure]);
  });
});

const otpClient = (calls: unknown[]) =>
  stub({
    emailOtp: {
      send: (payload) => {
        calls.push(["send", payload]);
        return Promise.resolve(ok);
      },
      signIn: (payload) => {
        calls.push(["signIn", payload]);
        return Promise.resolve(authSuccess);
      },
    },
  });

describe("EmailOtpForm", () => {
  it("sends the captcha token with the code request only", async () => {
    const calls: unknown[] = [];
    const { container } = render(EmailOtpForm, {
      props: { captchaToken: () => Option.some("captcha-ok") },
      context: withClient(otpClient(calls)),
    });

    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));

    await waitFor(() =>
      expect(calls[0]).toStrictEqual([
        "send",
        { email: EMAIL, purpose: "sign-in", captchaToken: "captcha-ok" },
      ]),
    );
  });

  it("sends a code, swaps to the verify step, then signs in", async () => {
    const calls: unknown[] = [];
    const seen: AuthSuccess[] = [];
    const { container } = render(EmailOtpForm, {
      props: { onSuccess: (result: AuthSuccess) => seen.push(result) },
      context: withClient(otpClient(calls)),
    });

    expect(formOf(container).dataset["step"]).toBe("request");
    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls[0]).toEqual(["send", { email: EMAIL, purpose: "sign-in" }]));
    await waitFor(() => expect(formOf(container).dataset["step"]).toBe("verify"));
    // The request step fires no onSuccess — only the step that yields a session does.
    expect(seen).toEqual([]);

    const code = screen.getByLabelText("Sign-in code");
    expect(code.getAttribute("autocomplete")).toBe("one-time-code");
    expect(code.getAttribute("inputmode")).toBe("numeric");
    await fireEvent.input(code, { target: { value: "123456" } });
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls[1]).toEqual(["signIn", { email: EMAIL, otp: "123456" }]));
    expect(seen).toEqual([authSuccess]);
  });

  it("honours a non-default purpose", async () => {
    const calls: unknown[] = [];
    const { container } = render(EmailOtpForm, {
      props: { client: otpClient(calls), purpose: "email-verification" },
    });

    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));
    await waitFor(() =>
      expect(calls[0]).toEqual(["send", { email: EMAIL, purpose: "email-verification" }]),
    );
  });

  it("stays on the request step when sending fails", async () => {
    const { container } = render(EmailOtpForm, {
      props: {
        client: stub({ emailOtp: { send: () => Promise.reject(new Error("Too many requests.")) } }),
      },
    });

    await fireEvent.submit(formOf(container));
    expect((await screen.findByRole("alert")).textContent).toBe("Too many requests.");
    expect(formOf(container).dataset["step"]).toBe("request");
  });

  it("returns to the email step, clearing the code", async () => {
    const calls: unknown[] = [];
    const { container } = render(EmailOtpForm, { props: { client: otpClient(calls) } });

    await type("Email", EMAIL);
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(formOf(container).dataset["step"]).toBe("verify"));

    await fireEvent.input(screen.getByLabelText("Sign-in code"), { target: { value: "123456" } });
    await fireEvent.click(screen.getByRole("button", { name: "Use a different email" }));

    await waitFor(() => expect(formOf(container).dataset["step"]).toBe("request"));
    expect(inputLabelled("Email").value).toBe(EMAIL);

    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(formOf(container).dataset["step"]).toBe("verify"));
    expect(inputLabelled("Sign-in code").value).toBe("");
  });

  it("disables the submit button while the code is being sent", async () => {
    const gate = deferred<StatusResponse>();
    const { container } = render(EmailOtpForm, {
      props: { client: stub({ emailOtp: { send: () => gate.promise } }) },
    });

    await fireEvent.submit(formOf(container));
    expect(buttonNamed("Sending…").disabled).toBe(true);

    gate.resolve(ok);
    await waitFor(() => expect(formOf(container).dataset["step"]).toBe("verify"));
  });
});

describe("every bundled form", () => {
  // A submit before hydration, or after a script error, is a native one: a
  // form with no method would put the password in the URL.
  it.each([
    ["SignInForm", SignInForm],
    ["SignUpForm", SignUpForm],
    ["PasswordResetRequestForm", PasswordResetRequestForm],
    ["PasswordResetConfirmForm", PasswordResetConfirmForm],
    ["MagicLinkForm", MagicLinkForm],
    ["EmailOtpForm", EmailOtpForm],
  ] as const)("%s posts, so a native submit never reaches the URL", (_name, Form) => {
    const { container } = render(Form, { props: { client: stub({}), token: "t" } });
    expect(formOf(container).method).toBe("post");
  });
});

describe("ReauthenticateForm", () => {
  it("proves the current password and fires onSuccess", async () => {
    const calls: unknown[] = [];
    const seen: StatusResponse[] = [];
    const client = stub({
      reauthenticate: (payload) => {
        calls.push(payload);
        return Promise.resolve(ok);
      },
    });
    const { container } = render(ReauthenticateForm, {
      props: { onSuccess: (result: StatusResponse) => seen.push(result) },
      context: withClient(client),
    });

    expect(inputLabelled("Current password").autocomplete).toBe("current-password");
    await type("Current password", PW);
    await fireEvent.submit(formOf(container));

    await waitFor(() => expect(calls).toEqual([{ proof: { method: "password", password: PW } }]));
    expect(seen).toEqual([ok]);
  });

  it('asks for a one-time code under method="totp"', async () => {
    const calls: unknown[] = [];
    const client = stub({
      reauthenticate: (payload) => {
        calls.push(payload);
        return Promise.resolve(ok);
      },
    });
    const { container } = render(ReauthenticateForm, {
      props: { method: "totp" },
      context: withClient(client),
    });

    expect(inputLabelled("Code").autocomplete).toBe("one-time-code");
    await type("Code", "123456");
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(calls).toEqual([{ proof: { method: "totp", code: "123456" } }]));
  });

  it('reports a wrong proof through role="alert"', async () => {
    const { container } = render(ReauthenticateForm, {
      props: {
        client: stub({ reauthenticate: () => Promise.reject(new Error("Invalid credentials")) }),
      },
    });

    await fireEvent.submit(formOf(container));
    expect((await screen.findByRole("alert")).textContent).toBe("Invalid credentials");
  });
});

describe("PasskeySignInForm", () => {
  it("runs a modal passkey sign-in on submit and fires onSuccess", async () => {
    const calls: unknown[] = [];
    const seen: AuthSuccess[] = [];
    const { container } = render(PasskeySignInForm, {
      props: { onSuccess: (result: AuthSuccess) => seen.push(result) },
      context: withClient(
        stub({
          passkeys: {
            signIn: (options) => {
              calls.push(options);
              return Promise.resolve(authSuccess);
            },
          },
        }),
      ),
    });

    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(seen).toEqual([authSuccess]));
    expect(calls).toEqual([undefined]);
  });

  it("hands a second-factor challenge to onSecondFactor, never onSuccess", async () => {
    const challenge: SecondFactorChallenge = { token: "t", expiresAt: now + 60_000 };
    const seen: unknown[] = [];
    const { container } = render(PasskeySignInForm, {
      props: {
        client: stub({
          passkeys: {
            signIn: () =>
              Promise.resolve({ needsEmailVerification: false, secondFactor: challenge }),
          },
        }),
        onSuccess: () => seen.push("success"),
        onSecondFactor: (next: SecondFactorChallenge) => seen.push(next),
      },
    });

    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(seen).toEqual([challenge]));
  });

  it("starts an autofill request on mount and cancels it on unmount", async () => {
    const signals: AbortSignal[] = [];
    const { unmount } = render(PasskeySignInForm, {
      props: {
        conditional: true,
        client: stub({
          passkeys: {
            isConditionalMediationAvailable: () => Promise.resolve(true),
            signIn: (options) => {
              expect(options?.mediation).toBe("conditional");
              if (options?.signal !== undefined) signals.push(options.signal);
              return new Promise(() => {});
            },
          },
        }),
      },
    });

    await waitFor(() => expect(signals).toHaveLength(1));
    expect(signals[0]?.aborted).toBe(false);
    unmount();
    expect(signals[0]?.aborted).toBe(true);
  });

  it("cancels the autofill request when the button is pressed", async () => {
    const signals: AbortSignal[] = [];
    const { container } = render(PasskeySignInForm, {
      props: {
        conditional: true,
        client: stub({
          passkeys: {
            isConditionalMediationAvailable: () => Promise.resolve(true),
            signIn: (options) => {
              if (options?.signal !== undefined) signals.push(options.signal);
              return options?.mediation === "conditional"
                ? new Promise(() => {})
                : Promise.resolve(authSuccess);
            },
          },
        }),
      },
    });

    await waitFor(() => expect(signals).toHaveLength(1));
    await fireEvent.submit(formOf(container));
    expect(signals[0]?.aborted).toBe(true);
  });

  it("starts no autofill request where the browser has none", async () => {
    let requests = 0;
    render(PasskeySignInForm, {
      props: {
        conditional: true,
        client: stub({
          passkeys: {
            isConditionalMediationAvailable: () => Promise.resolve(false),
            signIn: () => {
              requests += 1;
              return Promise.resolve(authSuccess);
            },
          },
        }),
      },
    });

    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(requests).toBe(0);
  });

  it('reports a refused ceremony through role="alert"', async () => {
    const { container } = render(PasskeySignInForm, {
      props: {
        client: stub({
          passkeys: {
            signIn: () => Promise.reject(new Error("Not allowed")),
          },
        }),
      },
    });

    await fireEvent.submit(formOf(container));
    expect((await screen.findByRole("alert")).textContent).toBe("Not allowed");
  });
});

describe("PasskeyRegistrationForm", () => {
  const passkey: PasskeyView = { id: "pk-1", userId: "user-1", createdAt: now };

  it("registers with the trimmed name, and without one when it is blank", async () => {
    const calls: unknown[] = [];
    const seen: PasskeyView[] = [];
    const { container } = render(PasskeyRegistrationForm, {
      props: { onSuccess: (view: PasskeyView) => seen.push(view) },
      context: withClient(
        stub({
          passkeys: {
            register: (options) => {
              calls.push(options);
              return Promise.resolve(passkey);
            },
          },
        }),
      ),
    });

    expect(inputLabelled("Passkey name (optional)").required).toBe(false);
    await type("Passkey name (optional)", "  Laptop ");
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(calls).toEqual([{ name: "Laptop" }]));
    expect((await screen.findByRole("status")).textContent).toBe("Passkey added.");

    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(calls).toEqual([{ name: "Laptop" }, {}]));
    expect(seen).toEqual([passkey, passkey]);
  });

  it('reports a refusal through role="alert"', async () => {
    const { container } = render(PasskeyRegistrationForm, {
      props: {
        showName: false,
        client: stub({
          passkeys: { register: () => Promise.reject(new Error("Confirm it's you")) },
        }),
      },
    });

    expect(screen.queryByRole("textbox")).toBeNull();
    await fireEvent.submit(formOf(container));
    expect((await screen.findByRole("alert")).textContent).toBe("Confirm it's you");
  });
});

const renderUpgrade = (passkeys: ClientStub["passkeys"]) => {
  const seen: PasskeyView[] = [];
  const errors: Error[] = [];
  const dismissals: true[] = [];
  const view = render(PasskeyUpgrade, {
    props: {
      onSuccess: (added: PasskeyView) => seen.push(added),
      onDismiss: () => dismissals.push(true),
      onError: (error: Error) => errors.push(error),
    },
    context: withClient(stub({ passkeys: passkeys ?? {} })),
  });
  return { ...view, seen, errors, dismissals };
};

describe("PasskeyUpgrade", () => {
  const passkey: PasskeyView = { id: "pk-1", userId: "user-1", createdAt: now };

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("reports a passkey added without a prompt, and shows nothing", async () => {
    vi.stubGlobal("PublicKeyCredential", () => {});
    const { container, seen } = renderUpgrade({
      upgrade: () => Promise.resolve(Option.some(passkey)),
    });
    await waitFor(() => expect(seen).toEqual([passkey]));
    expect(container.querySelector("form")).toBeNull();
  });

  it("offers a button when the browser added none, and registers on it", async () => {
    vi.stubGlobal("PublicKeyCredential", () => {});
    const { container, seen, dismissals } = renderUpgrade({
      upgrade: () => Promise.resolve(Option.none()),
      list: () => Promise.resolve([]),
      register: () => Promise.resolve(passkey),
    });
    await screen.findByRole("button", { name: "Add a passkey" });
    await fireEvent.submit(formOf(container));
    await waitFor(() => expect(seen).toEqual([passkey]));
    expect(container.querySelector("form")).toBeNull();
    expect(dismissals).toEqual([]);
  });

  it("goes away when the user declines", async () => {
    vi.stubGlobal("PublicKeyCredential", () => {});
    const { container, dismissals } = renderUpgrade({
      upgrade: () => Promise.resolve(Option.none()),
      list: () => Promise.resolve([]),
    });
    await fireEvent.click(await screen.findByRole("button", { name: "Not now" }));
    expect(container.querySelector("form")).toBeNull();
    expect(dismissals).toEqual([true]);
  });

  it("offers nothing to someone who already holds a passkey", async () => {
    vi.stubGlobal("PublicKeyCredential", () => {});
    const { container, dismissals } = renderUpgrade({
      upgrade: () => Promise.resolve(Option.none()),
      list: () => Promise.resolve([passkey]),
    });
    await waitFor(() => expect(dismissals).toEqual([true]));
    expect(container.querySelector("form")).toBeNull();
  });

  it("offers nothing in a browser without WebAuthn", async () => {
    vi.stubGlobal("PublicKeyCredential", undefined);
    const { container, dismissals } = renderUpgrade({
      upgrade: () => Promise.resolve(Option.none()),
    });
    await waitFor(() => expect(dismissals).toEqual([true]));
    expect(container.querySelector("form")).toBeNull();
  });

  it("reports a refusal, and abandons the request on unmount", async () => {
    const refusal = new Error("Confirm it's you");
    const refused = renderUpgrade({ upgrade: () => Promise.reject(refusal) });
    await waitFor(() => expect(refused.errors).toEqual([refusal]));

    const signals: AbortSignal[] = [];
    const abandoned = renderUpgrade({
      upgrade: (options) => {
        if (options?.signal !== undefined) signals.push(options.signal);
        return new Promise(() => {});
      },
    });
    abandoned.unmount();
    expect(signals.map((signal) => signal.aborted)).toEqual([true]);
  });

  it("reports nothing that arrives after it is unmounted", async () => {
    vi.stubGlobal("PublicKeyCredential", () => {});
    const upgraded = deferred<Option.Option<PasskeyView>>();
    const listed = deferred<ReadonlyArray<PasskeyView>>();
    const listing: true[] = [];
    const views = [
      renderUpgrade({ upgrade: () => upgraded.promise }),
      renderUpgrade({
        upgrade: () => Promise.resolve(Option.none()),
        list: () => {
          listing.push(true);
          return listed.promise;
        },
      }),
      renderUpgrade({
        upgrade: async () => {
          await upgraded.promise;
          throw new DOMException("aborted", "AbortError");
        },
      }),
    ];
    await waitFor(() => expect(listing).toEqual([true]));
    views.forEach((view) => view.unmount());
    upgraded.resolve(Option.some(passkey));
    listed.resolve([]);
    await new Promise((resolve) => {
      setTimeout(resolve, 0);
    });
    expect(views.flatMap((view) => [view.seen, view.errors, view.dismissals].flat())).toEqual([]);
  });
});
