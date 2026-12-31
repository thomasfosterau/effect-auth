<!--
  Prove who you are again before a sensitive change, via
  `client.reauthenticate`: the current password, a TOTP code, or an email code
  the app has already sent (`client.emailOtp.send({ email, purpose: "sign-in" })`). Show it
  when a call rejects with `isReauthenticationRequired(error)`, then retry
  that call from `onSuccess`.

  ```svelte
  <ReauthenticateForm onSuccess={() => retry()} />
  <ReauthenticateForm method="totp" onSuccess={() => retry()} />
  ```
-->
<script lang="ts">
  import * as Option from "effect/Option";
  import { resolveAuthClient } from "../context.ts";
  import Field from "./Field.svelte";
  import FormMessages from "./FormMessages.svelte";
  import SubmitButton from "./SubmitButton.svelte";
  import { isInvalid, mergeLabels, resolveClasses } from "./internal.ts";
  import { createSubmission } from "./submission.svelte.ts";
  import { REAUTHENTICATE_LABELS, type ReauthenticateFormProps } from "./props.ts";

  const props: ReauthenticateFormProps = $props();
  const method = $derived(props.method ?? "password");

  const client = resolveAuthClient(() => Option.fromUndefinedOr(props.client));
  const uid = $props.id();
  const submission = createSubmission();

  const labels = $derived(mergeLabels(REAUTHENTICATE_LABELS, props.labels));
  const classes = $derived(resolveClasses("reauthenticate", props.class, props.classes));
  // The one field: the password, or a code typed from an app or an email.
  const field = $derived(
    method === "password"
      ? ({ name: "password", type: "password", autocomplete: "current-password" } as const)
      : ({
          name: "code",
          type: "text",
          inputmode: "numeric",
          autocomplete: "one-time-code",
        } as const),
  );

  let secret = $state("");

  const handleSubmit = (event: SubmitEvent): void => {
    event.preventDefault();
    const proof =
      method === "password"
        ? ({ method, password: secret } as const)
        : ({ method, code: secret } as const);
    void submission.run(
      () => client.reauthenticate({ proof }),
      labels.error,
      props.onSuccess,
      props.onError,
    );
  };
</script>

<form
  method="post"
  class={classes.form}
  aria-busy={submission.pending ? "true" : undefined}
  onsubmit={handleSubmit}
>
  <Field
    {classes}
    id="{uid}-{field.name}"
    {...field}
    label={method === "password" ? labels.password : labels.code}
    value={secret}
    onValueChange={(next) => (secret = next)}
    invalid={isInvalid(submission.failure, field.name)}
    disabled={submission.pending}
  />
  <SubmitButton
    {classes}
    pending={submission.pending}
    label={labels.submit}
    pendingLabel={labels.submitPending}
  />
  <FormMessages
    {classes}
    failure={submission.failure}
    succeeded={submission.succeeded}
    successMessage={labels.success}
  />
</form>
