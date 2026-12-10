<!--
  Add a passkey to the signed-in account: an optional name, then
  `client.passkeys.register({ name })`.

  The server asks for a recent sign-in first: on a failure that
  `isReauthenticationRequired` recognises, show `ReauthenticateForm` and retry.
-->
<script lang="ts">
  import * as Option from "effect/Option";
  import { resolveAuthClient } from "../context.ts";
  import Field from "./Field.svelte";
  import FormMessages from "./FormMessages.svelte";
  import SubmitButton from "./SubmitButton.svelte";
  import { isInvalid, mergeLabels, resolveClasses } from "./internal.ts";
  import { createSubmission } from "./submission.svelte.ts";
  import { PASSKEY_REGISTRATION_LABELS, type PasskeyRegistrationFormProps } from "./props.ts";

  const {
    showName = true,
    client: clientProp = undefined,
    onSuccess = undefined,
    onError = undefined,
    class: className = undefined,
    classes: classOverrides = undefined,
    labels: labelOverrides = undefined,
  }: PasskeyRegistrationFormProps = $props();

  const client = resolveAuthClient(() => Option.fromUndefinedOr(clientProp));
  const uid = $props.id();
  const submission = createSubmission();

  const labels = $derived(mergeLabels(PASSKEY_REGISTRATION_LABELS, labelOverrides));
  const classes = $derived(resolveClasses("passkey-registration", className, classOverrides));

  let name = $state("");

  const handleSubmit = (event: SubmitEvent): void => {
    event.preventDefault();
    const trimmed = name.trim();
    void submission.run(
      () => client.passkeys.register(showName && trimmed !== "" ? { name: trimmed } : {}),
      labels.error,
      (passkey) => {
        name = "";
        onSuccess?.(passkey);
      },
      onError,
    );
  };
</script>

<form
  method="post"
  class={classes.form}
  aria-busy={submission.pending ? "true" : undefined}
  onsubmit={handleSubmit}
>
  {#if showName}
    <Field
      {classes}
      id="{uid}-name"
      name="name"
      type="text"
      autocomplete="off"
      label={labels.name}
      value={name}
      onValueChange={(next) => (name = next)}
      invalid={isInvalid(submission.failure, "name")}
      disabled={submission.pending}
      required={false}
    />
  {/if}
  <FormMessages
    {classes}
    failure={submission.failure}
    succeeded={submission.succeeded}
    successMessage={labels.success}
  />
  <SubmitButton
    {classes}
    pending={submission.pending}
    label={labels.submit}
    pendingLabel={labels.submitPending}
  />
</form>
