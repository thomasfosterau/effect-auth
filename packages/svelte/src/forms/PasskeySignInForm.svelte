<!--
  Passkey sign-in: one button that runs `client.passkeys.signIn()`.

  ```svelte
  <PasskeySignInForm conditional onSuccess={() => goto("/app")} onSecondFactor={(challenge) => ...} />
  ```

  With `conditional`, the browser also offers the passkeys in the autofill of
  an input marked `autocomplete="username webauthn"` while the form is shown.
-->
<script lang="ts">
  import * as Option from "effect/Option";
  import { onMount } from "svelte";
  import { resolveAuthClient } from "../context.ts";
  import FormMessages from "./FormMessages.svelte";
  import SubmitButton from "./SubmitButton.svelte";
  import { isAbort, mergeLabels, resolveClasses, routeSignInResult } from "./internal.ts";
  import { createSubmission } from "./submission.svelte.ts";
  import { PASSKEY_SIGN_IN_LABELS, type PasskeySignInFormProps } from "./props.ts";

  const {
    conditional = false,
    client: clientProp = undefined,
    onSuccess = undefined,
    onSecondFactor = undefined,
    onError = undefined,
    class: className = undefined,
    classes: classOverrides = undefined,
    labels: labelOverrides = undefined,
  }: PasskeySignInFormProps = $props();

  const client = resolveAuthClient(() => Option.fromUndefinedOr(clientProp));
  const submission = createSubmission();

  const labels = $derived(mergeLabels(PASSKEY_SIGN_IN_LABELS, labelOverrides));
  const classes = $derived(resolveClasses("passkey-sign-in", className, classOverrides));

  // The pending autofill request, which a button press or unmount cancels.
  let autofill = Option.none<AbortController>();

  const cancelAutofill = (): void => {
    if (Option.isSome(autofill)) autofill.value.abort();
    autofill = Option.none();
  };

  const offerAutofill = async (signal: AbortSignal): Promise<void> => {
    if (!(await client.passkeys.isConditionalMediationAvailable()) || signal.aborted) return;
    try {
      const result = await client.passkeys.signIn({ mediation: "conditional", signal });
      routeSignInResult(onSuccess, onSecondFactor)(result);
    } catch (cause) {
      // A cancelled autofill is not a failure the user needs to see.
      if (!isAbort(cause)) onError?.(cause);
    }
  };

  onMount(() => {
    if (conditional) {
      const controller = new AbortController();
      autofill = Option.some(controller);
      void offerAutofill(controller.signal);
    }
    return cancelAutofill;
  });

  const handleSubmit = (event: SubmitEvent): void => {
    event.preventDefault();
    cancelAutofill();
    void submission.run(
      () => client.passkeys.signIn(),
      labels.error,
      routeSignInResult(onSuccess, onSecondFactor),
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
  <FormMessages {classes} failure={submission.failure} />
  <SubmitButton
    {classes}
    pending={submission.pending}
    label={labels.submit}
    pendingLabel={labels.submitPending}
  />
</form>
