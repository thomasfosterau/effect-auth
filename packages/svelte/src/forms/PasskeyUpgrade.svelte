<!--
  Offer a passkey to someone who has just signed in with a password. On mount
  it asks the password manager to add one without a prompt
  (`client.passkeys.upgrade()`); where that adds nothing and the account holds
  no passkey, it shows a button that runs `client.passkeys.register()`.

  ```svelte
  <PasskeyUpgrade onSuccess={() => goto("/app")} onDismiss={() => goto("/app")} />
  ```
-->
<script lang="ts">
  import * as Option from "effect/Option";
  import { onMount } from "svelte";
  import { resolveAuthClient } from "../context.ts";
  import FormMessages from "./FormMessages.svelte";
  import SubmitButton from "./SubmitButton.svelte";
  import { isAbort, mergeLabels, resolveClasses, type PasskeyView } from "./internal.ts";
  import { createSubmission } from "./submission.svelte.ts";
  import { PASSKEY_UPGRADE_LABELS, type PasskeyUpgradeProps } from "./props.ts";

  const {
    client: clientProp = undefined,
    onSuccess = undefined,
    onDismiss = undefined,
    onError = undefined,
    class: className = undefined,
    classes: classOverrides = undefined,
    labels: labelOverrides = undefined,
  }: PasskeyUpgradeProps = $props();

  const client = resolveAuthClient(() => Option.fromUndefinedOr(clientProp));
  const submission = createSubmission();

  const labels = $derived(mergeLabels(PASSKEY_UPGRADE_LABELS, labelOverrides));
  const classes = $derived(resolveClasses("passkey-upgrade", className, classOverrides));

  let offered = $state(false);

  const added = (passkey: PasskeyView): void => {
    offered = false;
    onSuccess?.(passkey);
  };

  const dismiss = (): void => {
    offered = false;
    onDismiss?.();
  };

  const upgrade = async (signal: AbortSignal): Promise<void> => {
    try {
      const passkey = await client.passkeys.upgrade({ signal });
      if (signal.aborted) return;
      if (Option.isSome(passkey)) {
        added(passkey.value);
        return;
      }
      const supported = typeof globalThis.PublicKeyCredential === "function";
      const offer = supported && (await client.passkeys.list()).length === 0;
      if (signal.aborted) return;
      if (offer) offered = true;
      else dismiss();
    } catch (cause) {
      if (!signal.aborted && !isAbort(cause)) onError?.(cause);
    }
  };

  onMount(() => {
    const controller = new AbortController();
    void upgrade(controller.signal);
    return () => controller.abort();
  });

  const handleSubmit = (event: SubmitEvent): void => {
    event.preventDefault();
    void submission.run(() => client.passkeys.register(), labels.error, added, onError);
  };
</script>

{#if offered}
  <form
    method="post"
    class={classes.form}
    aria-busy={submission.pending ? "true" : undefined}
    onsubmit={handleSubmit}
  >
    <p>{labels.prompt}</p>
    <FormMessages {classes} failure={submission.failure} />
    <SubmitButton
      {classes}
      pending={submission.pending}
      label={labels.submit}
      pendingLabel={labels.submitPending}
    />
    <button type="button" class={classes.restart} disabled={submission.pending} onclick={dismiss}>
      {labels.dismiss}
    </button>
  </form>
{/if}
