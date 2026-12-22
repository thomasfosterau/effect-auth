import * as Context from "effect/Context";

/**
 * Whether the running fiber is applying an event a transmitter sent.
 * `SharedSignalsPlugin` then stays silent, or two applications that signal
 * each other would send one revocation back and forth forever.
 *
 * @internal
 */
export const ApplyingReceivedEvent: Context.Reference<boolean> = Context.Reference<boolean>(
  "@effect-auth/SharedSignals/ApplyingReceivedEvent",
  { defaultValue: () => false },
);
