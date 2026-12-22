/**
 * The OpenID Shared Signals Framework 1.0: receive CAEP and RISC events from
 * identity providers and act on them ({@link SsfReceiver}), and send this
 * application's own to the parties that rely on it ({@link SsfTransmitter},
 * {@link SharedSignalsPlugin}).
 *
 * @module shared-signals
 */
export {
  CaepAssuranceLevelChange,
  CaepCredentialChange,
  CaepSessionRevoked,
  ComplexSubject,
  EventType,
  RiscAccountDisabled,
  RiscAccountEnabled,
  RiscCredentialChangeRequired,
  RiscCredentialCompromise,
  SecurityEvent,
  SimpleSubject,
  SsfStreamUpdated,
  SsfVerification,
  SubjectIdentifier,
} from "./SecurityEvent.ts";
export * from "./StreamConfiguration.ts";
export * from "./StreamStore.ts";
export * from "./Receiver.ts";
export * from "./Transmitter.ts";
export * from "./Plugin.ts";
