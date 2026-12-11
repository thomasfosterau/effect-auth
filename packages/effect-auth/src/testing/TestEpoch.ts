/**
 * The instant `it.effect` tests start their `TestClock` at when the code under
 * test needs a realistic time (TOTP counters, the epoch sentinels, fixtures
 * minted at a fixed date). Test support only, so excluded from the build.
 */
import * as DateTime from "effect/DateTime";
import * as TestClock from "effect/testing/TestClock";

/** 2026-01-01T00:00:00Z, in epoch milliseconds. */
export const TEST_EPOCH = DateTime.toEpochMillis(DateTime.makeUnsafe("2026-01-01T00:00:00Z"));

/** Sets the test clock to {@link TEST_EPOCH}. */
export const atTestEpoch = TestClock.setTime(TEST_EPOCH);
