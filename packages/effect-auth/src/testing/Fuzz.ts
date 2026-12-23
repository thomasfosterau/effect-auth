/**
 * Mutation fuzzing: runs a check on seeded mutations of valid input. The same
 * seed always gives the same input, so a failure replays.
 */
import * as Arr from "effect/Array";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";

/** A draw below `below`, from a seeded Lehmer generator. */
type Draw = (below: number) => number;

const drawFrom = (seed: number): Draw => {
  let state = (seed % 2147483646) + 1;
  return (below) => {
    state = (state * 48271) % 2147483647;
    return state % Math.max(1, below);
  };
};

/** Text that parsers tend to mishandle, whatever their format. */
const AWKWARD = [
  "\0",
  "\uFEFF",
  "\uD800",
  "\u{1D4B3}",
  "\r",
  "\n",
  "\t",
  " ",
  '"',
  "'",
  "\\",
  "%",
  "-1",
  "1e999",
  "99999999999999999999",
  "__proto__",
  "toString",
] as const;

const pick = <A>(values: Arr.NonEmptyReadonlyArray<A>, draw: Draw): A =>
  values[draw(values.length)] ?? values[0];

/** One edit of `text` between `from` and `to`, taking spliced text from `other`. */
type Edit = (text: string, from: number, to: number, other: string, draw: Draw) => string;

const EDITS: Arr.NonEmptyReadonlyArray<Edit> = [
  // Delete, truncate.
  (text, from, to) => text.slice(0, from) + text.slice(to),
  (text, from) => text.slice(0, from),
  // Repeat a slice up to 32 times: what shows superlinear time and deep recursion.
  (text, from, to, _, draw) =>
    text.slice(0, from) + text.slice(from, to).repeat(2 ** draw(6)) + text.slice(from),
  // Insert awkward text, or replace a slice with one from another seed.
  (text, from, _to, _other, draw) => text.slice(0, from) + pick(AWKWARD, draw) + text.slice(from),
  (text, from, to, other, draw) => {
    const at = draw(other.length);
    return text.slice(0, from) + other.slice(at, at + draw(200)) + text.slice(to);
  },
  // Overwrite one character.
  (text, from, _to, _other, draw) =>
    text.slice(0, from) + String.fromCharCode(draw(128)) + text.slice(from + 1),
];

/** `seed`'s input: one of `samples` with one to five edits, at most 20,000 characters. */
const mutate = (samples: Arr.NonEmptyReadonlyArray<string>, seed: number): string => {
  const draw = drawFrom(seed);
  return Arr.reduce(Arr.range(0, draw(5)), pick(samples, draw), (text) => {
    const from = draw(text.length + 1);
    const to = Math.min(text.length, from + 1 + draw(120));
    return pick(EDITS, draw)(text, from, to, pick(samples, draw), draw).slice(0, 20_000);
  });
};

const concat = (...parts: ReadonlyArray<Uint8Array>): Uint8Array =>
  Uint8Array.from(Arr.flatMap(parts, (part) => Arr.fromIterable(part)));

/** Values that lengths, counts and offsets go wrong at. */
const EDGES = [0x00, 0x01, 0x7f, 0x80, 0xff] as const;

/** One edit of `bytes` between `from` and `to`, taking spliced bytes from `other`. */
type ByteEdit = (
  bytes: Uint8Array,
  from: number,
  to: number,
  other: Uint8Array,
  draw: Draw,
) => Uint8Array;

const BYTE_EDITS: Arr.NonEmptyReadonlyArray<ByteEdit> = [
  // Delete, truncate, repeat.
  (bytes, from, to) => concat(bytes.subarray(0, from), bytes.subarray(to)),
  (bytes, from) => bytes.subarray(0, from),
  (bytes, from, to) => concat(bytes.subarray(0, to), bytes.subarray(from)),
  // Overwrite one byte, with an edge value or any.
  (bytes, from, _to, _other, draw) => {
    const value = pick([...EDGES, draw(256)], draw);
    return bytes.map((byte, index) => (index === from ? value : byte));
  },
  // Overwrite four bytes, the size of most lengths and offsets.
  (bytes, from, _to, _other, draw) =>
    concat(
      bytes.subarray(0, from),
      Uint8Array.from(Arr.makeBy(4, () => pick(EDGES, draw))),
      bytes.subarray(from + 4),
    ),
  // Replace a slice with one from another sample.
  (bytes, from, to, other, draw) => {
    const at = draw(other.length);
    return concat(bytes.subarray(0, from), other.subarray(at, at + draw(64)), bytes.subarray(to));
  },
];

/** `seed`'s input: one of `samples` with one to five edits. */
const mutateBytes = (samples: Arr.NonEmptyReadonlyArray<Uint8Array>, seed: number): Uint8Array => {
  const draw = drawFrom(seed);
  return Arr.reduce(Arr.range(0, draw(5)), pick(samples, draw), (bytes) => {
    const from = draw(bytes.length + 1);
    const to = Math.min(bytes.length, from + 1 + draw(64));
    return pick(BYTE_EDITS, draw)(bytes, from, to, pick(samples, draw), draw);
  });
};

/** Inputs per check; set `FUZZ_RUNS` for a longer run. */
const fuzzRuns = Config.Int("FUZZ_RUNS").pipe(Config.withDefault(400));

/** Far above what 20,000 characters take, far below exponential time. */
const SLOW_MS = 3000;

/** The seeds that `check` returns `false` for or takes too long on. */
const failing = <E>(check: (seed: number) => Effect.Effect<boolean, E>) =>
  Effect.gen(function* () {
    const seeds = Arr.range(1, yield* fuzzRuns);
    return yield* Effect.filter(seeds, (seed) =>
      Effect.suspend(() => {
        const start = performance.now();
        return Effect.orElseSucceed(check(seed), () => true).pipe(
          Effect.map((ok) => !ok || performance.now() - start > SLOW_MS),
        );
      }),
    );
  });

/**
 * The seeds of the mutations of `samples` that `check` returns `false` for or
 * takes too long on. A typed failure is a right answer to broken input; a
 * defect fails the test by itself.
 */
export const failingSeeds = <E>(
  samples: Arr.NonEmptyReadonlyArray<string>,
  check: (text: string) => Effect.Effect<boolean, E>,
) => failing((seed) => check(mutate(samples, seed)));

/** {@link failingSeeds} for a binary format. */
export const failingByteSeeds = <E>(
  samples: Arr.NonEmptyReadonlyArray<Uint8Array>,
  check: (bytes: Uint8Array) => Effect.Effect<boolean, E>,
) => failing((seed) => check(mutateBytes(samples, seed)));
