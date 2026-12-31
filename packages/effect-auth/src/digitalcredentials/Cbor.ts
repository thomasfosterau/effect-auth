/**
 * The CBOR an mdoc exchange writes (RFC 8949 §4.2.1, shortest heads, definite
 * lengths), as combinators over encoded bytes. Reading goes through the
 * WebAuthn codec's decoder.
 *
 * @internal
 */
import * as Array from "effect/Array";
import type * as Result from "effect/Result";
import {
  type CBORParseError,
  type CBORValue,
  decodeCBORNoLeftoverBytes,
} from "../multifactor/WebAuthnCodec.ts";

const encoder = new TextEncoder();

/** The deepest an mdoc, or an element value in one, may nest. */
const MAX_DEPTH = 16;

/** Decode one item with nothing after it. */
export const decode = (bytes: Uint8Array): Result.Result<CBORValue, CBORParseError> =>
  decodeCBORNoLeftoverBytes(bytes, MAX_DEPTH);

/** `parts`, joined. */
export const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(Array.reduce(parts, 0, (size, part) => size + part.length));
  Array.reduce(parts, 0, (offset, part) => {
    out.set(part, offset);
    return offset + part.length;
  });
  return out;
};

/** The big-endian bytes of `value`, `size` of them. */
export const bigEndian = (value: number, size: number): Uint8Array =>
  Uint8Array.from({ length: size }, (_, index) => (value / 256 ** (size - 1 - index)) & 0xff);

/** A head: the major type and its argument, in the fewest bytes. */
const head = (majorType: number, argument: number): Uint8Array => {
  const type = majorType << 5;
  return argument < 24
    ? Uint8Array.of(type | argument)
    : argument < 0x100
      ? Uint8Array.of(type | 24, argument)
      : argument < 0x10000
        ? concat([Uint8Array.of(type | 25), bigEndian(argument, 2)])
        : concat([Uint8Array.of(type | 26), bigEndian(argument, 4)]);
};

/** `null`. */
export const nil = Uint8Array.of(0xf6);
/** `true` or `false`. */
export const bool = (value: boolean): Uint8Array => Uint8Array.of(value ? 0xf5 : 0xf4);
/** An integer of at most 32 bits. */
export const int = (value: number): Uint8Array =>
  value < 0 ? head(1, -1 - value) : head(0, value);
/** A byte string. */
export const bytes = (value: Uint8Array): Uint8Array => concat([head(2, value.length), value]);
/** A text string. */
export const text = (value: string): Uint8Array => {
  const encoded = encoder.encode(value);
  return concat([head(3, encoded.length), encoded]);
};
/** An array of encoded items. */
export const array = (items: ReadonlyArray<Uint8Array>): Uint8Array =>
  concat([head(4, items.length), ...items]);
/** A map of encoded keys and values, in the order given. */
export const map = (entries: ReadonlyArray<readonly [Uint8Array, Uint8Array]>): Uint8Array =>
  concat([head(5, entries.length), ...Array.flatten(entries)]);
/** `#6.24(bstr .cbor item)`, how an mdoc embeds encoded CBOR. */
export const embedded = (item: Uint8Array): Uint8Array => concat([head(6, 24), bytes(item)]);
