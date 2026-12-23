import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import { Hex } from "effect/encoding";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { ISO_ANNEX_D_RESPONSE } from "../testing/WalletResponses.ts";
import * as DigitalCredentials from "./index.ts";
import * as Mdoc from "./Mdoc.ts";

const hex = (text: string) => Result.getOrElse(Hex.decode(text), () => new Uint8Array());

describe("published vectors", () => {
  it.effect("hashes the handover OpenID4VP Appendix B gives", () =>
    Effect.gen(function* () {
      const transcript = yield* Mdoc.sessionTranscript({
        protocol: "openid4vp",
        origin: "https://example.com",
        nonce: "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
        keyThumbprint: hex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047"),
      });
      expect(Hex.encode(transcript)).toBe(
        "83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a",
      );
    }).pipe(Effect.provide(testCryptoLayer)),
  );

  it("reads the driving licence of ISO 18013-5 Annex D", () => {
    expect(Mdoc.presentedDocType(hex(ISO_ANNEX_D_RESPONSE))).toEqual(
      Option.some(DigitalCredentials.MDL_DOCTYPE),
    );
  });
});
