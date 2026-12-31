import { readFile } from "node:fs/promises";
import path from "node:path";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import { describe, expect, it } from "vite-plus/test";

const read = (file: string) => readFile(path.resolve(import.meta.dirname, file), "utf8");

// Subpaths that gate an optional peer or a runtime, or hold test support, and
// so stay lowercase with no root namespace.
const LOWERCASE = [
  "./http",
  "./client",
  "./client/atoms",
  "./client/testing",
  "./sql",
  "./scrypt",
  "./bcrypt",
  "./saml",
  "./testing",
];

const Manifest = Schema.fromJsonString(
  Schema.Struct({
    exports: Schema.Record(Schema.String, Schema.Struct({ import: Schema.String })),
  }),
);

describe("the export layout", () => {
  it("re-exports only namespaces from the root, each on its own subpath", async () => {
    const index = await read("index.ts");
    const manifest = Schema.decodeSync(Manifest)(await read("../package.json"));
    const statements = index.match(/^export .*$/gm) ?? [];
    const namespaces = [...index.matchAll(/^export \* as (\w+) from "\.\/([\w/]+)\.ts";$/gm)];
    expect(namespaces.length).toBe(statements.length);
    const expected = Record.fromEntries(
      Array.map(namespaces, ([, name, file]) => [`./${name}`, `./dist/${file}.js`] as const),
    );
    const actual = Record.fromEntries(
      Array.filterMap(Record.toEntries(manifest.exports), ([key, entry]) =>
        key === "." || Array.contains(LOWERCASE, key)
          ? Result.failVoid
          : Result.succeed([key, entry.import] as const),
      ),
    );
    expect(actual).toEqual(expected);
  });
});
