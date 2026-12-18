/**
 * Fails on a test that asserts only that an effect failed
 * (`expect(Exit.isFailure(x)).toBe(true)`), which passes on a defect or on the
 * wrong error. Name the error with `expectFailTag` / `expectFailTagResult`
 * (`packages/effect-auth/src/testing/ResultAssertions.ts`), or check `_tag`.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const bare =
  /expect\(\s*(?:Exit|Result)\.(?:isFailure\([^;]*?\)\s*\)\s*\.toBe\(\s*true|isSuccess\([^;]*?\)\s*\)\s*\.toBe\(\s*false)\s*\)/g;

const testFiles = (dir: string): Array<string> =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === "node_modules" || entry.name === "dist") return [];
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return testFiles(path);
    return /\.test\.tsx?$/.test(entry.name) ? [path] : [];
  });

const problems = testFiles(join(root, "packages")).flatMap((file) => {
  const source = readFileSync(file, "utf8");
  return Array.from(source.matchAll(bare), (match) => {
    const line = source.slice(0, match.index).split("\n").length;
    return `${relative(root, file)}:${line}: ${match[0].replace(/\s+/g, " ")}`;
  });
});

if (problems.length > 0)
  throw new Error(`a failure asserted without its error:\n${problems.join("\n")}`);
console.log("failure assertions: every expected failure names its error");
