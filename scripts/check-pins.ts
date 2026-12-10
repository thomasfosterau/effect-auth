/**
 * Fails when a pin Dependabot can't move has lost its immutability: the
 * devcontainer image must carry a digest (and its tag equal the catalog's
 * `vite-plus`), and the Pages theme must name a commit, not a tag.
 */
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const read = (path: string): string => readFileSync(join(root, path), "utf8");

const problems: Array<string> = [];

const vitePlus = /^\s*vite-plus:\s*(\S+)\s*$/m.exec(read("pnpm-workspace.yaml"))?.[1];
const image = /"image":\s*"([^"]+)"/.exec(read(".devcontainer/devcontainer.json"))?.[1] ?? "";
const pinned = /^ghcr\.io\/voidzero-dev\/vite-plus:([^@]+)@sha256:[0-9a-f]{64}$/.exec(image);
if (pinned === null) problems.push(`.devcontainer/devcontainer.json: ${image} has no digest`);
else if (pinned[1] !== vitePlus)
  problems.push(`.devcontainer/devcontainer.json: tag ${pinned[1]} is not vite-plus ${vitePlus}`);

const theme = /remote_theme:\s*(\S+)/.exec(read(".github/workflows/pages.yml"))?.[1] ?? "";
if (!/@[0-9a-f]{40}$/.test(theme))
  problems.push(`.github/workflows/pages.yml: remote_theme ${theme} is not pinned to a commit`);

if (problems.length > 0) throw new Error(`unpinned:\n${problems.join("\n")}`);
console.log("pins: the devcontainer image and the Pages theme are immutable");
