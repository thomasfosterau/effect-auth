# Publishing

Releases use [Changesets](https://github.com/changesets/changesets) and npm trusted publishing (OIDC) through `vp pm publish` (pnpm), with no npm CLI, from [release.yml](../.github/workflows/release.yml); there is no `NPM_TOKEN`.

1. Commit a changeset with your change ([CONTRIBUTING.md → Changesets](CONTRIBUTING.md#changesets)).
2. On `trunk`, the workflow opens or updates the `chore: version packages` PR, which bumps versions and writes each `CHANGELOG.md`.
3. Merging that PR runs three jobs:
   - **Build and pack** (`contents: read`, no `id-token`) installs with `--ignore-scripts`, builds, and runs `vp run release:pack`: [scripts/release.ts](../scripts/release.ts) packs each public package whose version isn't on npm (pnpm rewrites `catalog:` and `workspace:` specifiers) and lists them, in dependency order, in `release/manifest.json`. The tarballs are uploaded as the `release` artifact, and the SHA-256 of each file leaves as a job output. When there is something to publish, the job fails unless the commit is the merge of the `chore: version packages` PR that the workflow opened, so a PR that edits a `version` by hand publishes nothing.
   - **Publish to npm**, in the `release` environment, is the only job with `id-token: write`, and waits for the owner's approval. It downloads the artifact outside its working directory, checks every file against the build job's digests, refuses any file the manifest doesn't list and any tarball whose name or version isn't the manifest's, then publishes each with `vp pm publish <absolute path> -- --ignore-scripts`, with pnpmfiles off: no install, no build, no dependency cache, nothing from the repository but the files pinning Vite+ and pnpm.
   - **Tag and release** (`contents: write`) checks the manifest's digest, then runs `node scripts/release.ts tag`, which creates the `<name>@<version>` tag and GitHub release, with that version's CHANGELOG section, for each published package.

## One-time setup

1. **Settings → Actions → General**: allow GitHub Actions to create pull requests.
2. **Settings → Environments**: create `release`, limited to `trunk`, with the owner as a required reviewer. Merging a PR is not enough on its own: any credential that can merge a PR could otherwise publish, so approving the publish job is the human step between `trunk` and npm.
3. On npm, give each package a trusted publisher: GitHub Actions, `thomasfosterau/effect-auth`, `release.yml`, environment `release`. The published packages are on npm with one. A new package needs a placeholder published once by hand, so its npm settings exist, before its trusted publisher can be added.
4. Protect `trunk`: pull requests and passing CI required.
5. **Settings → Rules**: a tag ruleset over `@thomasfosterau/*` that blocks updates and deletions, and **Settings → General → Releases**: immutable releases, so a published version's tag and notes can't be moved afterwards.

The publish job stops at the first failure, before anything is tagged. Fix the cause and re-run the failed jobs (the build job's digests carry over to a re-run of the same workflow run): versions already on npm, and versions already released on GitHub, are skipped.

`vp run release:pack` publishes nothing, so it is the dry run: `release/manifest.json` lists what the next release would publish. To publish by hand (a recovery, with npm credentials): run it, `vp pm publish release/<tarball> --access public` for each entry in order, then `node scripts/release.ts tag "$(git rev-parse HEAD)"`.
