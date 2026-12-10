# Publishing

Releases use [Changesets](https://github.com/changesets/changesets) and npm trusted publishing (OIDC) through `vp pm publish` (pnpm), with no npm CLI, from [release.yml](../.github/workflows/release.yml); there is no `NPM_TOKEN`.

1. Commit a changeset with your change ([CONTRIBUTING.md → Changesets](CONTRIBUTING.md#changesets)).
2. On `trunk`, the workflow opens or updates the `chore: version packages` PR, which bumps versions and writes each `CHANGELOG.md`.
3. Merging that PR runs three jobs:
   - **Build and pack** (`contents: read`, no `id-token`) installs with `--ignore-scripts`, builds, and runs `vp run release:pack`: [scripts/release.ts](../scripts/release.ts) packs each public package whose version isn't on npm (pnpm rewrites `catalog:` and `workspace:` specifiers), writes a CycloneDX SBOM beside each tarball (`pnpm sbom --prod`: the production dependencies as the lockfile resolves them, with the tarball's SHA-512 on the root component), and lists them, in dependency order, in `release/manifest.json`. The tarballs and SBOMs are uploaded as the `release` artifact, and the SHA-256 of each file leaves as a job output. When there is something to publish, the job fails unless the commit is the merge of the `chore: version packages` PR that the workflow opened, so a PR that edits a `version` by hand publishes nothing.
   - **Publish to npm**, in the `release` environment, is the only job with `id-token: write`, and waits for the owner's approval. It downloads the artifact outside its working directory, checks every file against the build job's digests, refuses any file the manifest doesn't list and any tarball or SBOM whose name or version isn't the manifest's, then publishes each with `vp pm publish <absolute path> -- --ignore-scripts`, with pnpmfiles off: no install, no build, no dependency cache, nothing from the repository but the files pinning Vite+ and pnpm.
   - **Tag and release** (`contents: write`, `id-token: write`) checks every file's digest, installs [gitsign](https://github.com/sigstore/gitsign) (pinned by SHA-256), then runs `node scripts/release.ts tag`, which for each published package pushes an annotated `<name>@<version>` tag signed keylessly with Sigstore and creates its GitHub release from that tag, with that version's CHANGELOG section and its SBOM (`<package>-<version>.cdx.json`) attached. The job has no environment, so its OIDC token can't publish to npm.

## One-time setup

1. **Settings → Actions → General**: allow GitHub Actions to create pull requests.
2. **Settings → Environments**: create `release`, limited to `trunk`, with the owner as a required reviewer. Merging a PR is not enough on its own: any credential that can merge a PR could otherwise publish, so approving the publish job is the human step between `trunk` and npm.
3. On npm, give each package a trusted publisher: GitHub Actions, `thomasfosterau/effect-auth`, `release.yml`, environment `release`. The published packages are on npm with one. A new package needs a placeholder published once by hand, so its npm settings exist, before its trusted publisher can be added.
4. Protect `trunk`: pull requests and passing CI required.
5. **Settings → Rules**: a tag ruleset over `@thomasfosterau/*` that blocks updates and deletions, and **Settings → General → Releases**: immutable releases, so a published version's tag and notes can't be moved afterwards.

## Verifying a release

Each version carries three independent proofs:

- **npm provenance**: `npm audit signatures` in a project that installs it checks the registry signature and the provenance attestation, which names this repository, `release.yml` and the commit.
- **The signed tag**: gitsign signs with a Fulcio certificate for the workflow's identity and records it in Sigstore's Rekor log. GitHub shows these tags as "Unverified", because it doesn't trust Sigstore's certificate authority; check one with gitsign:

  ```sh
  git fetch origin tag '@thomasfosterau/effect-auth@<version>'
  gitsign verify-tag \
    --certificate-identity 'https://github.com/thomasfosterau/effect-auth/.github/workflows/release.yml@refs/heads/trunk' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    '@thomasfosterau/effect-auth@<version>'
  ```

- **The SBOM**: `gh release download '@thomasfosterau/effect-auth@<version>' --pattern '*.cdx.json'`. Its `metadata.component.hashes` is the SHA-512 of the published tarball, the hex form of npm's `dist.integrity`. With immutable releases on (setup step 5), `gh release verify-asset '@thomasfosterau/effect-auth@<version>' <file>` checks the asset against GitHub's release attestation.

## Recovery

The publish job stops at the first failure, before anything is tagged. Fix the cause and re-run the failed jobs (the build job's digests carry over to a re-run of the same workflow run): versions already on npm, and versions already released on GitHub, are skipped, and a tag already pushed to the release commit is kept (one on any other commit fails the job).

`vp run release:pack` publishes nothing, so it is the dry run: `release/manifest.json` lists what the next release would publish. To publish by hand (a recovery, with npm credentials): run it, `vp pm publish release/<tarball> --access public` for each entry in order, then `GH_TOKEN=$(gh auth token) node scripts/release.ts tag "$(git rev-parse HEAD)"`, which signs the tags with your own git signing configuration (`git tag --sign`).
