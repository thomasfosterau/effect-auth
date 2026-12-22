/**
 * This repository's GitHub release and security settings. Owner-run
 * (docs/PUBLISHING.md), never in CI. The stack name and its `github` stage are
 * state keys: never rename them. The `trunk`
 * ruleset is not declared: it was made by hand and stays as it is.
 */

import * as Alchemy from "alchemy";
import * as RemovalPolicy from "alchemy/RemovalPolicy";
import { adopt } from "alchemy/AdoptPolicy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as CloudflareState from "@alchemy.run/cloudflare/StateStore";
import * as GitHub from "@alchemy.run/github";
import * as GitHubSettings from "@thomasfosterau/alchemy-github";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

const owner = "thomasfosterau";
const repository = "effect-auth";

export default Alchemy.Stack(
  "EffectAuthGitHub",
  {
    // Cloudflare's providers are here only for its state store.
    providers: Layer.mergeAll(
      Cloudflare.providers(),
      GitHub.providers(),
      GitHubSettings.providers(),
    ),
    state: CloudflareState.state(),
    secrets: [Alchemy.Secrets.DotEnv(), Alchemy.Secrets.ProcessEnv()],
  },
  Effect.gen(function* () {
    // Once the Release workflow has made a tag, nobody moves or deletes it.
    yield* GitHub.Ruleset("ReleaseTagRuleset", {
      owner,
      repository,
      name: "Release tags",
      enforcement: "active",
      target: "tag",
      conditions: { include: ["refs/tags/@thomasfosterau/*"] },
      deletion: true,
      update: true,
      nonFastForward: true,
    }).pipe(RemovalPolicy.retain(), adopt(true));

    // The publish job holds the npm OIDC token, so the owner approves each
    // run, from `trunk` only. Self-review stays allowed: the owner's own merge
    // of the version pull request starts the run. A deploy overwrites the
    // Environment's whole protection configuration.
    yield* GitHub.Environment("ReleaseEnvironment", {
      owner,
      repository,
      name: "release",
      waitTimer: 0,
      preventSelfReview: false,
      reviewers: { users: [owner] },
      deploymentBranchPolicy: { customBranchPolicies: ["trunk"] },
    }).pipe(RemovalPolicy.retain());

    yield* GitHubSettings.SecuritySettings("SecuritySettings", {
      owner,
      repository,
      vulnerabilityAlerts: true,
      secretScanning: true,
      secretScanningPushProtection: true,
      privateVulnerabilityReporting: true,
      immutableReleases: true,
    });
  }),
);
