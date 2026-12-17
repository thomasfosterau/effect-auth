import { defineConfig } from "vite-plus";
import { packageCoverage } from "../../vite.coverage.ts";
import { packageTasks } from "../../vite.tasks.ts";

export default defineConfig({
  run: packageTasks({
    build: "tsc",
    check: "tsc --noEmit && tsc --noEmit -p tsconfig.test.json && vp test --typecheck --run",
  }),
  test: {
    // Measured lines / branches / functions / statements: 95.04 / 87.98 / 91.96 / 94.31.
    coverage: packageCoverage(
      { lines: 95, branches: 87, functions: 91, statements: 94 },
      // The security-critical modules, each glob held to its own floor.
      {
        "src/{Cipher,Der,IdpUrlPolicy,JwsSignature,Jwt,Redirect,SessionCookieCache,SessionService,TokenHash,X509}.ts":
          { lines: 94, branches: 85, functions: 93, statements: 94 },
        "src/multifactor/**": { lines: 92, branches: 85, functions: 90, statements: 91 },
        "src/saml/**": { lines: 95, branches: 87, functions: 93, statements: 95 },
        "src/password/**": { lines: 96, branches: 92, functions: 96, statements: 95 },
        "src/http/Failures.ts": { lines: 87, branches: 100, functions: 81, statements: 87 },
      },
    ),
    // Run `@effect/vitest` through Vite with the tests, so it registers them
    // with the same Vitest instance `vite-plus/test` does.
    server: { deps: { inline: ["@effect/vitest"] } },
    globals: true,
    environment: "node",
    exclude: ["**/node_modules/**", "**/dist/**", "**/.reference/**"],
    // One migrated PGlite data directory per run for the `./sql` suites, built
    // outside any test or hook timeout; the PostgreSQL suites open their
    // database from it (`src/sql/testing`).
    globalSetup: ["./src/sql/testing/PgliteTemplate.setup.ts"],
    // Vitest 5's file-system module cache is off for this package: a cached
    // module reaches the globalSetup's module runner as a Buffer, and Vite+
    // 1.4's stack-trace source mapping then throws `code.charCodeAt is not a
    // function` (the first Effect stack capture in the setup), so every run
    // after the first fails with "No test files found".
    fsModuleCache: false,
  },
});
