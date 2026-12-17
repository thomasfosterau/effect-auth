import { defineConfig } from "vite-plus";
import { packageCoverage } from "../../vite.coverage.ts";
import { packageTasks } from "../../vite.tasks.ts";

export default defineConfig({
  run: packageTasks({
    build: "tsc",
    check: "tsc --noEmit && tsc --noEmit -p tsconfig.test.json && vp test --typecheck --run",
    test: "vp test run",
  }),
  test: {
    // Measured lines / branches / functions / statements: 91.29 / 78.93 / 87.5 / 91.15.
    coverage: packageCoverage({ lines: 91, branches: 78, functions: 87, statements: 91 }),
    // Run `@effect/vitest` through Vite with the tests, so it registers them
    // with the same Vitest instance `vite-plus/test` does.
    server: { deps: { inline: ["@effect/vitest"] } },
    globals: true,
    environment: "node",
    exclude: ["**/node_modules/**", "**/dist/**", "**/.reference/**"],
    // Opening that instance in a file's `beforeAll` still costs about 1 s idle
    // and has taken 10–18 s when every package's suite runs at once on a loaded
    // host, past vitest's 10 s default. The raise is this package's
    // alone; `testTimeout` stays at the default.
    hookTimeout: 30_000,
  },
});
