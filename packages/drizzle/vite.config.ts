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
    // Measured lines / branches / functions / statements: 95.21 / 76.08 / 92.64 / 95.39.
    coverage: packageCoverage({ lines: 95, branches: 76, functions: 92, statements: 95 }),
    // Run `@effect/vitest` through Vite with the tests, so it registers them
    // with the same Vitest instance `vite-plus/test` does.
    server: { deps: { inline: ["@effect/vitest"] } },
    globals: true,
    environment: "node",
    exclude: ["**/node_modules/**", "**/dist/**", "**/.reference/**"],
    // Booting PGlite (Postgres compiled to WebAssembly) runs `initdb` inside
    // the WASM module: seconds of CPU when idle, and past vitest's default
    // timeouts on a loaded machine. This setup runs it once per test run,
    // outside any timeout, and provides a migrated data directory that test
    // files open with `migratedPglite` (src/testing/PgliteTemplate.ts), which
    // skips `initdb`.
    globalSetup: ["./src/testing/PgliteTemplate.setup.ts"],
    // Vitest 5's file-system module cache is off for this package: a cached
    // module reaches the globalSetup's module runner as a Buffer, and Vite+
    // 1.4's stack-trace source mapping then throws `code.charCodeAt is not a
    // function` (the first Effect stack capture in the setup), so every run
    // after the first fails with "No test files found".
    fsModuleCache: false,
    // Opening that instance in a file's `beforeAll` still costs about 1 s idle
    // and has taken 10–18 s when every package's suite runs at once on a loaded
    // host, past vitest's 10 s default. The raise is this package's
    // alone; `testTimeout` stays at the default.
    hookTimeout: 30_000,
  },
});
