import { defineConfig } from "vite-plus";
import { packageCoverage } from "../../vite.coverage.ts";
import { packageTasks } from "../../vite.tasks.ts";

export default defineConfig({
  run: packageTasks({
    build: "tsc",
    check: "tsc --noEmit && tsc --noEmit -p tsconfig.test.json && vp test --typecheck --run",
  }),
  test: {
    // Measured lines / branches / functions / statements: 95.51 / 86.59 / 94.92 / 95.49.
    coverage: packageCoverage({ lines: 95, branches: 86, functions: 94, statements: 95 }),
    // Run `@effect/vitest` through Vite with the tests, so it registers them
    // with the same Vitest instance `vite-plus/test` does.
    server: { deps: { inline: ["@effect/vitest"] } },
    globals: true,
    environment: "node",
    exclude: ["**/node_modules/**", "**/dist/**"],
  },
});
