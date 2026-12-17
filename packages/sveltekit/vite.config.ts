import { defineConfig } from "vite-plus";
import { packageCoverage } from "../../vite.coverage.ts";
import { packageTasks } from "../../vite.tasks.ts";

export default defineConfig({
  run: packageTasks({
    build: "tsc",
    check: "tsc --noEmit && tsc --noEmit -p tsconfig.test.json && vp test --typecheck --run",
  }),
  test: {
    // Measured lines / branches / functions / statements: 97.41 / 86.58 / 90.24 / 95.31.
    coverage: packageCoverage({ lines: 97, branches: 86, functions: 90, statements: 95 }),
    globals: true,
    environment: "node",
    exclude: ["**/node_modules/**", "**/dist/**", "**/.reference/**"],
  },
});
