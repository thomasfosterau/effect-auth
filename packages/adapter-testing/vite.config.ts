import { defineConfig } from "vite-plus";
import { packageTasks } from "../../vite.tasks.ts";

// Source only: the adapters' tests import `src/` through `exports`, so there is nothing to build.
export default defineConfig({
  run: packageTasks({
    // No unit suite of its own to measure.
    coverage: false,
    build: "echo 'adapter-testing: source only'",
    check: "tsc --noEmit",
    test: "vp test run --passWithNoTests",
  }),
});
