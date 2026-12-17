import { defineConfig } from "vite-plus";
import { packageTasks } from "../../vite.tasks.ts";

// Source only: the adapters' tests import `src/` through `exports`, so there is nothing to build.
export default defineConfig({
  run: packageTasks({
    build: "echo 'adapter-testing: source only'",
    check: "tsc --noEmit",
    test: "vp test run --passWithNoTests",
  }),
});
