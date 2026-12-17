/**
 * Each package's coverage floor, which its `test:coverage` task (run by
 * `vp run ci`) fails under. A floor is the measured value rounded down: raise
 * it when coverage rises, and never lower one to make a change pass; add the
 * tests instead.
 */
export interface CoverageFloor {
  readonly lines: number;
  readonly branches: number;
  readonly functions: number;
  readonly statements: number;
}

/**
 * The `test.coverage` block of a package's `vite.config.ts`: its own source,
 * less tests and test support, under `floor`, and under each glob's own floor
 * in `globs` (stricter floors for the security-critical modules).
 */
export const packageCoverage = (
  floor: CoverageFloor,
  globs: Readonly<Record<string, CoverageFloor>> = {},
) => ({
  provider: "istanbul" as const,
  reporter: ["text-summary", "json-summary"],
  reportsDirectory: "./coverage",
  include: ["src/**/*.{ts,svelte}"],
  exclude: ["**/*.d.ts", "**/*.test.ts", "**/*.fixtures.ts", "**/testing/**"],
  thresholds: { ...floor, ...globs },
});
