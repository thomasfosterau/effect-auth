/**
 * The per-package task triple every workspace package declares in its own
 * `vite.config.ts`: `build`, `check` (the type gates), `test:unit` and
 * `test:floor` (the unit tests under the package's coverage floor).
 *
 * Each task first runs `build` in the workspace packages this one depends on.
 * A package's `exports` point at its gitignored `dist/`, so a dependent cannot
 * type-check, test or build against a sibling that has not been built — the
 * graph edge makes that ordering the task runner's job instead of a manual
 * step, which is what lets a fresh checkout run `vp run check` and
 * `vp run -r test:unit` straight after `vp install`.
 */
const builtDependencies = {
  task: "build",
  from: ["dependencies", "devDependencies"],
} as const;

/**
 * What a package task's cache fingerprints: the files it reads, less the ones
 * the tasks themselves write (`docs/` from `vp run docs`, a stray
 * `*.tsbuildinfo`), so one task's output never invalidates another's replay.
 * `pnpm-lock.yaml` stands for the installed dependencies.
 */
const cacheInputs = [
  { auto: true },
  "!node_modules/**",
  "!docs/**",
  "!**/*.tsbuildinfo",
  { pattern: "!node_modules/**", base: "workspace" as const },
  { pattern: "pnpm-lock.yaml", base: "workspace" as const },
];

/** `build` writes `dist/`, so its own `dist/` is never an input. */
const buildInputs = [...cacheInputs, "!dist/**"];

/**
 * An extra task: its command, or its command and the environment variables it
 * reads. A cached task sees only the variables it declares, so a variable the
 * command needs (a test server's `DATABASE_URL`, `CI`) goes in `env`, which
 * passes it through and fingerprints it: a run without it is never replayed
 * for a run with it.
 */
type ExtraTask = string | { readonly command: string; readonly env: ReadonlyArray<string> };

const extraTask = (task: ExtraTask) =>
  typeof task === "string"
    ? { command: task, dependsOn: [builtDependencies], cache: { input: cacheInputs } }
    : {
        command: task.command,
        dependsOn: [builtDependencies],
        cache: { env: [...task.env], input: cacheInputs },
      };

export const packageTasks = (commands: {
  readonly build: string;
  readonly check: string;
  readonly test?: string;
  /**
   * Whether the package has a `test:floor` task: its `test` run with coverage,
   * failing under the floors its `vite.config.ts` sets (`packageCoverage`).
   * Default `true`.
   */
  readonly coverage?: boolean;
  /** Extra tasks, each built behind the same `build` dependencies. */
  readonly extra?: Readonly<Record<string, ExtraTask>>;
}) => ({
  tasks: {
    build: {
      command: commands.build,
      dependsOn: [builtDependencies],
      cache: { input: buildInputs },
    },
    check: {
      command: commands.check,
      dependsOn: [builtDependencies],
      cache: { input: cacheInputs },
    },
    "test:unit": {
      command: commands.test ?? "vp test run",
      dependsOn: [builtDependencies],
      cache: { input: cacheInputs },
    },
    ...(commands.coverage !== false && {
      "test:floor": {
        command: `${commands.test ?? "vp test run"} --coverage`,
        dependsOn: [builtDependencies],
        cache: { input: [...cacheInputs, "!coverage/**"] },
      },
    }),
    ...Object.fromEntries(
      Object.entries(commands.extra ?? {}).map(([name, task]) => [name, extraTask(task)]),
    ),
  },
});
