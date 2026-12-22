import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Eq from "effect/Equal";
import * as HashMap from "effect/HashMap";
import * as Context from "effect/Context";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as R from "effect/Record";
import * as Ref from "effect/Ref";
import * as Struct from "effect/Struct";
import type { Tagged } from "@thomasfosterau/effect-domain/Aggregate";
import { ConstraintViolated, VersionConflict } from "@thomasfosterau/effect-domain/Errors";
import * as Repository from "@thomasfosterau/effect-domain/Repository";
import * as DomainTesting from "@thomasfosterau/effect-domain/Testing";
import * as Domain from "../domain/index.ts";

type Rows<State> = HashMap.HashMap<string, Repository.Loaded<State>>;

/** One aggregate's `Repository` and `Records` over a map, in effect-domain's in-memory transaction. */
const memoryModel = <
  Name extends string,
  State extends { readonly id: string },
  Lookup extends keyof State,
  Event extends Tagged,
  Command extends Tagged,
  Rejection,
>(
  model: Domain.Model<Name, State, Lookup, Event, Command, Rejection>,
) =>
  Layer.effectContext(
    Effect.gen(function* () {
      const memory = yield* DomainTesting.MemoryBackend;
      const rows = yield* Ref.make<Rows<State>>(HashMap.empty());
      yield* memory.register(Effect.map(Ref.get(rows), (saved) => Ref.set(rows, saved)));
      const aggregate = model.aggregate.name;

      /** Fail unless the stored version is `expected`. */
      const checkVersion = (id: string, expected: Option.Option<Repository.Version>) =>
        Effect.flatMap(Ref.get(rows), (all) =>
          Eq.equals(
            Option.map(HashMap.get(all, id), ({ version }) => version),
            expected,
          )
            ? Effect.void
            : Effect.fail(new VersionConflict({ aggregate, id })),
        );

      /** Fail when another instance holds the values of a unique constraint. */
      const checkUnique = (id: string, state: State) =>
        Effect.flatMap(Ref.get(rows), (all) => {
          const others = Arr.filter(
            Arr.fromIterable(HashMap.values(all)),
            (row) => row.state.id !== id,
          );
          const broken = Arr.findFirst(R.toEntries(model.unique), ([, fields]) =>
            Arr.some(others, (row) =>
              Arr.every(fields, (field) => Eq.equals(row.state[field], state[field])),
            ),
          );
          return Option.match(broken, {
            onNone: () => Effect.void,
            onSome: ([constraint]) =>
              Effect.fail(
                new ConstraintViolated({
                  aggregate,
                  id,
                  constraint,
                  table: Option.none(),
                  detail: Option.none(),
                }),
              ),
          });
        });

      return Context.make(model.aggregate.Repository, {
        load: (id) => Effect.map(Ref.get(rows), HashMap.get(id)),
        save: ({ id, expected, state }) =>
          Effect.gen(function* () {
            const version = Option.match(expected, {
              onNone: () => Repository.initialVersion,
              onSome: (current) => current + 1n,
            });
            const check = Effect.andThen(checkVersion(id, expected), checkUnique(id, state));
            // Checked now, for a typed failure, and again when a staged batch commits.
            yield* check;
            yield* memory.write(
              Effect.andThen(check, Ref.update(rows, HashMap.set(id, { state, version }))),
            );
            return version;
          }),
      }).pipe(
        Context.add(model.Records, {
          find: (where) =>
            Effect.map(Ref.get(rows), (all) =>
              Arr.filter(
                Arr.map(Arr.fromIterable(HashMap.values(all)), ({ state }) => state),
                (state) =>
                  Arr.every(Struct.keys(where), (field) => Eq.equals(state[field], where[field])),
              ),
            ),
          erase: (id, expected) => {
            const check = checkVersion(id, Option.some(expected));
            return check.pipe(
              Effect.andThen(
                memory.write(Effect.andThen(check, Ref.update(rows, HashMap.remove(id)))),
              ),
              // An erase checks no constraint.
              Effect.catchTag("ConstraintViolated", Effect.die),
            );
          },
        }),
      );
    }),
  );

const models = Layer.mergeAll(
  memoryModel(Domain.User),
  memoryModel(Domain.ApiKey),
  memoryModel(Domain.Organization),
  memoryModel(Domain.Membership),
  memoryModel(Domain.Invitation),
  memoryModel(Domain.Team),
  memoryModel(Domain.TeamMembership),
  memoryModel(Domain.OrganizationRole),
  memoryModel(Domain.Policy),
  memoryModel(Domain.PolicyTemplate),
  memoryModel(Domain.TemplateLink),
);

/**
 * An in-memory backend for the `Domain` aggregates: `Domain.layer` over it is
 * a working `UserStore`, `UserServiceStore`, `ApiKeyStore`,
 * `OrganizationStore` and `PolicyStore`. effect-domain's `MemoryBackend` is
 * in the layer too, whose `outbox` holds the events recorded so far.
 *
 * `staged: true` commits each transaction as one version-guarded batch, as a
 * database without interactive transactions (Cloudflare D1) does.
 *
 * @since 0.20.0
 * @category layers
 */
export const memoryDomain = (options: { readonly staged?: boolean } = {}) =>
  Layer.provideMerge(
    models,
    options.staged === true ? DomainTesting.layerStaged({ attempts: 16 }) : DomainTesting.layer,
  );
