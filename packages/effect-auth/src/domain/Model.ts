/** An aggregate with what a backend needs to store it: its lookups and unique constraints. */
import * as Effect from "effect/Effect";
import type * as Context from "effect/Context";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Aggregate from "@thomasfosterau/effect-domain/Aggregate";
import * as Decision from "@thomasfosterau/effect-domain/Decision";
import type { ConstraintViolated } from "@thomasfosterau/effect-domain/Errors";
import * as Records from "./Records.ts";

/**
 * A command gave an instance a value another instance already holds: an
 * organization's slug, a user's second membership of one organization.
 * `constraint` is the logical name in {@link Model.unique}.
 *
 * @since 0.20.0
 * @category errors
 */
export class DuplicateRecord extends Schema.TaggedError<
  DuplicateRecord,
  { readonly brand: unique symbol }
>()("DuplicateRecord", {
  message: Schema.String,
  aggregate: Schema.String,
  constraint: Schema.String,
}) {}

/** The rejection for a violation of one of a model's unique constraints. */
const duplicate = ({ aggregate, constraint }: ConstraintViolated): DuplicateRecord =>
  new DuplicateRecord({
    message: `Another ${aggregate} already holds this value`,
    aggregate,
    constraint,
  });

/**
 * One aggregate and how it is stored.
 *
 * A backend provides `aggregate.Repository` and `Records`, keeps an index on
 * every field in `lookups`, and enforces `unique`, reporting a violation as
 * `ConstraintViolated` with the constraint's name here, whatever the database
 * calls its index. A constraint a model does not declare is a defect.
 *
 * @since 0.20.0
 * @category models
 */
export interface Model<
  in out Name extends string,
  in out State extends { readonly id: string },
  Lookup extends keyof State,
  in out Event extends Aggregate.Tagged,
  out Command extends Aggregate.Tagged,
  out Rejection,
> {
  readonly aggregate: Aggregate.Aggregate<Name, string, State, Event, Command, Rejection>;
  readonly Records: Context.Service<
    Records.For<Name>,
    Records.Records<State, Records.Where<State, Lookup>>
  >;
  /** The fields `Records.find` is asked for. */
  readonly lookups: ReadonlyArray<Lookup>;
  /** Unique constraints: the fields each covers, by logical name. */
  readonly unique: Record.ReadonlyRecord<string, ReadonlyArray<Lookup>>;
}

/** Pair `aggregate` with its lookups and unique constraints. */
export const make = <
  Name extends string,
  State extends { readonly id: string },
  Event extends Aggregate.Tagged,
  Command extends Aggregate.Tagged,
  Rejection,
  const Lookup extends keyof State,
>(
  aggregate: Aggregate.Aggregate<Name, string, State, Event, Command, Rejection>,
  options: {
    readonly lookups: ReadonlyArray<Lookup>;
    readonly unique?: Record.ReadonlyRecord<string, ReadonlyArray<NoInfer<Lookup>>>;
  },
): Model<Name, State, Lookup, Event, Command, Rejection> => ({
  aggregate,
  Records: Records.recordsKey<Name, State, Lookup>(aggregate.name),
  lookups: options.lookups,
  unique: options.unique ?? {},
});

/**
 * Create the instance holding `record`.
 *
 * @since 0.20.0
 * @category models
 */
export interface Create<out State> {
  readonly _tag: "Create";
  readonly record: State;
}

/**
 * Replace the instance's record with `record`, which carries its id.
 *
 * @since 0.20.0
 * @category models
 */
export interface Replace<out State> {
  readonly _tag: "Replace";
  readonly record: State;
}

/** What a whole-record aggregate emits: the change, never the record itself. */
export interface RecordEvent<out Tag extends string> {
  readonly _tag: Tag;
}

/**
 * An aggregate whose only decisions are to create its record and to replace
 * it: every field is the caller's, and no rule reads the stored state.
 */
export const wholeRecord = <
  const Name extends string,
  State extends { readonly id: string },
  const Lookup extends keyof State,
>(
  name: Name,
  state: Schema.Codec<State, unknown>,
  options: {
    readonly lookups: ReadonlyArray<Lookup>;
    readonly unique?: Record.ReadonlyRecord<string, ReadonlyArray<NoInfer<Lookup>>>;
  },
) => {
  type Event = RecordEvent<`${Name}Created` | `${Name}Updated`>;
  const createdTag = `${name}Created` as const;
  const updatedTag = `${name}Updated` as const;
  const Created: Schema.Codec<Event, unknown> = Schema.TaggedStruct(createdTag, {});
  const Updated: Schema.Codec<Event, unknown> = Schema.TaggedStruct(updatedTag, {});
  const Create: Schema.Codec<Create<State>, unknown> = Schema.TaggedStruct("Create", {
    record: state,
  });
  const Replace: Schema.Codec<Replace<State>, unknown> = Schema.TaggedStruct("Replace", {
    record: state,
  });
  const declared = Aggregate.make(name, { id: Schema.String, state, events: [Created, Updated] })
    .creates(Create, ({ record }) =>
      Effect.succeed(Decision.accept<State, Event>(record, [{ _tag: createdTag }])),
    )
    .handles(Replace, (_, { record }) =>
      Effect.succeed(Decision.accept<State, Event>(record, [{ _tag: updatedTag }])),
    );
  return {
    ...make(withUnique(declared, options.unique ?? {}), options),
    /** The command that creates `record`, failing when it breaks the schema. */
    create: (record: State) => Create.makeEffect({ _tag: "Create", record }),
    /** The command that writes `record` whole, failing when it breaks the schema. */
    replace: (record: State) => Replace.makeEffect({ _tag: "Replace", record }),
  };
};

/** `aggregate` with {@link duplicate} as the rejection for each constraint in `unique`. */
export const withUnique = <
  Name extends string,
  State extends { readonly id: string },
  Event extends Aggregate.Tagged,
  Command extends Aggregate.Tagged,
  Rejection,
>(
  aggregate: Aggregate.Aggregate<Name, string, State, Event, Command, Rejection>,
  unique: Record.ReadonlyRecord<string, unknown>,
): Aggregate.Aggregate<Name, string, State, Event, Command, Rejection | DuplicateRecord> => {
  const widened: Aggregate.Aggregate<
    Name,
    string,
    State,
    Event,
    Command,
    Rejection | DuplicateRecord
  > = aggregate;
  return Array.reduce(Record.keys(unique), widened, (declared, constraint) =>
    declared.onConstraint(constraint, duplicate),
  );
};
