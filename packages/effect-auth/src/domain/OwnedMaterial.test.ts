/** The trait on an application's own type, executed through effect-domain, and read by `canView`'s row. */
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Aggregate from "@thomasfosterau/effect-domain/Aggregate";
import * as Ontology from "@thomasfosterau/effect-domain/Ontology";
import * as DomainTesting from "@thomasfosterau/effect-domain/Testing";
import * as Transaction from "@thomasfosterau/effect-domain/Transaction";
import * as Type from "@thomasfosterau/effect-domain/Type";
import * as Domain from "./index.ts";

const Recipe = Type.make("Recipe", {
  fields: { title: Schema.String },
  traits: [Domain.OwnedMaterial],
});
const Recipes = Aggregate.forRoot(Recipe, {
  partition: Aggregate.partition(Ontology.make([Recipe]), { roots: [Recipe] }),
  id: Schema.String,
  events: [],
});

const draft = Type.of(Recipe, {
  title: "Laksa",
  ownerId: Option.some("ada"),
  visibility: "private",
  groupId: Option.none(),
  draft: true,
  unapproved: false,
});

const backend = DomainTesting.repository(Recipes, { given: [["r-1", draft]] }).pipe(
  Layer.provideMerge(DomainTesting.layer),
);

const send = (command: Aggregate.CommandOf<typeof Recipes>) =>
  Transaction.atomically(Aggregate.execute(Recipes, "r-1", command));

describe("OwnedMaterial", () => {
  it.effect("publishes to a group, keeping the type's own fields", () =>
    Effect.gen(function* () {
      yield* send(
        new Domain.ChangeVisibility({ visibility: "group", groupId: Option.some("cooks") }),
      );
      const { state } = yield* send(new Domain.PublishMaterial());
      expect(state.fields.title).toBe("Laksa");
      expect(Domain.ownedRow(state.fields)).toEqual({
        ownerId: Option.some("ada"),
        visibility: "group",
        groupId: "cooks",
        draft: false,
        unapproved: false,
      });
    }).pipe(Effect.provide(backend)),
  );

  it.effect("a repeated publish or unpublish changes nothing", () =>
    Effect.gen(function* () {
      expect((yield* send(new Domain.UnpublishMaterial())).version).toBe(0n);
      expect((yield* send(new Domain.PublishMaterial())).version).toBe(1n);
      expect((yield* send(new Domain.PublishMaterial())).version).toBe(1n);
      expect((yield* send(new Domain.UnpublishMaterial())).state.fields.draft).toBe(true);
    }).pipe(Effect.provide(backend)),
  );

  it.effect("refuses `group` without a group, and a group without `group`", () =>
    Effect.gen(function* () {
      const missing = yield* Effect.flip(
        send(new Domain.ChangeVisibility({ visibility: "group", groupId: Option.none() })),
      );
      const stray = yield* Effect.flip(
        send(new Domain.ChangeVisibility({ visibility: "public", groupId: Option.some("cooks") })),
      );
      expect([missing._tag, stray._tag]).toEqual([
        "VisibilityGroupMismatch",
        "VisibilityGroupMismatch",
      ]);
    }).pipe(Effect.provide(backend)),
  );

  it("an instance stored without the optional fields reads as a private draft", () => {
    const fields = Schema.decodeSync(Schema.Struct(Domain.OwnedMaterial.fields))({
      ownerId: "ada",
    });
    expect(Domain.ownedRow(fields)).toEqual({
      ownerId: Option.some("ada"),
      visibility: "private",
      draft: true,
      unapproved: false,
    });
  });
});
