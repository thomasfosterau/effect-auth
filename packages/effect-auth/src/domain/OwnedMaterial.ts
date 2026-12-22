/**
 * Owned access as an effect-domain trait: any library's type includes it to
 * gain an owner, a visibility and a draft state, and the commands that change
 * them. Who may send those commands is the application's to authorize.
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Decision from "@thomasfosterau/effect-domain/Decision";
import * as Trait from "@thomasfosterau/effect-domain/Trait";
import type { OwnedRow } from "../OwnedAccess.ts";

const Visibility = Schema.Literals(["public", "followers", "group", "private"]);

/** Change who may read the material; `group` names the group it is shared with. */
export class ChangeVisibility extends Schema.TaggedClass<
  ChangeVisibility,
  { readonly brand: unique symbol }
>()("ChangeVisibility", {
  visibility: Visibility,
  groupId: Schema.OptionFromOptionalKey(Schema.String),
}) {}

/** Take the material out of draft. */
export class PublishMaterial extends Schema.TaggedClass<
  PublishMaterial,
  { readonly brand: unique symbol }
>()("PublishMaterial", {}) {}

/** Return the material to draft, where only its owner reads it. */
export class UnpublishMaterial extends Schema.TaggedClass<
  UnpublishMaterial,
  { readonly brand: unique symbol }
>()("UnpublishMaterial", {}) {}

/** Who may read the material changed. */
export class VisibilityChanged extends Schema.TaggedClass<
  VisibilityChanged,
  { readonly brand: unique symbol }
>()("VisibilityChanged", { from: Visibility, to: Visibility }) {}

/** The material left draft. */
export class MaterialPublished extends Schema.TaggedClass<
  MaterialPublished,
  { readonly brand: unique symbol }
>()("MaterialPublished", {}) {}

/** The material returned to draft. */
export class MaterialUnpublished extends Schema.TaggedClass<
  MaterialUnpublished,
  { readonly brand: unique symbol }
>()("MaterialUnpublished", {}) {}

/** A `group` visibility named no group, or another visibility named one. */
export class VisibilityGroupMismatch extends Schema.TaggedError<
  VisibilityGroupMismatch,
  { readonly brand: unique symbol }
>()("VisibilityGroupMismatch", { message: Schema.String }) {}

/**
 * The trait. A new instance states its owner; it is private and a draft
 * unless it says otherwise, and `unapproved` is the application's own
 * moderation to write.
 *
 * @since 0.20.0
 * @category traits
 */
export const OwnedMaterial = Trait.make("OwnedMaterial", {
  fields: {
    ownerId: Schema.OptionFromNullOr(Schema.String),
    visibility: Visibility.pipe(Schema.withDecodingDefaultKey(Effect.succeed("private" as const))),
    groupId: Schema.OptionFromOptionalKey(Schema.String),
    draft: Schema.Boolean.pipe(Schema.withDecodingDefaultKey(Effect.succeed(true))),
    unapproved: Schema.Boolean.pipe(Schema.withDecodingDefaultKey(Effect.succeed(false))),
  },
  events: [VisibilityChanged, MaterialPublished, MaterialUnpublished],
})
  .handles(ChangeVisibility, (instance, { visibility, groupId }) =>
    (visibility === "group") !== Option.isSome(groupId)
      ? Effect.fail(
          new VisibilityGroupMismatch({
            message: "Name a group exactly when the visibility is `group`",
          }),
        )
      : Effect.succeed(
          Decision.accept({ ...instance, fields: { ...instance.fields, visibility, groupId } }, [
            new VisibilityChanged({ from: instance.fields.visibility, to: visibility }),
          ]),
        ),
  )
  .handles(PublishMaterial, (instance) =>
    Effect.succeed(
      instance.fields.draft
        ? Decision.accept({ ...instance, fields: { ...instance.fields, draft: false } }, [
            new MaterialPublished(),
          ])
        : Decision.unchanged,
    ),
  )
  .handles(UnpublishMaterial, (instance) =>
    Effect.succeed(
      instance.fields.draft
        ? Decision.unchanged
        : Decision.accept({ ...instance, fields: { ...instance.fields, draft: true } }, [
            new MaterialUnpublished(),
          ]),
    ),
  );

/**
 * The row `OwnedAccess.canView` decides from, for the fields of an instance
 * that includes {@link OwnedMaterial}.
 *
 * @since 0.20.0
 * @category getters
 */
export const ownedRow = (
  fields: Schema.Struct.Type<(typeof OwnedMaterial)["fields"]>,
): OwnedRow => ({
  ownerId: fields.ownerId,
  visibility: fields.visibility,
  draft: fields.draft,
  unapproved: fields.unapproved,
  ...(Option.isSome(fields.groupId) && { groupId: fields.groupId.value }),
});
