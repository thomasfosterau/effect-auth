import * as Effect from "effect/Effect";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Aggregate from "@thomasfosterau/effect-domain/Aggregate";
import * as Decision from "@thomasfosterau/effect-domain/Decision";
import * as Types from "../Types.ts";
import { applyAttributesUpdate, applyProfileUpdate } from "../User.ts";
import * as Model from "./Model.ts";

/** Create a user. */
export class RegisterUser extends Schema.TaggedClass<
  RegisterUser,
  { readonly brand: unique symbol }
>()("RegisterUser", { user: Types.User }) {}

/** Write the profile fields named; the attribute bag is untouched. */
export class EditProfile extends Schema.TaggedClass<
  EditProfile,
  { readonly brand: unique symbol }
>()("EditProfile", {
  name: Schema.optionalKey(Schema.String),
  image: Schema.optionalKey(Schema.String),
  updatedAt: Schema.DateTimeUtc,
}) {}

/** Drop the attribute keys in `remove`, then write those of `set`. */
export class ChangeAttributes extends Schema.TaggedClass<
  ChangeAttributes,
  { readonly brand: unique symbol }
>()("ChangeAttributes", {
  set: Schema.optionalKey(Types.Attributes),
  remove: Schema.optionalKey(Schema.Array(Schema.String)),
  updatedAt: Schema.DateTimeUtc,
}) {}

/** Write the user whole, attribute bag included: for imports, never an edit. */
export class ReplaceUser extends Schema.TaggedClass<
  ReplaceUser,
  { readonly brand: unique symbol }
>()("ReplaceUser", { user: Types.User }) {}

/** A user was created. */
export class UserRegistered extends Schema.TaggedClass<
  UserRegistered,
  { readonly brand: unique symbol }
>()("UserRegistered", {}) {}

/** A user's profile was edited, or the user replaced whole. */
export class ProfileEdited extends Schema.TaggedClass<
  ProfileEdited,
  { readonly brand: unique symbol }
>()("ProfileEdited", {}) {}

/** The attribute `keys` were written or removed; their values are not in the event. */
export class AttributesChanged extends Schema.TaggedClass<
  AttributesChanged,
  { readonly brand: unique symbol }
>()("AttributesChanged", { keys: Schema.Array(Schema.String) }) {}

const aggregate = Aggregate.make("User", {
  id: Schema.String,
  state: Types.User,
  events: [UserRegistered, ProfileEdited, AttributesChanged],
})
  .creates(RegisterUser, ({ user }) =>
    Effect.succeed(Decision.accept(user, [new UserRegistered()])),
  )
  .handles(EditProfile, (user, command) =>
    Effect.succeed(Decision.accept(applyProfileUpdate(user, command), [new ProfileEdited()])),
  )
  .handles(ChangeAttributes, (user, command) =>
    Effect.succeed(
      Decision.accept(applyAttributesUpdate(user, command), [
        new AttributesChanged({
          keys: [...Record.keys(command.set ?? {}), ...(command.remove ?? [])],
        }),
      ]),
    ),
  )
  .handles(ReplaceUser, (_, { user }) =>
    Effect.succeed(Decision.accept(user, [new ProfileEdited()])),
  );

/** The user aggregate. */
export const User = Model.make(aggregate, { lookups: ["id"] });
