import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Schema from "effect/Schema";
import * as Entity from "./Entity.ts";
import * as Policy from "./Policy.ts";
import * as Condition from "./Condition.ts";
import {
  CurrentCredential,
  CurrentPrincipal,
  EntityResolver,
  memoryEntityResolver,
} from "./Authorizer.ts";
import { protectedField } from "./Protected.ts";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const alice = Entity.ref("User", "alice"); // in Role::"admin"
const bob = Entity.ref("User", "bob"); // no roles

/** Alice is an admin; Bob is not in the hierarchy at all. */
const resolverLayer = Layer.succeed(
  EntityResolver,
  memoryEntityResolver([Entity.entity(alice, { parents: [Entity.ref("Role", "admin")] })]),
);

const adminReadsEmail = Policy.role("admin", {
  action: Policy.eq(Entity.ref("Action", "user:read-email")),
});

const UserView = Schema.Struct({
  id: Schema.String,
  email: protectedField(Schema.String, {
    policies: adminReadsEmail,
    action: "user:read-email",
  }),
});

const withPrincipal = <A, E, R>(effect: Effect.Effect<A, E, R>, principal: Entity.EntityRef) =>
  effect.pipe(CurrentPrincipal.provide(principal), Effect.provide(resolverLayer));

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const encodeAs = (principal: Entity.EntityRef, value: typeof UserView.Type) =>
  withPrincipal(Schema.encodeEffect(UserView)(value), principal);

const decodeAs = (principal: Entity.EntityRef, input: typeof UserView.Encoded) =>
  Effect.result(withPrincipal(Schema.decodeEffect(UserView)(input), principal));

// ---------------------------------------------------------------------------
// Viewer projection (encode)
// ---------------------------------------------------------------------------

describe("protectedField – viewer projection on encode", () => {
  it.effect("keeps the field for a privileged principal", () =>
    Effect.gen(function* () {
      expect(yield* encodeAs(alice, { id: "u-1", email: "alice@example.com" })).toEqual({
        id: "u-1",
        email: "alice@example.com",
      });
    }),
  );

  it.effect("drops the key entirely for a non-privileged principal", () =>
    Effect.gen(function* () {
      const encoded = yield* encodeAs(bob, { id: "u-1", email: "alice@example.com" });
      expect(encoded).toEqual({ id: "u-1" });
      // Redaction removes the key rather than yielding `undefined`.
      expect("email" in encoded).toBe(false);
    }),
  );

  it.effect("an absent value is untouched for everyone", () =>
    Effect.gen(function* () {
      expect(yield* encodeAs(alice, { id: "u-1" })).toEqual({ id: "u-1" });
      expect(yield* encodeAs(bob, { id: "u-1" })).toEqual({ id: "u-1" });
    }),
  );
});

// ---------------------------------------------------------------------------
// Write-side guard (decode)
// ---------------------------------------------------------------------------

describe("protectedField – write-side guard on decode", () => {
  it.effect("fails with a schema error when a non-privileged principal supplies the field", () =>
    Effect.gen(function* () {
      const result = yield* decodeAs(bob, { id: "u-1", email: "bob@example.com" });
      expect(result._tag).toBe("Failure");
    }),
  );

  it.effect("the failure names the principal, action and resource", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        withPrincipal(Schema.decodeEffect(UserView)({ id: "u-1", email: "bob@example.com" }), bob),
      );
      const rendered = encodeJson(exit);
      expect(rendered).toContain("Authorization denied");
      expect(rendered).toContain('User::\\"bob\\"');
      expect(rendered).toContain('Action::\\"user:read-email\\"');
    }),
  );

  it.effect("succeeds and passes the value through for a privileged principal", () =>
    Effect.gen(function* () {
      const result = yield* decodeAs(alice, { id: "u-1", email: "alice@example.com" });
      expect(result._tag).toBe("Success");
      expect(Result.getOrUndefined(result)).toEqual({ id: "u-1", email: "alice@example.com" });
    }),
  );

  it("an absent field decodes fine for everyone", async () => {
    await Array.reduce([alice, bob], Promise.resolve(), async (previous, principal) => {
      await previous;
      const result = await Effect.runPromise(decodeAs(principal, { id: "u-1" }));
      expect(result._tag).toBe("Success");
      expect(Result.getOrUndefined(result)).toEqual({ id: "u-1" });
    });
  });
});

// ---------------------------------------------------------------------------
// onDecodeDeny: "redact"
// ---------------------------------------------------------------------------

describe("protectedField – redact-on-decode", () => {
  const Patch = Schema.Struct({
    id: Schema.String,
    banned: protectedField(Schema.Boolean, {
      policies: adminReadsEmail,
      action: "user:read-email",
      onDecodeDeny: "redact",
    }),
  });

  it.effect("ignores a value the principal may not set instead of failing", () =>
    Effect.gen(function* () {
      const decoded = yield* withPrincipal(
        Schema.decodeEffect(Patch)({ id: "u-1", banned: true }),
        bob,
      );
      expect(decoded).toEqual({ id: "u-1" });
      expect("banned" in decoded).toBe(false);
    }),
  );

  it.effect("still passes the value through for a privileged principal", () =>
    Effect.gen(function* () {
      const decoded = yield* withPrincipal(
        Schema.decodeEffect(Patch)({ id: "u-1", banned: true }),
        alice,
      );
      expect(decoded).toEqual({ id: "u-1", banned: true });
    }),
  );
});

// ---------------------------------------------------------------------------
// onEncodeDeny: "fail"
// ---------------------------------------------------------------------------

describe("protectedField – fail-on-encode", () => {
  const Strict = Schema.Struct({
    secret: protectedField(Schema.String, {
      policies: adminReadsEmail,
      action: "user:read-email",
      onEncodeDeny: "fail",
    }),
  });

  it.effect("rejects the encode rather than hiding the field", () =>
    Effect.gen(function* () {
      const denied = yield* Effect.result(
        withPrincipal(Schema.encodeEffect(Strict)({ secret: "s" }), bob),
      );
      expect(denied._tag).toBe("Failure");
      const allowed = yield* withPrincipal(Schema.encodeEffect(Strict)({ secret: "s" }), alice);
      expect(allowed).toEqual({ secret: "s" });
    }),
  );
});

// ---------------------------------------------------------------------------
// Custom policies and defaults
// ---------------------------------------------------------------------------

describe("protectedField – custom policies", () => {
  const seenRequests: Policy.PolicyRequest[] = [];
  const onlySelf = Policy.custom({
    id: "custom:self-only",
    predicate: (request) => {
      seenRequests.push(request);
      return Effect.succeed(Entity.refEquals(request.principal, request.resource));
    },
  });

  // No `resource`: it defaults to the principal's own ref (self-referential).
  const SelfView = Schema.Struct({
    email: protectedField(Schema.String, { policies: onlySelf, action: "user:read-email" }),
  });

  it.effect("a custom policy works in the same position, over the principal's own ref", () =>
    Effect.gen(function* () {
      const encoded = yield* withPrincipal(Schema.encodeEffect(SelfView)({ email: "a@b" }), alice);
      expect(encoded).toEqual({ email: "a@b" });
      // The request the custom predicate saw defaults resource === principal.
      const last = seenRequests.at(-1);
      assert(last !== undefined, "the predicate saw a request");

      expect(last.principal).toEqual(alice);
      expect(last.resource).toEqual(alice);
      expect(last.action).toEqual(Entity.ref("Action", "user:read-email"));
    }),
  );

  it.effect("denies when the custom predicate says no", () =>
    Effect.gen(function* () {
      const OtherView = Schema.Struct({
        email: protectedField(Schema.String, {
          policies: onlySelf,
          action: "user:read-email",
          resource: bob,
        }),
      });
      expect(yield* withPrincipal(Schema.encodeEffect(OtherView)({ email: "a@b" }), alice)).toEqual(
        {},
      );
    }),
  );

  it.effect("mixes declarative and custom policies in one field", () =>
    Effect.gen(function* () {
      const Mixed = Schema.Struct({
        email: protectedField(Schema.String, {
          policies: [adminReadsEmail, Policy.forbid({ id: "kill-switch" })],
          action: "user:read-email",
        }),
      });
      // The forbid overrides the admin permit even for alice.
      expect(yield* withPrincipal(Schema.encodeEffect(Mixed)({ email: "a@b" }), alice)).toEqual({});
    }),
  );
});

describe("protectedField – context and resolver-free operation", () => {
  it.effect("passes `context` through to declarative conditions", () =>
    Effect.gen(function* () {
      const Gated = Schema.Struct({
        email: protectedField(Schema.String, {
          policies: Policy.custom({
            id: "ctx",
            predicate: (request) => Effect.succeed(request.context["mfa"] === true),
          }),
          action: "user:read-email",
          context: { mfa: true },
        }),
      });
      expect(yield* withPrincipal(Schema.encodeEffect(Gated)({ email: "a@b" }), bob)).toEqual({
        email: "a@b",
      });
    }),
  );

  it.effect("works with no EntityResolver in context (empty slice, still fail-closed)", () =>
    Effect.gen(function* () {
      // Without a resolver alice is not `in Role::"admin"`, so the permit cannot match.
      const encoded = yield* Schema.encodeEffect(UserView)({ id: "u-1", email: "a@b" }).pipe(
        CurrentPrincipal.provide(alice),
      );
      expect(encoded).toEqual({ id: "u-1" });
    }),
  );
});

// ---------------------------------------------------------------------------
// Requirements channel
// ---------------------------------------------------------------------------

describe("protectedField – requirements channel", () => {
  it("surfaces CurrentPrincipal in the struct's decoding/encoding services", () => {
    type Assert<A extends true> = A;
    type DecodingIsPrincipal = Assert<
      [typeof UserView.DecodingServices] extends [CurrentPrincipal] ? true : false
    >;
    type PrincipalIsDecoding = Assert<
      [CurrentPrincipal] extends [typeof UserView.DecodingServices] ? true : false
    >;
    type EncodingIsPrincipal = Assert<
      [typeof UserView.EncodingServices] extends [CurrentPrincipal] ? true : false
    >;
    type DecodeEffectServices = Effect.Services<
      ReturnType<ReturnType<typeof Schema.decodeUnknownEffect<typeof UserView>>>
    >;
    type DecodeRequiresPrincipal = Assert<
      [DecodeEffectServices] extends [CurrentPrincipal] ? true : false
    >;
    const _typeChecks: [
      DecodingIsPrincipal,
      PrincipalIsDecoding,
      EncodingIsPrincipal,
      DecodeRequiresPrincipal,
    ] = [true, true, true, true];
    expect(_typeChecks).toEqual([true, true, true, true]);
  });

  it.effect("accepts the principal via Effect.provideService as well", () =>
    Effect.gen(function* () {
      const encoded = yield* Schema.encodeEffect(UserView)({ id: "u-1", email: "a@b" }).pipe(
        Effect.provideService(CurrentPrincipal, alice),
        Effect.provide(resolverLayer),
      );
      expect(encoded).toEqual({ id: "u-1", email: "a@b" });
    }),
  );
});

// ---------------------------------------------------------------------------
// The request Authorizer builds
// ---------------------------------------------------------------------------

describe("protectedField – the credential class", () => {
  // Admins read the email, but never over a machine credential.
  const MachineGuarded = Schema.Struct({
    id: Schema.String,
    email: protectedField(Schema.String, {
      policies: [
        adminReadsEmail,
        Policy.forbid({
          id: "no-machine-email",
          when: Condition.eq(
            Condition.attr("context", "credentialClass"),
            Condition.lit("machine"),
          ),
        }),
      ],
      action: "user:read-email",
    }),
  });

  const encodeWith = (credential: "interactive" | "machine") =>
    withPrincipal(
      Schema.encodeEffect(MachineGuarded)({ id: "1", email: "a@example.com" }).pipe(
        CurrentCredential.provide(credential),
      ),
      alice,
    );

  it.effect("binds a forbid on context.credentialClass, as Authorizer.check does", () =>
    Effect.gen(function* () {
      expect(yield* encodeWith("interactive")).toEqual({
        id: "1",
        email: "a@example.com",
      });
      expect(yield* encodeWith("machine")).toEqual({ id: "1" });
    }),
  );
});
