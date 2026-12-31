/**
 * The ladder's rungs as a Schema: the allowed role set is declared once
 * and drives the type and the runtime check (and, in
 * `@thomasfosterau/effect-auth-drizzle`, the DDL `CHECK`).
 */
import { describe, expect, it } from "vite-plus/test";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Ladder from "./Ladder.ts";
import * as LadderSchema from "./LadderSchema.ts";

const Roles = Ladder.make(["user", "commenter", "editor", "admin"]);

describe("LadderSchema.rung", () => {
  const decode = Schema.decodeUnknownExit(LadderSchema.rung(Roles));

  it("accepts every rung", () => {
    Array.forEach(Roles.rungs, (role) => {
      expect(decode(role)._tag).toBe("Success");
    });
  });

  it("refuses anything off the ladder", () => {
    Array.forEach(["", "ADMIN", "superadmin", null, 3, undefined], (notARung) => {
      expect(decode(notARung)._tag, String(notARung)).toBe("Failure");
    });
  });

  it("types a decoded role as the ladder's rung union", () => {
    const role: Ladder.RungOf<typeof Roles> = Schema.decodeSync(LadderSchema.rung(Roles))("editor");
    expect(Roles.hasAtLeast(Option.some({ role }), "commenter")).toBe(true);
  });
});
