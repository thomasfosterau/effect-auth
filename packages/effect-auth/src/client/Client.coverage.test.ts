/**
 * Endpoint-coverage tests for the surfaces added in M7.
 *
 * Groups whose server modules the in-process fixture can mount (identifiers,
 * username/anonymous sign-in, multi-session, multi-factor, account management,
 * phone OTP, device authorization, organizations) run end to end against the
 * real handler over a cookie jar. The remaining admin-shaped groups (API keys,
 * JWT/JWKS, admin, SSO, OIDC client management) would need a second server
 * fixture each for little more than method/path/body wiring, so they are
 * covered with a recording `fetch` instead.
 */
import * as Auth from "../index.ts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { assert, describe, expect, vi } from "vite-plus/test";
import { it } from "@effect/vitest";
import {
  AuthClientError,
  type AuthResult,
  SecondFactorChallengeError,
  createAuthClient,
} from "./Client.ts";
import {
  FIXTURE_DEVICE_CLIENT,
  makeCookieJarFetch,
  makeServerFixture,
  type ServerFixtureOptions,
} from "./testing/fixture.ts";

const PW = "password-123-strong";
const BASE = "http://client.test";

const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** What `promise` rejected with, asserted to be an instance of `type`. */
const rejectionOf = <E>(
  promise: Promise<unknown>,
  type: abstract new (...args: never) => E,
): Promise<E> =>
  promise.then(
    () => assert.fail("expected the promise to reject"),
    (error) =>
      error instanceof type
        ? error
        : assert.fail(`expected a ${type.name} rejection, got ${String(error)}`),
  );

/**
 * A server plus a `browser()` factory: every call returns a client with its
 * own cookie jar, i.e. a separate device/browser hitting the same server.
 */
const withServer = (options?: ServerFixtureOptions) => {
  const server = makeServerFixture(options);
  const browser = () =>
    createAuthClient({ baseUrl: BASE, fetch: makeCookieJarFetch(server.handler) });
  return { server, browser, client: browser() };
};

/** A `fetch` that records the calls it saw and answers with `body`. */
const recordingFetch = (body: Schema.Json) => {
  const calls: Array<{ method: string; path: string; body: unknown }> = [];
  const fetchImpl: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    calls.push({
      method: request.method,
      path: new URL(request.url).pathname,
      body: request.body === null ? undefined : await request.json(),
    });
    return new Response(toJson(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { calls, fetch: fetchImpl };
};

// -----------------------------------------------------------------------------
// Identifiers
// -----------------------------------------------------------------------------

/** The user a call that issued a session resolved with. */
/**
 * Stamp `userId` as provisioned by `organizationId`, making them a user the
 * organization manages, whom `addMember` takes.
 */
const manage = (
  server: ReturnType<typeof makeServerFixture>,
  userId: string,
  organizationId: string,
) =>
  Option.map(MutableHashMap.get(server.usersById, userId), (user) =>
    MutableHashMap.set(server.usersById, userId, {
      ...user,
      attributes: {
        ...user.attributes,
        ...Auth.ManagedUser.provisionedByAttributes({
          kind: "scim",
          connectionId: "scim-1",
          organizationId,
        }),
      },
    }),
  );

const signedInUser = (result: AuthResult) => {
  assert(result.user !== undefined, "the call issued a session");
  return result.user;
};

describe("identifiers", () => {
  it.effect("lists the user's login handles and deletes one", () =>
    Effect.gen(function* () {
      const { server, client } = withServer();
      const user = signedInUser(
        yield* Effect.promise(() => client.signUp({ email: "ids@client.test", password: PW })),
      );

      expect(
        (yield* Effect.promise(() => client.identifiers.list())).map((item) => item.type),
      ).toEqual(["email"]);

      // A username handle is registered by the app, not over HTTP.
      server.registerUsername(user.id, "ids-user");
      const both = yield* Effect.promise(() => client.identifiers.list());
      expect(
        Array.sort(
          both.map((item) => item.value),
          Order.String,
        ),
      ).toEqual(["ids-user", "ids@client.test"]);

      const username = both.find((item) => item.type === "username");
      assert(username !== undefined, "the username identifier is listed");
      yield* Effect.promise(() => client.identifiers.delete(username.id));
      expect(
        (yield* Effect.promise(() => client.identifiers.list())).map((item) => item.type),
      ).toEqual(["email"]);
    }),
  );

  it.effect("refuses to delete the only identifier on an account", () =>
    Effect.gen(function* () {
      const { client } = withServer();
      yield* Effect.promise(() => client.signUp({ email: "solo@client.test", password: PW }));
      const [only] = yield* Effect.promise(() => client.identifiers.list());
      assert(only !== undefined, "sign-up created an identifier");

      const error = yield* Effect.promise(() =>
        rejectionOf(client.identifiers.delete(only.id), AuthClientError),
      );
      assert.instanceOf(error, AuthClientError);
      expect(error.status).toBe(403);
    }),
  );
});

// -----------------------------------------------------------------------------
// Alternative sign-in surfaces
// -----------------------------------------------------------------------------

describe("username and anonymous sign-in", () => {
  it.effect("signs in with a username + password", () =>
    Effect.gen(function* () {
      const { server, client } = withServer({ features: true });
      const user = signedInUser(
        yield* Effect.promise(() => client.signUp({ email: "name@client.test", password: PW })),
      );
      server.registerUsername(user.id, "cooluser");
      yield* Effect.promise(() => client.signOut());

      const signedIn = yield* Effect.promise(() =>
        client.signInUsername({ username: "cooluser", password: PW }),
      );
      expect(signedInUser(signedIn).id).toBe(user.id);
      expect(Option.getOrUndefined(yield* Effect.promise(() => client.getSession()))?.user.id).toBe(
        user.id,
      );
    }),
  );

  it.effect("signs in anonymously and keeps the guest session", () =>
    Effect.gen(function* () {
      const { client } = withServer({ features: true });

      const guest = yield* Effect.promise(() => client.signInAnonymous());
      expect(signedInUser(guest).attributes["isAnonymous"]).toBe(true);
      expect(Option.getOrUndefined(yield* Effect.promise(() => client.getSession()))?.user.id).toBe(
        signedInUser(guest).id,
      );
    }),
  );
});

describe("phone OTP", () => {
  it.effect("sends an SMS code and signs in with it", () =>
    Effect.gen(function* () {
      const { server, client } = withServer({ features: true });

      expect(
        yield* Effect.promise(() =>
          client.phoneOtp.send({ phoneNumber: "+15550001", purpose: "sign-in" }),
        ),
      ).toEqual({
        status: true,
      });
      expect(server.sentPhoneOtps).toHaveLength(1);

      const [sent] = server.sentPhoneOtps;
      assert(sent !== undefined);
      const signedIn = yield* Effect.promise(() =>
        client.phoneOtp.signIn({
          phoneNumber: "+15550001",
          otp: sent.otp,
        }),
      );
      expect(signedInUser(signedIn).id).toBeTypeOf("string");
      expect(Option.isSome(yield* Effect.promise(() => client.getSession()))).toBe(true);
    }),
  );
});

describe("captcha tokens on the sends", () => {
  it.effect("puts captchaToken in the otp-challenges attributes only when given", () =>
    Effect.gen(function* () {
      const { calls, fetch } = recordingFetch({});
      const client = createAuthClient({ baseUrl: BASE, fetch });
      yield* Effect.promise(() =>
        client.magicLink.send({ email: "a@client.test", captchaToken: "t1" }),
      );
      yield* Effect.promise(() =>
        client.emailOtp.send({ email: "a@client.test", purpose: "sign-in", captchaToken: "t2" }),
      );
      yield* Effect.promise(() =>
        client.phoneOtp.send({
          phoneNumber: "+15550001",
          purpose: "sign-in",
          captchaToken: "t3",
        }),
      );
      yield* Effect.promise(() => client.magicLink.send({ email: "a@client.test" }));
      expect(calls.map((call) => call.body)).toEqual([
        {
          data: {
            type: "otp-challenges",
            attributes: { channel: "magic-link", email: "a@client.test", captchaToken: "t1" },
          },
        },
        {
          data: {
            type: "otp-challenges",
            attributes: {
              channel: "email",
              email: "a@client.test",
              purpose: "sign-in",
              captchaToken: "t2",
            },
          },
        },
        {
          data: {
            type: "otp-challenges",
            attributes: {
              channel: "phone",
              phoneNumber: "+15550001",
              purpose: "sign-in",
              captchaToken: "t3",
            },
          },
        },
        {
          data: {
            type: "otp-challenges",
            attributes: { channel: "magic-link", email: "a@client.test" },
          },
        },
      ]);
      expect(Array.dedupe(calls.map((call) => `${call.method} ${call.path}`))).toEqual([
        "POST /otp-challenges",
      ]);
    }),
  );
});

describe("device authorization", () => {
  it.effect("runs code -> approve -> token across two devices", () =>
    Effect.gen(function* () {
      const { browser } = withServer({ features: true });
      const device = browser();
      const phone = browser();

      const code = yield* Effect.promise(() =>
        device.device.code({ client_id: FIXTURE_DEVICE_CLIENT.id, scope: "read" }),
      );
      expect(code.verification_uri).toBe("https://client.test/device");
      expect(code.verification_uri_complete).toBe(
        `https://client.test/device?user_code=${encodeURIComponent(code.user_code)}`,
      );
      const poll = {
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: code.device_code,
        client_id: FIXTURE_DEVICE_CLIENT.id,
      };

      // Polling before the user decides answers 400 authorization_pending.
      const pending = yield* Effect.promise(() =>
        device.device.token(poll).catch((entry) => entry),
      );
      assert.instanceOf(pending, AuthClientError);
      expect(pending.status).toBe(400);
      expect(pending.message).toBe("authorization_pending");

      yield* Effect.promise(() => phone.signUp({ email: "device@client.test", password: PW }));
      // The verification page shows the client and scopes before the user decides.
      expect(
        yield* Effect.promise(() => phone.device.lookup({ userCode: code.user_code })),
      ).toMatchObject({
        clientId: "fixture-device",
        clientName: "Fixture device",
        scopes: ["read"],
        status: "pending",
      });
      expect(
        (yield* Effect.promise(() => phone.device.approve({ userCode: code.user_code }))).status,
      ).toBe("approved");

      // The token response carries the session token; no cookie is set.
      const authorized = yield* Effect.promise(() => device.device.token(poll));
      expect(authorized).toMatchObject({ token_type: "Bearer", scope: "read" });
      expect(authorized.expires_in).toBeGreaterThan(0);
      expect(Option.isNone(yield* Effect.promise(() => device.getSession()))).toBe(true);
    }),
  );
});

// -----------------------------------------------------------------------------
// Multi-session
// -----------------------------------------------------------------------------

describe("multi-session", () => {
  it.effect("lists both accounts on the device and switches the active one", () =>
    Effect.gen(function* () {
      const { client } = withServer({ multiSession: { maximumSessions: 5 } });

      const first = yield* Effect.promise(() =>
        client.signUp({ email: "a@client.test", password: PW }),
      );
      const second = yield* Effect.promise(() =>
        client.signUp({ email: "b@client.test", password: PW }),
      );
      expect(Option.getOrUndefined(yield* Effect.promise(() => client.getSession()))?.user.id).toBe(
        signedInUser(second).id,
      );

      const list = yield* Effect.promise(() => client.multiSession.list());
      expect(
        Array.sort(
          Array.filter(
            list.map((entry) => entry.user.email),
            Predicate.isString,
          ),
          Order.String,
        ),
      ).toEqual(["a@client.test", "b@client.test"]);

      const firstEntry = list.find((entry) => entry.user.id === signedInUser(first).id);
      assert(firstEntry !== undefined, "the first account is listed");
      expect(
        yield* Effect.promise(() =>
          client.multiSession.setActive({ sessionId: firstEntry.session.id }),
        ),
      ).toEqual({
        status: true,
      });
      expect(Option.getOrUndefined(yield* Effect.promise(() => client.getSession()))?.user.id).toBe(
        signedInUser(first).id,
      );

      yield* Effect.promise(() => client.multiSession.revoke({ sessionId: firstEntry.session.id }));
      expect(
        (yield* Effect.promise(() => client.multiSession.list())).map((entry) => entry.user.id),
      ).toEqual([signedInUser(second).id]);
    }),
  );
});

// -----------------------------------------------------------------------------
// Multi-factor: the challenge-continuation helper
// -----------------------------------------------------------------------------

/** The 30 s TOTP time step the wall clock is in now. */
const currentStep = () => Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000 / 30);
const hotpFor = (secret: string, step: number) =>
  Effect.runPromise(Auth.MultiFactor.generateHotp(secret, step));

/**
 * Enrol `email` in multi-factor and return the enrollment view with the time
 * step its confirmation spent. Confirm with that step's code and redeem with
 * the next step's: both come from one clock reading, sit inside the server's
 * ±1 window whichever side of a 30 s boundary it checks on, and the redemption
 * is a higher counter than the replay guard has seen.
 */
const enrol = async ({ client, server }: ReturnType<typeof withServer>, email: string) => {
  await client.signUp({ email, password: PW });
  // Only an account holding a verified address enrols a second factor.
  MutableHashMap.forEach(server.identifierRecords, (identifier, id) => {
    if (identifier.value === email) {
      MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });
    }
  });
  const enrollment = await client.multiFactor.enable({ password: PW });
  const step = currentStep();
  await client.multiFactor.confirm({ code: await hotpFor(enrollment.secret, step) });
  await client.signOut();
  return { ...enrollment, step };
};

describe("multi-factor challenge continuation", () => {
  it("carries a gated sign-in into verifyTotp", async () => {
    const fixture = withServer({ features: true });
    const { client } = fixture;
    const enrollment = await enrol(fixture, "totp@client.test");

    const gated = await client.signIn({ email: "totp@client.test", password: PW });
    assert(gated.secondFactor !== undefined, "sign-in is gated on the second factor");
    expect(Option.isNone(await client.getSession())).toBe(true); // no session until redeemed

    const challenge = client.multiFactor.continueChallenge(gated);
    expect(challenge.token).toBe(gated.secondFactor.token);
    expect(challenge.isExpired()).toBe(false);

    const verified = await challenge.verifyTotp(
      await hotpFor(enrollment.secret, enrollment.step + 1),
    );
    expect(signedInUser(verified).email).toBe("totp@client.test");
    expect(Option.getOrUndefined(await client.getSession())?.user.email).toBe("totp@client.test");
  });

  it.effect("carries a gated sign-in into verifyBackupCode", () =>
    Effect.gen(function* () {
      const fixture = withServer({ features: true });
      const { client } = fixture;
      const enrollment = yield* Effect.promise(() => enrol(fixture, "backup@client.test"));
      const [backupCode] = enrollment.backupCodes;
      assert(backupCode !== undefined, "enrolment issues backup codes");

      const gated = yield* Effect.promise(() =>
        client.signIn({ email: "backup@client.test", password: PW }),
      );
      const challenge = client.multiFactor.continueChallenge(gated);

      const verified = yield* Effect.promise(() => challenge.verifyBackupCode(backupCode));
      expect(signedInUser(verified).email).toBe("backup@client.test");

      // Backup codes are single-use: a fresh challenge rejects the same code.
      yield* Effect.promise(() => client.signOut());
      const again = yield* Effect.promise(() =>
        client.signIn({ email: "backup@client.test", password: PW }),
      );
      const replay = yield* Effect.promise(() =>
        rejectionOf(
          client.multiFactor.continueChallenge(again).verifyBackupCode(backupCode),
          AuthClientError,
        ),
      );
      assert.instanceOf(replay, AuthClientError);
      expect(replay.status).toBe(401);
    }),
  );

  it.effect("throws a typed error when the result carries no challenge", () =>
    Effect.gen(function* () {
      const { client } = withServer({ features: true });
      const plain = yield* Effect.promise(() =>
        client.signUp({ email: "nochallenge@client.test", password: PW }),
      );

      expect(() => client.multiFactor.continueChallenge(plain)).toThrow(SecondFactorChallengeError);
      expect(() => client.multiFactor.continueChallenge(plain)).toThrow(
        expect.objectContaining({ reason: "missing" }),
      );
    }),
  );

  it.effect("rejects an expired challenge without issuing a request", () =>
    Effect.gen(function* () {
      const { calls, fetch } = recordingFetch({});
      const client = createAuthClient({ baseUrl: BASE, fetch });

      const challenge = client.multiFactor.challenge({
        token: "stale-token",
        expiresAt: DateTime.toEpochMillis(yield* DateTime.now) - 1_000,
      });
      expect(challenge.isExpired()).toBe(true);

      const error = yield* Effect.promise(() =>
        rejectionOf(challenge.verifyTotp("123456"), SecondFactorChallengeError),
      );
      assert.instanceOf(error, SecondFactorChallengeError);
      expect(error.reason).toBe("expired");
      expect(calls).toHaveLength(0);
    }),
  );
});

// -----------------------------------------------------------------------------
// Account management
// -----------------------------------------------------------------------------

describe("change email and delete user", () => {
  it.effect("requests and confirms an email change", () =>
    Effect.gen(function* () {
      const { server, client } = withServer({ features: true });
      yield* Effect.promise(() => client.signUp({ email: "old@client.test", password: PW }));

      expect(
        yield* Effect.promise(() =>
          client.changeEmail.request({ newEmail: "new@client.test", currentPassword: PW }),
        ),
      ).toEqual({
        status: true,
      });
      // The confirmation goes out off the response path.
      yield* Effect.promise(() => vi.waitFor(() => expect(server.sentChangeEmail).toHaveLength(1)));
      expect(server.sentEmailChangeNotices).toEqual([
        { oldEmail: "old@client.test", newEmail: "new@client.test" },
      ]);

      const [sent] = server.sentChangeEmail;
      assert(sent !== undefined);
      yield* Effect.promise(() => client.changeEmail.confirm({ token: sent.token }));

      // Confirming revokes the old session; the new address is now the handle.
      const signedIn = yield* Effect.promise(() =>
        client.signIn({ email: "new@client.test", password: PW }),
      );
      expect(signedInUser(signedIn).email).toBe("new@client.test");
    }),
  );

  it.effect("requests and confirms account deletion", () =>
    Effect.gen(function* () {
      const { server, client } = withServer({ features: true });
      yield* Effect.promise(() => client.signUp({ email: "gone@client.test", password: PW }));

      expect(yield* Effect.promise(() => client.deleteUser.request())).toEqual({ status: true });
      expect(server.sentDeleteTokens).toHaveLength(1);

      const [token] = server.sentDeleteTokens;
      assert(token !== undefined);
      yield* Effect.promise(() => client.deleteUser.confirm({ token }));
      expect(Option.isNone(yield* Effect.promise(() => client.getSession()))).toBe(true);
    }),
  );
});

// -----------------------------------------------------------------------------
// Organizations
// -----------------------------------------------------------------------------

describe("organizations", () => {
  it.effect("runs an organization lifecycle: create, members, invitations, delete", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();
      const invitee = browser();

      yield* Effect.promise(() => owner.signUp({ email: "owner@client.test", password: PW }));
      const guest = yield* Effect.promise(() =>
        invitee.signUp({ email: "invitee@client.test", password: PW }),
      );

      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Acme", slug: "acme" }),
      );
      expect(org.slug).toBe("acme");
      expect(
        (yield* Effect.promise(() => owner.organization.list())).map((options) => options.id),
      ).toEqual([org.id]);

      const full = yield* Effect.promise(() => owner.organization.get(org.id));
      expect(full.members.map((match) => match.role)).toEqual(["owner"]);

      expect(
        (yield* Effect.promise(() => owner.organization.update(org.id, { name: "Acme Inc" }))).name,
      ).toBe("Acme Inc");

      // Invitation round trip: invite -> list -> accept.
      const invitation = yield* Effect.promise(() =>
        owner.organization.invite(org.id, {
          email: "invitee@client.test",
          role: "member",
        }),
      );
      expect(invitation.status).toBe("pending");
      expect(
        (yield* Effect.promise(() => owner.organization.listInvitations(org.id))).map(
          (item) => item.id,
        ),
      ).toEqual([invitation.id]);

      const [sent] = server.sentInvitations;
      assert(sent !== undefined, "the invitation was emailed");
      expect(sent).toMatchObject({ invitationId: invitation.id, email: "invitee@client.test" });
      const member = yield* Effect.promise(() =>
        invitee.organization.acceptInvitation(invitation.id, sent.token),
      );
      expect(member).toMatchObject({
        organizationId: org.id,
        userId: signedInUser(guest).id,
        role: "member",
      });

      // Direct role management, then removal.
      // Memberships are addressed by their own id.
      const promoted = yield* Effect.promise(() =>
        owner.organization.updateMemberRole(member.id, { role: "admin" }),
      );
      expect(promoted.role).toBe("admin");
      yield* Effect.promise(() => owner.organization.removeMember(member.id));
      expect((yield* Effect.promise(() => owner.organization.get(org.id))).members).toHaveLength(1);

      // A second invitation, cancelled instead of accepted.
      const cancelled = yield* Effect.promise(() =>
        owner.organization.invite(org.id, {
          email: "someone@client.test",
          role: "member",
        }),
      );
      expect(
        (yield* Effect.promise(() => owner.organization.cancelInvitation(cancelled.id))).status,
      ).toBe("canceled");

      expect(
        yield* Effect.promise(() => owner.organization.setActive({ organizationId: org.id })),
      ).toEqual({
        status: true,
      });
      yield* Effect.promise(() => owner.organization.delete(org.id));
      expect(yield* Effect.promise(() => owner.organization.list())).toEqual([]);
    }),
  );

  it.effect("manages teams and per-organization roles", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();
      const teammate = browser();

      yield* Effect.promise(() => owner.signUp({ email: "lead@client.test", password: PW }));
      const mate = yield* Effect.promise(() =>
        teammate.signUp({ email: "mate@client.test", password: PW }),
      );

      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Globex", slug: "globex" }),
      );
      manage(server, signedInUser(mate).id, org.id);
      const membership = yield* Effect.promise(() =>
        owner.organization.addMember(org.id, {
          userId: signedInUser(mate).id,
          role: "member",
        }),
      );

      const team = yield* Effect.promise(() =>
        owner.organization.createTeam(org.id, { name: "Engineering" }),
      );
      expect(team.organizationId).toBe(org.id);
      expect(
        (yield* Effect.promise(() => teammate.organization.listTeams(org.id))).map(
          (target) => target.id,
        ),
      ).toEqual([team.id]);

      const teamMember = yield* Effect.promise(() =>
        owner.organization.addTeamMember(team.id, {
          userId: signedInUser(mate).id,
        }),
      );
      expect(teamMember).toMatchObject({ teamId: team.id, userId: signedInUser(mate).id });
      expect(
        (yield* Effect.promise(() => owner.organization.listTeamMembers(team.id))).map(
          (match) => match.id,
        ),
      ).toEqual([teamMember.id]);
      expect(
        (yield* Effect.promise(() => owner.organization.listTeamsForMember(membership.id))).map(
          (target) => target.id,
        ),
      ).toEqual([team.id]);

      expect(
        (yield* Effect.promise(() => owner.organization.updateTeam(team.id, { name: "Platform" })))
          .name,
      ).toBe("Platform");

      // Dynamic access control: give `member` the team:create permission.
      const role = yield* Effect.promise(() =>
        owner.organization.createRole(org.id, {
          role: "member",
          permissions: [],
        }),
      );
      expect(role).toMatchObject({ organizationId: org.id, role: "member", permissions: [] });
      // A second definition of the same role is refused: it is changed in place.
      const duplicate = yield* Effect.promise(() =>
        rejectionOf(
          owner.organization.createRole(org.id, { role: "member", permissions: ["*:*"] }),
          AuthClientError,
        ),
      );
      assert.instanceOf(duplicate, AuthClientError);
      expect(duplicate.status).toBe(409);
      const granted = yield* Effect.promise(() =>
        owner.organization.updateRole(role.id, {
          permissions: ["team:create"],
        }),
      );
      expect(granted).toMatchObject({ id: role.id, permissions: ["team:create"] });
      expect(
        (yield* Effect.promise(() => teammate.organization.listRoles(org.id))).map(
          (result) => result.role,
        ),
      ).toEqual(["member"]);

      const memberTeam = yield* Effect.promise(() =>
        teammate.organization.createTeam(org.id, { name: "Design" }),
      );
      expect(memberTeam.name).toBe("Design");

      // Dropping the definition removes the granted permission again.
      yield* Effect.promise(() => owner.organization.deleteRole(role.id));
      const denied = yield* Effect.promise(() =>
        rejectionOf(teammate.organization.createTeam(org.id, { name: "Growth" }), AuthClientError),
      );
      assert.instanceOf(denied, AuthClientError);
      expect(denied.status).toBe(403);

      yield* Effect.promise(() => owner.organization.removeTeamMember(teamMember.id));
      expect(yield* Effect.promise(() => owner.organization.listTeamMembers(team.id))).toEqual([]);
      yield* Effect.promise(() => owner.organization.deleteTeam(team.id));
      expect(
        (yield* Effect.promise(() => owner.organization.listTeams(org.id))).map(
          (target) => target.name,
        ),
      ).toEqual(["Design"]);
    }),
  );

  it.effect("deactivates and reactivates a member, restoring their role", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();
      const staff = browser();

      yield* Effect.promise(() => owner.signUp({ email: "boss@client.test", password: PW }));
      const employee = yield* Effect.promise(() =>
        staff.signUp({ email: "staff@client.test", password: PW }),
      );

      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Initech", slug: "initech" }),
      );
      manage(server, signedInUser(employee).id, org.id);
      const membership = yield* Effect.promise(() =>
        owner.organization.addMember(org.id, {
          userId: signedInUser(employee).id,
          role: "admin",
        }),
      );

      const deactivated = yield* Effect.promise(() =>
        owner.organization.deactivateMember(membership.id),
      );
      expect(deactivated).toMatchObject({
        status: "inactive",
        role: "member",
        previousRole: "admin",
      });

      // Inactive members are non-members for authorization...
      const denied = yield* Effect.promise(() =>
        rejectionOf(staff.organization.createTeam(org.id, { name: "Nope" }), AuthClientError),
      );
      assert.instanceOf(denied, AuthClientError);
      expect(denied.status).toBe(403);
      // ...but the row is still on the organization.
      expect((yield* Effect.promise(() => owner.organization.get(org.id))).members).toHaveLength(2);
      // The session survives: deactivation is organization-scoped.
      expect(Option.getOrUndefined(yield* Effect.promise(() => staff.getSession()))?.user.id).toBe(
        signedInUser(employee).id,
      );

      const reactivated = yield* Effect.promise(() =>
        owner.organization.reactivateMember(membership.id),
      );
      expect(reactivated).toMatchObject({ status: "active", role: "admin" });
      expect(
        (yield* Effect.promise(() => staff.organization.createTeam(org.id, { name: "Platform" })))
          .name,
      ).toBe("Platform");

      // The last active owner cannot be deactivated.
      const ownerMembership = (yield* Effect.promise(() =>
        owner.organization.get(org.id),
      )).members.find((member) => member.role === "owner");
      assert(ownerMembership !== undefined, "the owner is a member");
      const lastOwner = yield* Effect.promise(() =>
        rejectionOf(
          owner.organization.deactivateMember(ownerMembership.id),

          AuthClientError,
        ),
      );
      assert.instanceOf(lastOwner, AuthClientError);
      expect(lastOwner.status).toBe(403);
    }),
  );

  it.effect(
    "accepts an invitation only with its emailed token, as a first proof of the address",
    () =>
      Effect.gen(function* () {
        const { server, browser } = withServer({ organization: true });
        const owner = browser();
        const invitee = browser();
        const otherDevice = browser();

        yield* Effect.promise(() => owner.signUp({ email: "lead@client.test", password: PW }));
        const org = yield* Effect.promise(() =>
          owner.organization.create({ name: "Pied Piper", slug: "pied-piper" }),
        );
        const invitation = yield* Effect.promise(() =>
          owner.organization.invite(org.id, {
            email: "squatted@client.test",
            role: "admin",
          }),
        );
        const [sent] = server.sentInvitations;
        assert(sent !== undefined, "the invitation was emailed");
        // The wire never carries the token back.
        expect(
          toJson(yield* Effect.promise(() => owner.organization.listInvitations(org.id))),
        ).not.toContain(sent.token);

        // Signed up with the invited address, unverified, on two devices.
        const account = yield* Effect.promise(() =>
          invitee.signUp({ email: "squatted@client.test", password: PW }),
        );
        yield* Effect.promise(() =>
          otherDevice.signIn({ email: "squatted@client.test", password: PW }),
        );

        // The id alone (an empty token), or a wrong token, accepts nothing.
        const noToken = yield* Effect.promise(() =>
          rejectionOf(invitee.organization.acceptInvitation(invitation.id, ""), AuthClientError),
        );
        expect(noToken.status).toBe(400);
        const wrong = yield* Effect.promise(() =>
          rejectionOf(
            invitee.organization.acceptInvitation(invitation.id, "not-the-token"),
            AuthClientError,
          ),
        );
        expect(wrong.status).toBe(400);
        expect((yield* Effect.promise(() => owner.organization.get(org.id))).members).toHaveLength(
          1,
        );

        const member = yield* Effect.promise(() =>
          invitee.organization.acceptInvitation(invitation.id, sent.token),
        );
        expect(member).toMatchObject({ userId: signedInUser(account).id, role: "admin" });

        // The token was the address's first proof: the identifier is verified,
        // the unproven password is gone, and only the accepting session survives.
        const email = Array.findFirst(
          Array.fromIterable(server.identifierRecords),
          ([, identifier]) => identifier.value === "squatted@client.test",
        );
        assert(Option.isSome(email), "the invitee has an email identifier");
        expect(email.value[1].verified).toBe(true);
        expect(
          Option.getOrUndefined(yield* Effect.promise(() => invitee.getSession()))?.user.id,
        ).toBe(signedInUser(account).id);
        expect(Option.isNone(yield* Effect.promise(() => otherDevice.getSession()))).toBe(true);
        const signIn = yield* Effect.promise(() =>
          rejectionOf(
            browser().signIn({ email: "squatted@client.test", password: PW }),
            AuthClientError,
          ),
        );
        expect(signIn.status).toBe(401);
      }),
  );

  it.effect(
    "accepts and rejects an invitation by id from a verified address, without the token",
    () =>
      Effect.gen(function* () {
        const { server, browser } = withServer({ organization: true });
        const owner = browser();
        const invitee = browser();

        yield* Effect.promise(() => owner.signUp({ email: "boss@client.test", password: PW }));
        const org = yield* Effect.promise(() =>
          owner.organization.create({ name: "Hooli", slug: "hooli" }),
        );
        const account = yield* Effect.promise(() =>
          invitee.signUp({ email: "dash@client.test", password: PW }),
        );
        const first = yield* Effect.promise(() =>
          owner.organization.invite(org.id, {
            email: "dash@client.test",
            role: "member",
          }),
        );

        // Unverified, the id alone accepts nothing.
        const unverified = yield* Effect.promise(() =>
          rejectionOf(invitee.organization.acceptInvitation(first.id), AuthClientError),
        );
        expect(unverified.status).toBe(400);

        // Once the address is verified, it is the proof.
        const email = Array.findFirst(
          Array.fromIterable(server.identifierRecords),
          ([, identifier]) => identifier.value === "dash@client.test",
        );
        assert(Option.isSome(email), "the invitee has an email identifier");
        const [id, identifier] = email.value;
        MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });

        const member = yield* Effect.promise(() => invitee.organization.acceptInvitation(first.id));
        expect(member).toMatchObject({ userId: signedInUser(account).id, role: "member" });

        const second = yield* Effect.promise(() =>
          owner.organization.invite(org.id, {
            email: "dash@client.test",
            role: "member",
          }),
        );
        expect(
          (yield* Effect.promise(() => invitee.organization.rejectInvitation(second.id))).status,
        ).toBe("rejected");
      }),
  );

  it.effect("lists the signed-in user's own pending invitations, decoded as views", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();
      const invitee = browser();
      const signedOut = browser();

      const boss = yield* Effect.promise(() =>
        owner.signUp({ email: "boss@client.test", password: PW }),
      );
      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Hooli", slug: "hooli" }),
      );
      yield* Effect.promise(() => invitee.signUp({ email: "dash@client.test", password: PW }));
      const invitation = yield* Effect.promise(() =>
        owner.organization.invite(org.id, {
          email: "dash@client.test",
          role: "member",
        }),
      );
      yield* Effect.promise(() =>
        owner.organization.invite(org.id, { email: "someone@client.test", role: "member" }),
      );

      // Unverified, the address lists nothing: its invitation needs the emailed link.
      expect(yield* Effect.promise(() => invitee.organization.listMyInvitations())).toEqual([]);

      const email = Array.findFirst(
        Array.fromIterable(server.identifierRecords),
        ([, identifier]) => identifier.value === "dash@client.test",
      );
      assert(Option.isSome(email), "the invitee has an email identifier");
      const [id, identifier] = email.value;
      MutableHashMap.set(server.identifierRecords, id, { ...identifier, verified: true });

      const mine = yield* Effect.promise(() => invitee.organization.listMyInvitations());
      expect(mine).toEqual([
        {
          id: invitation.id,
          organizationId: org.id,
          inviterId: signedInUser(boss).id,
          email: "dash@client.test",
          role: "member",
          status: "pending",
          expiresAt: invitation.expiresAt,
          createdAt: invitation.createdAt,
        },
      ]);
      const [sent] = server.sentInvitations;
      assert(sent !== undefined, "the invitation was emailed");
      expect(toJson(mine)).not.toContain(sent.token);
      expect(toJson(mine)).not.toContain("tokenHash");

      // Answered, it leaves the list; the owner was invited to nothing.
      yield* Effect.promise(() => invitee.organization.acceptInvitation(invitation.id));
      expect(yield* Effect.promise(() => invitee.organization.listMyInvitations())).toEqual([]);
      expect(yield* Effect.promise(() => owner.organization.listMyInvitations())).toEqual([]);
      const refused = yield* Effect.promise(() =>
        rejectionOf(signedOut.organization.listMyInvitations(), AuthClientError),
      );
      expect(refused.status).toBe(401);
    }),
  );

  it.effect("refuses an admin granting the owner role, to themselves included", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();
      const admin = browser();

      yield* Effect.promise(() => owner.signUp({ email: "founder@client.test", password: PW }));
      const adminUser = yield* Effect.promise(() =>
        admin.signUp({ email: "admin@client.test", password: PW }),
      );
      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Hooli", slug: "hooli" }),
      );
      manage(server, signedInUser(adminUser).id, org.id);
      const membership = yield* Effect.promise(() =>
        owner.organization.addMember(org.id, {
          userId: signedInUser(adminUser).id,
          role: "admin",
        }),
      );

      const promoteSelf = yield* Effect.promise(() =>
        rejectionOf(
          admin.organization.updateMemberRole(membership.id, { role: "owner" }),
          AuthClientError,
        ),
      );
      expect(promoteSelf.status).toBe(403);
      const inviteOwner = yield* Effect.promise(() =>
        rejectionOf(
          admin.organization.invite(org.id, { email: "second@client.test", role: "owner" }),
          AuthClientError,
        ),
      );
      expect(inviteOwner.status).toBe(403);
      const undefinedRole = yield* Effect.promise(() =>
        rejectionOf(
          owner.organization.updateMemberRole(membership.id, { role: "superadmin" }),
          AuthClientError,
        ),
      );
      expect(undefinedRole.status).toBe(403);

      const roles = (yield* Effect.promise(() => owner.organization.get(org.id))).members.map(
        (member) => member.role,
      );
      expect(roles.toSorted()).toEqual(["admin", "owner"]);
    }),
  );

  it.effect("sets a default role that addMember and the org view both use", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();
      const newcomer = browser();

      yield* Effect.promise(() => owner.signUp({ email: "founder@client.test", password: PW }));
      const hire = yield* Effect.promise(() =>
        newcomer.signUp({ email: "hire@client.test", password: PW }),
      );

      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Hooli", slug: "hooli" }),
      );
      expect(org.defaultRole).toBe("member");
      expect(org.jitProvisioning).toBe(false);

      yield* Effect.promise(() =>
        owner.organization.createRole(org.id, {
          role: "contributor",
          permissions: ["team:create"],
        }),
      );
      const updated = yield* Effect.promise(() =>
        owner.organization.setDefaultRole(org.id, { role: "contributor" }),
      );
      expect(updated.defaultRole).toBe("contributor");

      manage(server, signedInUser(hire).id, org.id);
      const member = yield* Effect.promise(() =>
        owner.organization.addMember(org.id, { userId: signedInUser(hire).id }),
      );
      expect(member.role).toBe("contributor");
      expect(member.status).toBe("active");

      // A role no map defines is refused.
      const unknown = yield* Effect.promise(() =>
        rejectionOf(
          owner.organization.setDefaultRole(org.id, { role: "auditor" }),
          AuthClientError,
        ),
      );
      assert.instanceOf(unknown, AuthClientError);
      expect(unknown.status).toBe(403);
    }),
  );

  it.effect("resends a pending invitation on the same id", () =>
    Effect.gen(function* () {
      const { browser } = withServer({ organization: true });
      const owner = browser();

      yield* Effect.promise(() => owner.signUp({ email: "host@client.test", password: PW }));
      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Umbrella", slug: "umbrella" }),
      );

      const invitation = yield* Effect.promise(() =>
        owner.organization.invite(org.id, {
          email: "guest@client.test",
          role: "member",
        }),
      );
      const resent = yield* Effect.promise(() =>
        owner.organization.resendInvitation(invitation.id),
      );
      expect(resent.id).toBe(invitation.id);
      expect(resent.status).toBe("pending");
      expect(resent.expiresAt).toBeGreaterThanOrEqual(invitation.expiresAt);
      expect(yield* Effect.promise(() => owner.organization.listInvitations(org.id))).toHaveLength(
        1,
      );

      yield* Effect.promise(() => owner.organization.cancelInvitation(invitation.id));
      const canceled = yield* Effect.promise(() =>
        rejectionOf(owner.organization.resendInvitation(invitation.id), AuthClientError),
      );
      assert.instanceOf(canceled, AuthClientError);
      expect(canceled.status).toBe(403);
    }),
  );

  it.effect("claims a domain, verifies it over DNS, and keeps one verified claim across orgs", () =>
    Effect.gen(function* () {
      const { server, browser } = withServer({ organization: true });
      const owner = browser();

      yield* Effect.promise(() => owner.signUp({ email: "admin@client.test", password: PW }));
      const org = yield* Effect.promise(() =>
        owner.organization.create({ name: "Acme", slug: "acme" }),
      );

      const claim = yield* Effect.promise(() =>
        owner.organization.addDomain(org.id, { domain: "Acme.test" }),
      );
      expect(claim).toMatchObject({
        domain: "acme.test",
        verificationState: "pending",
        verificationStrategy: "dns",
      });
      expect(claim.verificationToken).toBeTypeOf("string");
      expect(
        (yield* Effect.promise(() => owner.organization.listDomains(org.id))).map(
          (data) => data.domain,
        ),
      ).toEqual(["acme.test"]);

      // The TXT record is not published yet.
      expect(
        (yield* Effect.promise(() => owner.organization.verifyDomain(claim.id))).verificationState,
      ).toBe("failed");

      MutableHashSet.add(server.publishedDnsDomains, "acme.test");
      const verified = yield* Effect.promise(() => owner.organization.verifyDomain(claim.id));
      expect(verified.verificationState).toBe("verified");
      expect(verified.verifiedAt).toBeTypeOf("number");

      // A second organization may claim the domain (nothing reveals the first
      // claim), but cannot verify it while the first holds it verified.
      const rival = browser();
      yield* Effect.promise(() => rival.signUp({ email: "rival@client.test", password: PW }));
      const other = yield* Effect.promise(() =>
        rival.organization.create({ name: "Globex", slug: "globex" }),
      );
      const rivalClaim = yield* Effect.promise(() =>
        rival.organization.addDomain(other.id, { domain: "acme.test" }),
      );
      expect(rivalClaim.verificationState).toBe("pending");
      const conflict = yield* Effect.promise(() =>
        rejectionOf(rival.organization.verifyDomain(rivalClaim.id), AuthClientError),
      );
      assert.instanceOf(conflict, AuthClientError);
      expect(conflict.status).toBe(403);

      // Releasing the verified claim lets the next proof verify.
      yield* Effect.promise(() => owner.organization.removeDomain(claim.id));
      expect(yield* Effect.promise(() => owner.organization.listDomains(org.id))).toEqual([]);
      expect(
        (yield* Effect.promise(() => rival.organization.verifyDomain(rivalClaim.id)))
          .verificationState,
      ).toBe("verified");
    }),
  );

  it.effect("answers 404 when the organization module is absent", () =>
    Effect.gen(function* () {
      const { client } = withServer();
      yield* Effect.promise(() => client.signUp({ email: "noorg@client.test", password: PW }));

      const error = yield* Effect.promise(() =>
        rejectionOf(client.organization.list(), AuthClientError),
      );
      assert.instanceOf(error, AuthClientError);
      expect(error.status).toBe(404);
    }),
  );
});

// -----------------------------------------------------------------------------
// Wiring-only groups (recording fetch)
// -----------------------------------------------------------------------------

/**
 * A `fetch` that records the calls it saw and answers each with the JSON:API
 * document `answers` holds for its `"METHOD /path"`, or `204` when none.
 */
const routedFetch = (answers: Readonly<Record<string, Schema.Json>>) => {
  const calls: Array<{ method: string; path: string; search: string; body: unknown }> = [];
  const fetchImpl: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    calls.push({
      method: request.method,
      path: url.pathname,
      search: decodeURIComponent(url.search),
      body: request.body === null ? undefined : await request.json(),
    });
    const answer = answers[`${request.method} ${url.pathname}`];
    return answer === undefined
      ? new Response(null, { status: 204 })
      : new Response(toJson(answer), {
          status: 200,
          headers: { "content-type": "application/vnd.api+json" },
        });
  };
  return { calls, fetch: fetchImpl };
};

/** A `users` resource object as the server answers it. */
const userResource = (id: string, email: string) => ({
  type: "users",
  id,
  attributes: { email, createdAt: 1, updatedAt: 1, attributes: {} },
});

/** A to-one relationship naming `type` `id`, as a document carries it. */
const linkTo = (type: string, id: string) => ({ data: { type, id } });

const resource = (status: string) => ({
  data: {
    type: "device-authorizations",
    id: "digest",
    attributes: {
      clientId: "cli",
      clientName: "CLI",
      scopes: ["read"],
      status,
      expiresAt: 1,
    },
  },
});

describe("api keys, JWT, admin, SSO and OIDC wiring", () => {
  const apiKey = {
    type: "api-keys",
    id: "k 1",
    attributes: {
      name: "CI",
      start: "sk_l",
      enabled: false,
      metadata: {},
      createdAt: 1,
      updatedAt: 2,
    },
    relationships: { user: linkTo("users", "u1") },
  };

  it.effect("maps API-key calls onto /api-keys, the plaintext from the create's meta", () =>
    Effect.gen(function* () {
      const { calls, fetch } = routedFetch({
        "POST /api-keys": { data: apiKey, meta: { key: "sk_live" } },
        "GET /api-keys": { data: [apiKey] },
        "PATCH /api-keys/k%201": { data: apiKey },
      });
      const client = createAuthClient({ baseUrl: BASE, fetch });
      const view = {
        id: "k 1",
        userId: "u1",
        name: "CI",
        start: "sk_l",
        enabled: false,
        metadata: {},
        createdAt: 1,
        updatedAt: 2,
      };

      expect(yield* Effect.promise(() => client.apiKeys.create({ name: "CI" }))).toEqual({
        key: "sk_live",
        apiKey: view,
      });
      expect(yield* Effect.promise(() => client.apiKeys.list())).toEqual([view]);
      expect(yield* Effect.promise(() => client.apiKeys.update("k 1", { enabled: false }))).toEqual(
        view,
      );
      yield* Effect.promise(() => client.apiKeys.delete("k 1"));

      expect(calls.map(({ method, path, body }) => ({ method, path, body }))).toEqual([
        {
          method: "POST",
          path: "/api-keys",
          body: { data: { type: "api-keys", attributes: { name: "CI" } } },
        },
        { method: "GET", path: "/api-keys", body: undefined },
        {
          method: "PATCH",
          path: "/api-keys/k%201",
          body: { data: { type: "api-keys", id: "k 1", attributes: { enabled: false } } },
        },
        { method: "DELETE", path: "/api-keys/k%201", body: undefined },
      ]);
    }),
  );

  it.effect("maps JWT calls onto POST /tokens and /jwks", () =>
    Effect.gen(function* () {
      const { calls, fetch } = routedFetch({
        "POST /tokens": {
          data: { type: "tokens", id: "digest", attributes: { token: "a.b.c", expiresAt: 5 } },
        },
        "GET /jwks": { keys: [] },
      });
      const client = createAuthClient({ baseUrl: BASE, fetch });

      expect(yield* Effect.promise(() => client.jwtToken())).toEqual({
        token: "a.b.c",
        expiresAt: 5,
      });
      yield* Effect.promise(() => client.jwks());

      expect(calls.map((call) => `${call.method} ${call.path}`)).toEqual([
        "POST /tokens",
        "GET /jwks",
      ]);
    }),
  );

  it.effect("maps admin calls onto /admin/users, /user-bans and /impersonations", () =>
    Effect.gen(function* () {
      const user = userResource("u1", "u1@client.test");
      const { calls, fetch } = routedFetch({
        "GET /admin/users": { data: [user], meta: { total: 7 } },
        "PATCH /admin/users/u1": { data: user },
        "POST /user-bans": {
          data: {
            type: "user-bans",
            id: "u1",
            attributes: { reason: "spam" },
            relationships: { user: linkTo("users", "u1") },
          },
          included: [user],
        },
        "POST /impersonations": {
          data: {
            type: "impersonations",
            id: "hash",
            attributes: { expiresAt: 2, createdAt: 1 },
            relationships: { user: linkTo("users", "u1"), impersonator: linkTo("users", "a1") },
          },
          included: [user],
        },
      });
      const client = createAuthClient({ baseUrl: BASE, fetch });
      const view = {
        id: "u1",
        email: "u1@client.test",
        createdAt: 1,
        updatedAt: 1,
        attributes: {},
      };

      expect(yield* Effect.promise(() => client.admin.listUsers({}))).toEqual({
        users: [view],
        total: 7,
      });
      yield* Effect.promise(() =>
        client.admin.listUsers({ limit: 10, offset: 20, searchEmail: "u1" }),
      );
      expect(
        yield* Effect.promise(() => client.admin.setRole({ userId: "u1", role: "admin" })),
      ).toEqual(view);
      expect(
        yield* Effect.promise(() => client.admin.banUser({ userId: "u1", reason: "spam" })),
      ).toEqual(view);
      yield* Effect.promise(() => client.admin.unbanUser({ userId: "u1" }));
      expect(yield* Effect.promise(() => client.admin.revokeSessions({ userId: "u1" }))).toEqual({
        status: true,
      });
      yield* Effect.promise(() => client.admin.removeUser({ userId: "u1" }));
      expect(yield* Effect.promise(() => client.admin.impersonate({ userId: "u1" }))).toEqual({
        user: view,
        needsEmailVerification: false,
      });
      expect(yield* Effect.promise(() => client.admin.stopImpersonating())).toEqual({
        status: true,
      });

      expect(calls.map((call) => `${call.method} ${call.path}${call.search}`)).toEqual([
        "GET /admin/users",
        "GET /admin/users?filter[email]=u1&page[offset]=20&page[limit]=10",
        "PATCH /admin/users/u1",
        "POST /user-bans",
        "DELETE /user-bans/u1",
        "DELETE /admin/users/u1/sessions",
        "DELETE /admin/users/u1",
        "POST /impersonations",
        "DELETE /impersonations/current",
      ]);
      expect(calls[3]?.body).toEqual({
        data: {
          type: "user-bans",
          attributes: { reason: "spam" },
          relationships: { user: linkTo("users", "u1") },
        },
      });
    }),
  );

  it.effect("rejects an answer that does not include the user it names", () =>
    Effect.gen(function* () {
      const { fetch } = routedFetch({
        "POST /user-bans": { data: { type: "user-bans", id: "u1", attributes: {} } },
      });
      const client = createAuthClient({ baseUrl: BASE, fetch });
      const error = yield* Effect.promise(() =>
        rejectionOf(client.admin.banUser({ userId: "u1" }), AuthClientError),
      );
      expect(error.message).toMatch(/user-bans document did not include its user/);
    }),
  );

  it.effect("maps SSO and OIDC client management onto their endpoints", () =>
    Effect.gen(function* () {
      const client1 = {
        type: "oauth-clients",
        id: "c1",
        attributes: {
          name: "App",
          redirectUris: ["https://app.test/cb"],
          clientType: "web",
          skipConsent: false,
          disabled: false,
          metadata: {},
          createdAt: 1,
          updatedAt: 1,
        },
      };
      const clientView = {
        clientId: "c1",
        name: "App",
        redirectUris: ["https://app.test/cb"],
        type: "web",
        skipConsent: false,
        disabled: false,
        metadata: {},
        createdAt: 1,
        updatedAt: 1,
      };
      const { calls, fetch } = routedFetch({
        "POST /sso-providers": {
          data: {
            type: "sso-providers",
            id: "p1",
            attributes: { protocol: "saml", domain: "corp.test", createdAt: 1 },
            relationships: { organization: linkTo("organizations", "o1") },
          },
        },
        "PATCH /sso-providers/p1": {
          data: {
            type: "sso-providers",
            id: "p1",
            attributes: { protocol: "saml", domain: "corp.test", createdAt: 2 },
          },
        },
        "POST /sso-authorizations": {
          data: {
            type: "sso-authorizations",
            id: "xyz",
            attributes: { url: "https://idp.test/authorize" },
          },
        },
        "POST /oauth-clients": { data: client1, meta: { clientSecret: "s3cret" } },
        "GET /oauth-clients": { data: [client1] },
        "PATCH /oauth-clients/c1": { data: client1 },
      });
      const client = createAuthClient({ baseUrl: BASE, fetch });

      const registered = yield* Effect.promise(() =>
        client.sso.register({
          protocol: "saml",
          domain: "corp.test",
          entityId: "idp",
          ssoUrl: "https://idp.test/sso",
          idpCertificates: [],
          spEntityId: "sp",
          acsUrl: "https://app.test/acs",
          organizationId: "o1",
        }),
      );
      expect(registered).toMatchObject({ id: "p1", protocol: "saml", organizationId: "o1" });
      // The organization travels as the relationship, never as an attribute.
      expect(calls[0]?.body).toMatchObject({
        data: {
          type: "sso-providers",
          relationships: { organization: { data: { type: "organizations", id: "o1" } } },
        },
      });
      expect(calls[0]?.body).not.toHaveProperty("data.attributes.organizationId");
      expect(yield* Effect.promise(() => client.sso.signIn({ email: "user@corp.test" }))).toEqual({
        url: "https://idp.test/authorize",
        state: "xyz",
      });
      yield* Effect.promise(() => client.sso.callback({ code: "abc", state: "xyz" }));
      expect(
        yield* Effect.promise(() => client.sso.update("p1", { idpCertificates: ["PEM"] })),
      ).toMatchObject({
        id: "p1",
        createdAt: 2,
      });
      yield* Effect.promise(() => client.sso.remove("p1"));
      expect(
        yield* Effect.promise(() =>
          client.oidc.registerClient({
            name: "App",
            redirectUris: ["https://app.test/cb"],
            type: "web",
          }),
        ),
      ).toEqual({ client: clientView, clientSecret: "s3cret" });
      expect(yield* Effect.promise(() => client.oidc.listClients())).toEqual([clientView]);
      expect(yield* Effect.promise(() => client.oidc.updateClient("c1", { name: "App" }))).toEqual(
        clientView,
      );
      yield* Effect.promise(() => client.oidc.deleteClient("c1"));
      yield* Effect.promise(() => client.oidc.consent({ consentCode: "code", accept: true }));

      expect(calls.map((call) => `${call.method} ${call.path}`)).toEqual([
        "POST /sso-providers",
        "POST /sso-authorizations",
        "POST /sso/callback",
        "PATCH /sso-providers/p1",
        "DELETE /sso-providers/p1",
        "POST /oauth-clients",
        "GET /oauth-clients",
        "PATCH /oauth-clients/c1",
        "DELETE /oauth-clients/c1",
        "POST /oauth2/consent",
      ]);
      // JSON:API reserves `type`: the client's own type travels as `clientType`.
      expect(calls[3]?.body).toEqual({
        data: { type: "sso-providers", id: "p1", attributes: { idpCertificates: ["PEM"] } },
      });
      expect(calls[5]?.body).toEqual({
        data: {
          type: "oauth-clients",
          attributes: { name: "App", redirectUris: ["https://app.test/cb"], clientType: "web" },
        },
      });
    }),
  );

  it.effect(
    "maps device lookup, approval and denial onto the device-authorizations endpoints",
    () =>
      Effect.gen(function* () {
        const { calls, fetch } = routedFetch({
          "POST /device-authorizations/lookups": resource("pending"),
          "POST /device-authorizations/decisions": resource("approved"),
        });
        const client = createAuthClient({ baseUrl: BASE, fetch });

        expect(
          yield* Effect.promise(() => client.device.lookup({ userCode: "ABCD-EFGH" })),
        ).toEqual({
          id: "digest",
          clientId: "cli",
          clientName: "CLI",
          scopes: ["read"],
          status: "pending",
          expiresAt: 1,
        });
        expect(
          (yield* Effect.promise(() => client.device.approve({ userCode: "ABCD-EFGH" }))).status,
        ).toBe("approved");
        yield* Effect.promise(() => client.device.deny({ userCode: "ABCD-EFGH" }));

        expect(calls.map(({ method, path, body }) => ({ method, path, body }))).toEqual([
          {
            method: "POST",
            path: "/device-authorizations/lookups",
            body: {
              data: { type: "device-authorization-lookups", attributes: { userCode: "ABCD-EFGH" } },
            },
          },
          ...["approved", "denied"].map((decision) => ({
            method: "POST",
            path: "/device-authorizations/decisions",
            body: {
              data: {
                type: "device-authorization-decisions",
                attributes: { userCode: "ABCD-EFGH", decision },
              },
            },
          })),
        ]);
      }),
  );
});

const signOutAnswering = (headers: Record<string, string>) =>
  createAuthClient({
    baseUrl: BASE,
    fetch: () => Promise.resolve(new Response(null, { status: 204, headers })),
  }).signOut();
const refuseStatus = () => Promise.reject(new TypeError("not allowed here"));

describe("FedCM login status", () => {
  it.effect("passes the server's Set-Login on to the browser, and nothing without one", () =>
    Effect.gen(function* () {
      const setStatus = vi.fn<(status: string) => Promise<void>>(() => Promise.resolve());
      vi.stubGlobal("navigator", { login: { setStatus } });
      yield* Effect.addFinalizer(() => Effect.sync(() => vi.unstubAllGlobals()));

      yield* Effect.promise(() => signOutAnswering({}));
      expect(setStatus).not.toHaveBeenCalled();

      yield* Effect.promise(() => signOutAnswering({ "set-login": "logged-out" }));
      expect(setStatus.mock.calls).toEqual([["logged-out"]]);
    }),
  );

  it.effect("signs out all the same when the browser refuses the status or has no such API", () =>
    Effect.gen(function* () {
      yield* Effect.addFinalizer(() => Effect.sync(() => vi.unstubAllGlobals()));
      vi.stubGlobal("navigator", { login: { setStatus: refuseStatus } });
      yield* Effect.promise(() => signOutAnswering({ "set-login": "logged-out" }));

      vi.stubGlobal("navigator", {});
      yield* Effect.promise(() => signOutAnswering({ "set-login": "logged-out" }));
    }),
  );
});
