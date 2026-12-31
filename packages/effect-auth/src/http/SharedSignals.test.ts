/**
 * The Shared Signals endpoints end to end: one application transmits, another
 * receives, each behind its own `Http.make` handler, and every request between
 * them goes through those handlers.
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http";
import { describe, expect, it } from "vite-plus/test";
import { AuthLifecycleService } from "../AuthLifecycle.ts";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { EmailVerificationService } from "../email/EmailVerification.ts";
import { Hooks } from "../Hooks.ts";
import { IdentifierStore, makeIdentifier } from "../Identifier.ts";
import { JwtService } from "../Jwt.ts";
import { PasswordHasher } from "../password/Password.ts";
import { PasswordResetService, PasswordResetUserStore } from "../password/PasswordReset.ts";
import { SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import {
  EventType,
  type SsfVerification,
  SharedSignalsPlugin,
  SsfReceiver,
  SsfReplayStore,
  SsfStreamStore,
  SsfTransmitter,
} from "../sharedsignals/index.ts";
import { inlineDeliveryScheduler } from "../testing/Delivery.ts";
import * as Testing from "../testing/index.ts";
import { asSameOriginBrowser } from "../testing/SameOriginBrowser.ts";
import { expectSpecJson } from "../testing/WireFormat.ts";
import { UserService, UserServiceStore } from "../User.ts";
import * as HttpServer from "./HttpServer.ts";

const IDP = "https://idp.example";
const APP = "https://app.example";
const PUSH = "urn:ietf:rfc:8935";
const JSON_TYPE = "application/json";

type Handler = (request: Request) => Promise<Response>;

const unavailable: Handler = () => Promise.resolve(new Response(null, { status: 502 }));

/** An `HttpClient` whose requests go to `handler()`. */
const connectedTo = (handler: () => Handler) =>
  Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make(
      Effect.fnUntraced(function* (request) {
        const web = yield* Effect.orDie(HttpClientRequest.toWeb(request));

        return HttpClientResponse.fromWeb(request, yield* Effect.promise(() => handler()(web)));
      }),
    ),
  );

const user = { id: "ada", createdAt: DateTime.makeUnsafe(0), updatedAt: DateTime.makeUnsafe(0) };

const seedUser = Effect.fn("seedUser")(function* () {
  yield* (yield* UserServiceStore).update({ ...user, attributes: {} });
  yield* (yield* IdentifierStore).create(
    makeIdentifier({
      userId: user.id,
      type: "email",
      value: "ada@example.com",
      verified: true,
      now: user.createdAt,
    }),
  );
  return yield* (yield* SessionService).createSession(user.id);
});

/** Every service the handler requires, over the stores and `Hooks` in context. */
const coreServices = AuthLifecycleService.layer().pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      EmailPasswordService.layer(),
      PasswordResetService.layer({ sendResetPassword: () => Effect.void }).pipe(
        Layer.provide(
          Layer.succeed(PasswordResetUserStore, { setPasswordHash: () => Effect.void }),
        ),
      ),
    ),
  ),
  Layer.provideMerge(
    Layer.mergeAll(
      UserService.layer(),
      EmailVerificationService.layer({ sendEmail: () => Effect.void }),
      PasswordHasher.layer({ iterations: 1 }),
    ),
  ),
  Layer.provideMerge(SessionService.layer(Testing.defaultSessionConfig)),
);

/** `services`, built once and served by a handler. */
const mount = async <A, E>(services: Layer.Layer<A | HttpServer.AuthServices, E>) => {
  const context = await Effect.runPromise(Effect.scoped(Layer.build(services)));
  const handler = asSameOriginBrowser(
    HttpServer.make({
      services: Layer.succeedContext(context),
      cookie: { secure: false },
      ipRateLimit: false,
    }).handler,
  );
  return { context, handler };
};

/** A transmitting application and a receiving one, a user of both signed in to each. */
const federation = async () => {
  const verified: Array<SsfVerification> = [];
  // Each side's client is built before the other side's handler is.
  const peers = { idp: unavailable, app: unavailable };

  const transmitter = SsfTransmitter.layer({
    issuer: IDP,
    receivers: [{ id: "app", audience: APP, token: Redacted.make("app-token") }],
  }).pipe(
    Layer.provideMerge(JwtService.layer({ issuer: IDP })),
    Layer.provideMerge(
      Layer.mergeAll(
        Testing.memoryStores,
        SsfStreamStore.layerMemory,
        inlineDeliveryScheduler,
        connectedTo(() => peers.app),
      ),
    ),
  );
  const idp = await mount(
    coreServices.pipe(
      Layer.provideMerge(
        SharedSignalsPlugin.pipe(Layer.provide(Hooks.Default), Layer.provideMerge(transmitter)),
      ),
    ),
  );
  const app = await mount(
    SsfReceiver.layer({
      transmitters: [
        {
          issuer: IDP,
          jwksUri: `${IDP}/jwks`,
          audience: APP,
          authorizationHeader: Redacted.make("Bearer push-secret"),
        },
      ],
      onVerification: (event) =>
        Effect.sync(() => {
          verified.push(event);
          return event.state === "our-state";
        }),
    }).pipe(
      Layer.provideMerge(coreServices),
      Layer.provideMerge(
        Layer.mergeAll(
          Testing.memoryStores,
          Hooks.Default,
          SsfReplayStore.layerMemory,
          connectedTo(() => peers.idp),
        ),
      ),
    ),
  );
  peers.idp = idp.handler;
  peers.app = app.handler;
  const idpSession = await Effect.runPromise(Effect.provide(seedUser(), idp.context));
  await Effect.runPromise(Effect.provide(seedUser(), app.context));
  const appSessions = () =>
    Effect.runPromise(
      Effect.provide(
        Effect.flatMap(SessionStore, (store) => store.listByUserId(user.id)),
        app.context,
      ),
    );
  return { idp, app, verified, idpSession, appSessions };
};

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** A stream management request with the receiver's token. */
const manage = (
  method: string,
  path: string,
  body?: Schema.Json,
  authorization = "Bearer app-token",
) =>
  new Request(`${IDP}${path}`, {
    method,
    headers: { authorization, "content-type": JSON_TYPE },
    ...(body !== undefined && { body: encodeJson(body) }),
  });

/** The id of the stream a response body describes. */
const streamId = (body: Record<string, Schema.Json>) =>
  Schema.decodeUnknownSync(Schema.Struct({ stream_id: Schema.String }))(body).stream_id;

const newStream = {
  events_requested: [EventType.CaepSessionRevoked],
  delivery: {
    method: PUSH,
    endpoint_url: `${APP}/ssf/events`,
    authorization_header: "Bearer push-secret",
  },
};

const pushOf = (body: string, headers: Record<string, string> = {}) =>
  new Request(`${APP}/ssf/events`, {
    method: "POST",
    headers: { "content-type": "application/secevent+jwt", ...headers },
    body,
  });

describe("Shared Signals over HTTP", () => {
  it("carries a sign-out at the transmitter to the receiver's sessions", async () => {
    const { idp, idpSession, appSessions } = await federation();

    const discovery = await idp.handler(new Request(`${IDP}/.well-known/ssf-configuration`));
    expect(discovery.status).toBe(200);
    expect(await expectSpecJson(discovery, JSON_TYPE, ["issuer", "jwks_uri"])).toMatchObject({
      issuer: IDP,
      jwks_uri: `${IDP}/jwks`,
      configuration_endpoint: `${IDP}/ssf/streams`,
      delivery_methods_supported: [PUSH],
    });

    const created = await idp.handler(manage("POST", "/ssf/streams", newStream));
    expect(created.status).toBe(201);
    expect(created.headers.get("cache-control")).toContain("no-store");
    const stream = await expectSpecJson(created, JSON_TYPE, ["stream_id", "aud", "delivery"]);
    const added = await idp.handler(
      manage("POST", "/ssf/subjects/add", {
        stream_id: stream["stream_id"] ?? "",
        subject: { format: "email", email: "ada@example.com" },
        verified: true,
      }),
    );
    expect(added.status).toBe(200);
    expect(await added.text()).toBe("");
    expect(await appSessions()).toHaveLength(1);

    const signedOut = await idp.handler(
      new Request(`${IDP}/sessions/current`, {
        method: "DELETE",
        headers: { cookie: `conduit_session=${idpSession.token}` },
      }),
    );
    expect(signedOut.status).toBe(204);
    expect(await appSessions()).toEqual([]);
  });

  it("round-trips the state of a verification event", async () => {
    const { idp, verified } = await federation();
    const created = await idp.handler(manage("POST", "/ssf/streams", newStream));
    const stream_id = streamId(await expectSpecJson(created, JSON_TYPE, ["stream_id"]));
    const verify = () =>
      idp.handler(manage("POST", "/ssf/verification", { stream_id, state: "our-state" }));
    expect((await verify()).status).toBe(204);
    expect(verified).toMatchObject([{ state: "our-state" }]);
    expect((await verify()).status).toBe(429);
  });

  it("serves the stream management statuses the specification gives", async () => {
    const { idp } = await federation();
    const created = await idp.handler(manage("POST", "/ssf/streams", newStream));
    const id = streamId(await expectSpecJson(created, JSON_TYPE, ["stream_id"]));
    const subject = { format: "opaque", id: "nobody" };
    const statusOf = async (request: Request) => (await idp.handler(request)).status;
    const outcomes = [
      await statusOf(manage("GET", `/ssf/streams?stream_id=${id}`)),
      await statusOf(manage("PATCH", "/ssf/streams", { stream_id: id, description: "x" })),
      await statusOf(manage("PUT", "/ssf/streams", { stream_id: id, ...newStream })),
      await statusOf(manage("GET", `/ssf/status?stream_id=${id}`)),
      await statusOf(manage("POST", "/ssf/status", { stream_id: id, status: "paused" })),
      await statusOf(manage("POST", "/ssf/subjects/remove", { stream_id: id, subject })),
      await statusOf(manage("POST", "/ssf/streams", {})),
      await statusOf(manage("GET", "/ssf/streams?stream_id=unknown")),
      await statusOf(manage("GET", "/ssf/streams", undefined, "Bearer wrong")),
      await statusOf(manage("DELETE", `/ssf/streams?stream_id=${id}`)),
      await statusOf(manage("DELETE", `/ssf/streams?stream_id=${id}`)),
    ];
    expect(outcomes).toEqual([200, 200, 200, 200, 200, 204, 400, 404, 401, 204, 404]);
    const list = await idp.handler(manage("GET", "/ssf/streams"));
    expect(await list.json()).toEqual([]);
    const more = await Promise.all(
      Array.makeBy(10, () => statusOf(manage("POST", "/ssf/streams", newStream))),
    );
    expect(more).toContain(201);
    expect(await statusOf(manage("POST", "/ssf/streams", newStream))).toBe(409);
  });

  it("answers a refused push with the RFC 8935 error object", async () => {
    const { app } = await federation();
    const refused = await app.handler(pushOf("nonsense"));
    expect(refused.status).toBe(400);
    expect(refused.headers.get("content-language")).toBe("en");
    expect(refused.headers.get("cache-control")).toContain("no-store");
    expect(await expectSpecJson(refused, JSON_TYPE, ["err", "description"])).toMatchObject({
      err: "invalid_request",
    });
  });

  it("answers 202 with no body to a delivery, and again to its redelivery", async () => {
    const { idp, app } = await federation();
    const set = await Effect.runPromise(
      Effect.provide(
        Effect.flatMap(JwtService, (jwt) =>
          Effect.flatMap(DateTime.now, (now) =>
            jwt.signSecurityEvent({
              iss: IDP,
              aud: APP,
              iat: Math.floor(DateTime.toEpochMillis(now) / 1000),
              jti: "delivery-1",
              sub_id: { format: "email", email: "nobody@example.com" },
              events: { [EventType.CaepSessionRevoked]: {} },
            }),
          ),
        ),
        idp.context,
      ),
    );
    const authorization = "Bearer push-secret";
    const answers = [
      await app.handler(pushOf(set, { authorization })),
      await app.handler(pushOf(set, { authorization })),
    ];
    expect(answers.map(({ status }) => status)).toEqual([202, 202]);
    expect(await answers[0]?.text()).toBe("");
    const unauthenticated = await app.handler(pushOf(set));
    expect(await unauthenticated.json()).toMatchObject({ err: "authentication_failed" });
  });

  it("is 404 on each side until that side is configured", async () => {
    const { idp, app } = await federation();
    const answers = await Promise.all([
      app.handler(new Request(`${APP}/.well-known/ssf-configuration`)),
      app.handler(new Request(`${APP}/ssf/streams`)),
      idp.handler(new Request(`${IDP}/ssf/events`, pushOf("nonsense"))),
    ]);
    expect(answers.map(({ status }) => status)).toEqual([404, 404, 404]);
  });

  it("builds on the calling stack, as Http.make's strict mode requires", async () => {
    const http = connectedTo(() => () => Promise.resolve(new Response(null, { status: 502 })));
    const base = Layer.mergeAll(
      Testing.memoryStores,
      Hooks.Default,
      SsfStreamStore.layerMemory,
      SsfReplayStore.layerMemory,
      http,
    );
    const services = Layer.mergeAll(
      SsfTransmitter.layer({ issuer: IDP, receivers: [] }).pipe(
        Layer.provide(JwtService.layer({ issuer: IDP })),
      ),
      SsfReceiver.layer({ transmitters: [{ issuer: APP, jwksUri: APP, audience: IDP }] }),
    ).pipe(Layer.provideMerge(coreServices), Layer.provideMerge(base));
    const { handler } = HttpServer.make({ services, ipRateLimit: false, strict: true });
    const response = await handler(new Request(`${IDP}/.well-known/ssf-configuration`));
    expect(response.status).toBe(200);
    expect(Option.fromNullishOr(response.headers.get("set-cookie"))).toEqual(Option.none());
  });
});
