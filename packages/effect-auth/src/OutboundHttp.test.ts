import * as Option from "effect/Option";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Tracer from "effect/Tracer";
import { FetchHttpClient, HttpClient } from "effect/http";
import * as OutboundHttp from "./OutboundHttp.ts";

type FetchFn = typeof globalThis.fetch;

/** Send `request` through a `fetch` stub, with `limits`. */
const sendVia = (
  fetch: FetchFn,
  url: string,
  limits: OutboundHttp.Limits = OutboundHttp.defaultLimits,
  urlPolicy: OutboundHttp.UrlPolicy = OutboundHttp.allowAnyUrl,
) =>
  Effect.runPromise(
    Effect.gen(function* () {
      const client = yield* HttpClient.HttpClient;
      return yield* OutboundHttp.send(client, OutboundHttp.getJson(url), limits, urlPolicy).pipe(
        Effect.result,
      );
    }).pipe(
      Effect.provide(
        FetchHttpClient.layer.pipe(Layer.provide(Layer.succeed(FetchHttpClient.Fetch, fetch))),
      ),
    ),
  );

const failureReason = (result: Awaited<ReturnType<typeof sendVia>>) =>
  Result.isFailure(result) ? result.failure.reason : undefined;

describe("OutboundHttp.send", () => {
  it.effect("reads a body within the limits", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        sendVia(() => Promise.resolve(Response.json({ ok: true })), "https://a.test/"),
      );
      assert(Result.isSuccess(result), "the request succeeds");
      expect(result.success.body).toBe('{"ok":true}');
    }),
  );

  it.effect("refuses a declared content-length over the cap", () =>
    Effect.gen(function* () {
      // The body itself is small: only the declared length can refuse it.
      const result = yield* Effect.promise(() =>
        sendVia(
          () => Promise.resolve(new Response("{}", { headers: { "content-length": "2048" } })),
          "https://a.test/",
          { timeout: "1 second", maxBodyBytes: 1_024 },
        ),
      );
      expect(failureReason(result)).toBe("too-large");
    }),
  );

  it.effect("stops reading a streamed body once it passes the cap", () =>
    Effect.gen(function* () {
      let chunks = 0;
      const body = new ReadableStream<Uint8Array>({
        pull: (controller) => {
          chunks++;
          controller.enqueue(new Uint8Array(512));
        },
      });
      const result = yield* Effect.promise(() =>
        sendVia(() => Promise.resolve(new Response(body)), "https://a.test/", {
          timeout: "1 second",
          maxBodyBytes: 1_024,
        }),
      );
      expect(failureReason(result)).toBe("too-large");
      // An endless body: reading must stop near the cap, not run on.
      expect(chunks).toBeLessThan(10);
    }),
  );

  it.effect("times out a body that stalls after the headers", () =>
    Effect.gen(function* () {
      const body = new ReadableStream<Uint8Array>({
        start: (controller) => controller.enqueue(new TextEncoder().encode("{")),
      });
      const result = yield* Effect.promise(() =>
        sendVia(() => Promise.resolve(new Response(body)), "https://a.test/", {
          timeout: 50,
          maxBodyBytes: 1_024,
        }),
      );
      expect(failureReason(result)).toBe("timeout");
    }),
  );

  it.effect("times out a request that never answers", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        sendVia(() => new Promise<Response>(() => {}), "https://a.test/", {
          timeout: 50,
          maxBodyBytes: 1_024,
        }),
      );
      expect(failureReason(result)).toBe("timeout");
    }),
  );

  it.effect("asks fetch not to follow redirects", () =>
    Effect.gen(function* () {
      let redirect = Option.none<RequestRedirect>();
      yield* Effect.promise(() =>
        sendVia((_input, init) => {
          redirect = Option.fromUndefinedOr(init?.redirect);
          return Promise.resolve(
            new Response(null, { status: 302, headers: { location: "https://b.test/" } }),
          );
        }, "https://a.test/"),
      );
      expect(redirect).toEqual(Option.some("manual"));
    }),
  );

  it.effect("reads an answer with no body as an empty one", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        sendVia(() => Promise.resolve(new Response(null, { status: 202 })), "https://a.test/"),
      );
      assert(Result.isSuccess(result), "the request succeeds");
      expect(result.success).toMatchObject({ status: 202, body: "" });
    }),
  );

  it.effect("never sends a request whose URL the policy refuses", () =>
    Effect.gen(function* () {
      let sent = false;
      const result = yield* Effect.promise(() =>
        sendVia(
          () => {
            sent = true;
            return Promise.resolve(Response.json({}));
          },
          "https://a.test/",
          OutboundHttp.defaultLimits,
          () => Option.some("refused"),
        ),
      );
      expect(failureReason(result)).toBe("refused-url");
      expect(sent).toBe(false);
    }),
  );

  it.effect("reports a transport failure", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        sendVia(() => Promise.reject(new TypeError("offline")), "https://a.test/"),
      );
      expect(failureReason(result)).toBe("transport");
    }),
  );
});

const answerEmptyJson: FetchFn = () => Promise.resolve(Response.json({}));

describe("OutboundHttp.send keeps query values out of traces", () => {
  it.effect("records url.full and url.query with every query value redacted", () =>
    Effect.gen(function* () {
      const spans: Array<Tracer.NativeSpan> = [];
      const tracer = Tracer.make({
        span(options) {
          const span = new Tracer.NativeSpan(options);
          spans.push(span);
          return span;
        },
      });

      yield* Effect.gen(function* () {
        const client = yield* HttpClient.HttpClient;
        yield* OutboundHttp.send(
          client,
          OutboundHttp.getJson("https://idp.example/users?email=ada%40example.com&limit=1"),
          OutboundHttp.defaultLimits,
        );
      }).pipe(
        Effect.provide(
          FetchHttpClient.layer.pipe(
            Layer.provide(Layer.succeed(FetchHttpClient.Fetch, answerEmptyJson)),
          ),
        ),
        Effect.provideService(Tracer.Tracer, tracer),
      );

      const recorded = spans.flatMap((span) => [...span.attributes.values()].map(String));
      expect(recorded.some((value) => value.includes("idp.example"))).toBe(true);
      expect(recorded.join(" ")).not.toContain("ada");
      expect(recorded).toContain("email=REDACTED&limit=REDACTED");
    }),
  );
});
