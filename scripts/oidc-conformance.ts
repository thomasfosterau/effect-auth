/**
 * Runs the OpenID Foundation conformance suite's Config, Basic, Implicit,
 * Hybrid, Form Post, RP-Initiated, Back-Channel and Front-Channel Logout and
 * Session Management OP plans, in the suite's own browser (HtmlUnit), against the in-memory server fixture, served over TLS from this process.
 *
 * Start the suite first: `docker compose -f .github/oidc-conformance/compose.yml
 * up -d`, then `vp run test:oidc-conformance [-- --serve]` (`--serve` only
 * serves the provider).
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer, request as httpsRequest } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import { makeServerFixture } from "../packages/effect-auth/dist/client/testing/fixture.js";
import { Hooks } from "../packages/effect-auth/dist/Hooks.js";
import { OIDC_RESPONSE_TYPES } from "../packages/effect-auth/dist/OidcProvider.js";
import {
  OidcLogoutDeliveryError,
  type OidcLogoutNotice,
} from "../packages/effect-auth/dist/OidcLogout.js";

const PORT = 3000;
// `op.test` is this host inside the suite's containers (compose.yml).
const ISSUER = `https://op.test:${PORT}`;
const SUITE = "https://localhost.emobix.co.uk:8443";
const ALIAS = "effect-auth";
const CLIENT_URL = `${SUITE}/test/a/${ALIAS}`;
const EMAIL = "ada@example.com";
const PASSWORD = "correct horse battery staple";

const PROFILE = {
  family_name: "Lovelace",
  given_name: "Ada",
  middle_name: "King",
  nickname: "Ada",
  preferred_username: "ada",
  profile: "https://example.com/ada",
  picture: "https://example.com/ada.png",
  website: "https://example.com",
  gender: "female",
  // The suite refuses a birthdate in 1815.
  birthdate: "1985-12-10",
  zoneinfo: "Europe/London",
  locale: "en-GB",
};

const clients = {
  client: { client_id: "basic", client_secret: "basic-secret-0123456789-0123456789" },
  client2: { client_id: "second", client_secret: "second-secret-0123456789-0123456789" },
  client_secret_post: { client_id: "post", client_secret: "post-secret-0123456789-0123456789" },
};

/** The one client told of a logout: every other plan fails a module that gets a Logout Token. */
const backchannelClient = {
  client_id: "backchannel",
  client_secret: "backchannel-secret-0123456789-0123456789",
};

/** The one client the browser loads as a session ends, for the same reason. */
const frontchannelClient = {
  client_id: "frontchannel",
  client_secret: "frontchannel-secret-0123456789-0123456789",
};

const trustedClient = (client: typeof backchannelClient) => ({
  clientId: client.client_id,
  clientSecret: Redacted.make(client.client_secret),
  name: client.client_id,
  redirectUris: [`${CLIENT_URL}/callback`],
  postLogoutRedirectUris: [`${CLIENT_URL}/post_logout_redirect`],
  responseTypes: OIDC_RESPONSE_TYPES,
  skipConsent: true,
});

const readBody = async (stream: AsyncIterable<Uint8Array>): Promise<Buffer> => {
  const chunks: Array<Uint8Array> = [];
  for await (const chunk of stream) chunks.push(chunk);
  return Buffer.concat(chunks);
};

interface SuiteAnswer {
  readonly status: number;
  readonly text: string;
}

/** One request to the suite, whose certificate is self-signed and only ever local. */
const callSuite = async (
  method: "GET" | "POST",
  path: string,
  contentType: string,
  body?: string,
): Promise<SuiteAnswer> => {
  const response = await new Promise<IncomingMessage>((resolve, reject) => {
    httpsRequest(
      `https://127.0.0.1:8443${path}`,
      { method, rejectUnauthorized: false, headers: { "content-type": contentType } },
      resolve,
    )
      .on("error", reject)
      .end(body);
  });
  return {
    status: response.statusCode ?? 0,
    text: (await readBody(response)).toString("utf8"),
  };
};

/** Posts a Logout Token to the suite, which plays the client. */
const sendLogoutToken = ({ uri, logoutToken }: OidcLogoutNotice) => {
  const { pathname } = new URL(uri);
  return Effect.tryPromise({
    try: () =>
      callSuite(
        "POST",
        pathname,
        "application/x-www-form-urlencoded",
        new URLSearchParams({ logout_token: logoutToken }).toString(),
      ),
    catch: (cause) => new OidcLogoutDeliveryError({ message: "The suite is unreachable", cause }),
  }).pipe(Effect.map(({ status }) => console.log(`op: Logout Token to ${pathname} ${status}`)));
};

const { handler } = makeServerFixture({
  // Every module signs the one user in again, faster than the sign-in throttle allows.
  hooks: Hooks.Unthrottled,
  oidcProvider: {
    issuer: ISSUER,
    loginPage: `${ISSUER}/login`,
    // OpenID Connect certification requires RS256, and clients without PKCE.
    jwtAlgorithm: "RS256",
    requirePKCE: false,
    legacyResponseTypes: true,
    formPostResponseMode: true,
    logout: { page: `${ISSUER}/logout`, frontchannel: true },
    sessionManagement: true,
    logoutSender: { send: sendLogoutToken },
    // The suite asks for `acr_values=1 2` and for every `profile` claim, and
    // warns when one is missing.
    assurance: () => ({ amr: ["pwd"], acr: "1" }),
    profileClaims: () => PROFILE,
    trustedClients: [
      ...Object.values(clients).map(trustedClient),
      {
        ...trustedClient(backchannelClient),
        backchannelLogoutUri: `${CLIENT_URL}/backchannel_logout`,
      },
      {
        ...trustedClient(frontchannelClient),
        frontchannelLogoutUri: `${CLIENT_URL}/frontchannel_logout`,
        frontchannelLogoutSessionRequired: true,
      },
    ],
  },
});

// -----------------------------------------------------------------------------
// The provider: the fixture's handler, and its login and logout pages
// -----------------------------------------------------------------------------

const escapeHtml = (text: string): string =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll('"', "&quot;");

const page = (status: number, body: string): Response =>
  new Response(`<!doctype html><title>effect-auth</title><body>${body}</body>`, {
    status,
    headers: { "content-type": "text/html; charset=utf-8" },
  });

const jsonApi = (path: string, type: string, attributes: unknown, cookie = ""): Request =>
  new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/vnd.api+json",
      "sec-fetch-site": "same-origin",
      cookie,
    },
    body: JSON.stringify({ data: { type, attributes } }),
  });

const formField = (form: URLSearchParams, name: string): string => form.get(name) ?? "";

const signIn = async (request: Request): Promise<Response> => {
  const form = new URLSearchParams(await request.text());
  const next = new URL(formField(form, "redirect_to"), ISSUER);
  if (next.origin !== ISSUER) return page(400, "Unexpected redirect_to");
  const credential = {
    method: "password",
    email: formField(form, "email"),
    password: formField(form, "password"),
  };
  const answer = await handler(
    jsonApi("/sessions", "sessions", { credential }, request.headers.get("cookie") ?? ""),
  );
  if (!answer.ok) return page(answer.status, "Sign in failed");
  const headers = new Headers({ location: next.href });
  for (const value of answer.headers.getSetCookie()) headers.append("set-cookie", value);
  return new Response(null, { status: 303, headers });
};

const login = async (request: Request): Promise<Response> => {
  if (request.method === "POST") return signIn(request);
  const next = escapeHtml(formField(new URL(request.url).searchParams, "redirect_to"));
  return page(
    200,
    `<h1>Sign in</h1><form method="post" action="/login">
      <input type="hidden" name="redirect_to" value="${next}">
      <input name="email"><input name="password" type="password">
      <button id="sign-in">Sign in</button></form>`,
  );
};

/** A refused authorization request becomes a page the suite's browser can read. */
const authorize = async (request: Request): Promise<Response> => {
  const answer = await handler(request);
  return answer.status === 400 ? page(400, escapeHtml(await answer.text())) : answer;
};

/** Signs the browser out, as the app's own sign-out button does. */
const signOut = async (request: Request): Promise<Response> => {
  const answer = await handler(
    new Request(`${ISSUER}/sessions/current`, {
      method: "DELETE",
      headers: {
        "sec-fetch-site": "same-origin",
        cookie: request.headers.get("cookie") ?? "",
      },
    }),
  );
  if (!answer.ok) return page(answer.status, "Sign out failed");
  const headers = new Headers({ location: `${ISSUER}/logout?status=signed_out` });
  for (const value of answer.headers.getSetCookie()) headers.append("set-cookie", value);
  return new Response(null, { status: 303, headers });
};

const CONFIRM = "Do you want to sign out?";
const SIGNED_OUT = "You are signed out";

const logout = async (request: Request): Promise<Response> => {
  if (request.method === "POST") return signOut(request);
  return new URL(request.url).searchParams.get("status") === "confirm"
    ? page(
        200,
        `<h1>${CONFIRM}</h1><form method="post" action="/logout">
          <button id="sign-out">Sign out</button></form>`,
      )
    : page(200, `<h1>${SIGNED_OUT}</h1>`);
};

const pages = new Map([
  ["/login", login],
  ["/logout", logout],
  ["/oauth2/authorize", authorize],
]);

const readHeaders = (incoming: IncomingMessage): Headers => {
  const headers = new Headers();
  for (const [name, values] of Object.entries(incoming.headersDistinct)) {
    headers.set(name, (values ?? []).join(", "));
  }
  return headers;
};

const listener = async (incoming: IncomingMessage, outgoing: ServerResponse): Promise<void> => {
  const url = new URL(incoming.url ?? "/", ISSUER);
  const body = await readBody(incoming);
  const request = new Request(url, {
    method: incoming.method ?? "GET",
    headers: readHeaders(incoming),
    ...(body.length > 0 && { body }),
  });
  const answer = await (pages.get(url.pathname) ?? handler)(request);
  console.log(`op: ${request.method} ${url.pathname} ${answer.status}`);
  outgoing.setHeaders(answer.headers);
  outgoing.writeHead(answer.status);
  outgoing.end(Buffer.from(await answer.arrayBuffer()));
};

const startProvider = async (): Promise<() => void> => {
  const user = await handler(
    jsonApi("/users", "users", { email: EMAIL, password: PASSWORD, name: "Ada Lovelace" }),
  );
  if (!user.ok) throw new Error(`could not create the user: ${user.status} ${await user.text()}`);

  const directory = mkdtempSync(join(tmpdir(), "oidc-conformance-"));
  const [key, cert] = [join(directory, "key.pem"), join(directory, "cert.pem")];
  execFileSync(
    "openssl",
    `req -x509 -nodes -days 2 -newkey rsa:2048 -subj /CN=op.test -addext subjectAltName=DNS:op.test`
      .split(" ")
      .concat("-keyout", key, "-out", cert),
    { stdio: "ignore" },
  );
  const server = createServer(
    { key: readFileSync(key), cert: readFileSync(cert) },
    (incoming, outgoing) => {
      listener(incoming, outgoing).catch((error: unknown) => {
        console.error("op:", error);
        outgoing.writeHead(500).end();
      });
    },
  );
  await new Promise<void>((resolve) => server.listen(PORT, () => resolve()));
  return () => {
    server.close();
    server.closeAllConnections();
  };
};

// -----------------------------------------------------------------------------
// The suite, through its REST API
// -----------------------------------------------------------------------------

interface TestModule {
  readonly testModule: string;
  readonly variant?: unknown;
}

interface Plan {
  readonly id: string;
  readonly modules: ReadonlyArray<TestModule>;
}

interface ModuleInfo {
  readonly status: string;
  readonly result: string;
}

interface LogEntry {
  readonly src?: string;
  readonly msg?: string;
  readonly result?: string;
}

/** One call to the suite's API. */
const suite = async <A>(method: "GET" | "POST", path: string, body?: unknown): Promise<A> => {
  const { status, text } = await callSuite(
    method,
    path,
    "application/json",
    body === undefined ? undefined : JSON.stringify(body),
  );
  // The suite answers 200 or 201; anything else is its error page.
  if (status !== 200 && status !== 201) {
    throw new Error(`${method} ${path}: ${status} ${text.slice(0, 500)}`);
  }
  return JSON.parse(text);
};

const waitForSuite = async (): Promise<void> => {
  const deadline = Date.now() + 5 * 60_000;
  for (;;) {
    try {
      await suite("GET", "/api/runner/available");
      return;
    } catch (error) {
      if (Date.now() > deadline) throw new Error("the suite did not start", { cause: error });
      await sleep(3000);
    }
  }
};

const AUTHORIZE = `${ISSUER}/oauth2/authorize*`;
const LOGIN = `${ISSUER}/login*`;
const END_SESSION = `${ISSUER}/oauth2/end-session*`;
const LOGOUT = `${ISSUER}/logout*`;
/** The suite's own page that frames `check_session_iframe`, before and after the logout. */
const SESSION_VERIFY = "*session_verify*";

const loginTask = (...before: ReadonlyArray<ReadonlyArray<string | number>>) => ({
  task: "Sign in",
  optional: true,
  match: LOGIN,
  commands: [
    ...before,
    ["text", "name", "email", EMAIL],
    ["text", "name", "password", PASSWORD],
    ["click", "id", "sign-in"],
  ],
});

const completeTask = {
  task: "Verify complete",
  match: "*/test/*/callback*",
  commands: [["wait", "id", "submission_complete", 10]],
};

const browser = (...tasks: ReadonlyArray<unknown>) => ({
  browser: [
    { match: AUTHORIZE, tasks },
    // A logout the client may ask for goes straight back to it.
    {
      match: END_SESSION,
      tasks: [{ task: "Verify logged out", match: "*/test/*/post_logout_redirect*" }],
    },
    // The browser closes once its tasks end, so it has to wait for the iframe's answer.
    {
      match: SESSION_VERIFY,
      tasks: [
        {
          task: "Wait for the iframe's answer",
          match: SESSION_VERIFY,
          commands: [["wait", "contains", "session_result", 20]],
        },
      ],
    },
  ],
});

/** Signs in, asks for the logout, and shows the suite the logout page saying `text`. */
const logsOut = (text: string, ...before: ReadonlyArray<unknown>) => ({
  browser: [
    { match: AUTHORIZE, tasks: [loginTask(), completeTask] },
    {
      match: END_SESSION,
      tasks: [
        ...before,
        {
          task: `Expect "${text}"`,
          match: LOGOUT,
          commands: [["wait", "xpath", "//*", 10, text, "update-image-placeholder"]],
        },
      ],
    },
  ],
});

/** A request the provider can't prove: the user is asked, and the client never called. */
const asksTheUser = logsOut(CONFIRM);

const confirmsAndSignsOut = logsOut(SIGNED_OUT, {
  task: "Confirm",
  match: `${LOGOUT}status=confirm*`,
  commands: [["click", "id", "sign-out"]],
});

/** Shows the suite the second sign-in page, which the module asks a reviewer to confirm. */
const signsInAgain = browser(
  loginTask(["wait", "xpath", "//*", 10, "Sign in", "update-image-placeholder-optional"]),
  completeTask,
);

const refusesRedirectUri = browser(loginTask(), {
  task: "Expect an error page",
  match: AUTHORIZE,
  commands: [["wait", "xpath", "//*", 10, "Unregistered redirect_uri", "update-image-placeholder"]],
});

const configuration = {
  alias: ALIAS,
  description: "effect-auth in-memory fixture",
  server: { discoveryUrl: `${ISSUER}/.well-known/openid-configuration` },
  ...clients,
  ...browser(loginTask(), completeTask),
  override: {
    "oidcc-prompt-login": signsInAgain,
    "oidcc-max-age-1": signsInAgain,
    "oidcc-ensure-registered-redirect-uri": refusesRedirectUri,
    "oidcc-ensure-request-object-with-redirect-uri": refusesRedirectUri,
    "oidcc-rp-initiated-logout-bad-post-logout-redirect-uri": asksTheUser,
    "oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri": asksTheUser,
    "oidcc-rp-initiated-logout-no-id-token-hint": asksTheUser,
    "oidcc-rp-initiated-logout-modified-id-token-hint": asksTheUser,
    "oidcc-rp-initiated-logout-bad-id-token-hint": asksTheUser,
    "oidcc-rp-initiated-logout-no-params": confirmsAndSignsOut,
    "oidcc-rp-initiated-logout-only-state": confirmsAndSignsOut,
    "oidcc-rp-initiated-logout-no-post-logout-redirect-uri": logsOut(SIGNED_OUT),
  },
};

const STATIC_CLIENT = { client_registration: "static_client", response_type: "code" };

interface PlanRequest {
  readonly name: string;
  readonly variant: Record<string, string>;
  readonly client?: typeof backchannelClient;
}

/** The plans that sign in with every response type of their profile. */
const SIGN_IN_PLANS = [
  "oidcc-basic-certification-test-plan",
  "oidcc-implicit-certification-test-plan",
  "oidcc-hybrid-certification-test-plan",
  "oidcc-formpost-basic-certification-test-plan",
  "oidcc-formpost-implicit-certification-test-plan",
  "oidcc-formpost-hybrid-certification-test-plan",
];

const PLANS: ReadonlyArray<PlanRequest> = [
  // The Config plan fixes its own variants.
  { name: "oidcc-config-certification-test-plan", variant: {} },
  ...SIGN_IN_PLANS.map((name) => ({
    name,
    variant: { server_metadata: "discovery", client_registration: "static_client" },
  })),
  { name: "oidcc-rp-initiated-logout-certification-test-plan", variant: STATIC_CLIENT },
  {
    name: "oidcc-backchannel-rp-initiated-logout-certification-test-plan",
    variant: STATIC_CLIENT,
    client: backchannelClient,
  },
  {
    name: "oidcc-frontchannel-rp-initiated-logout-certification-test-plan",
    variant: STATIC_CLIENT,
    client: frontchannelClient,
  },
  { name: "oidcc-session-management-certification-test-plan", variant: STATIC_CLIENT },
];

const MODULE_TIMEOUT_MS = 4 * 60_000;

const ENDED = new Set(["FINISHED", "INTERRUPTED"]);

/** Waits for a module to end; its result, or its status when it never finished. */
const resultOf = async (id: string): Promise<string> => {
  const deadline = Date.now() + MODULE_TIMEOUT_MS;
  for (;;) {
    const info = await suite<ModuleInfo>("GET", `/api/info/${id}`);
    if (ENDED.has(info.status) || Date.now() > deadline) {
      return info.status === "FINISHED" ? info.result : info.status;
    }
    await sleep(500);
  }
};

const OBJECTIONS = new Set(["FAILURE", "WARNING"]);

const printEntry = ({ result = "", src, msg }: LogEntry): void =>
  console.log(`            ${result} ${src}: ${msg}`);

/** What the suite objected to, and where the module had got to when it ended. */
const printObjections = async (id: string): Promise<void> => {
  const log = await suite<ReadonlyArray<LogEntry>>("GET", `/api/log/${id}`);
  log.filter(({ result = "" }) => OBJECTIONS.has(result)).forEach(printEntry);
  console.log("            last entries:");
  log.slice(-4).forEach(printEntry);
};

/** Runs one module and returns its result, printing what the suite objected to. */
const runModule = async (planId: string, module: TestModule): Promise<string> => {
  const query = new URLSearchParams({
    test: module.testModule,
    plan: planId,
    variant: JSON.stringify(module.variant ?? {}),
  });
  const { id } = await suite<{ readonly id: string }>("POST", `/api/runner?${query}`);
  const result = await resultOf(id);
  console.log(`${result.padEnd(11)} ${module.testModule}`);
  if (result !== "PASSED") await printObjections(id);
  return result;
};

/**
 * `REVIEW` marks a page a person confirms for certification; `SKIPPED` an
 * optional feature. A `WARNING` fails the run: no module has one to accept.
 */
const ACCEPTED = new Set(["PASSED", "REVIEW", "SKIPPED"]);

/** Runs a plan's modules in turn and returns the ones that failed. */
const runPlan = async ({ name, variant, client }: PlanRequest): Promise<Array<string>> => {
  const query = new URLSearchParams({ planName: name, variant: JSON.stringify(variant) });
  const plan = await suite<Plan>("POST", `/api/plan?${query}`, {
    ...configuration,
    ...(client && { client }),
  });
  console.log(`\n${name}: ${plan.modules.length} modules`);
  if (plan.modules.length === 0) return [`${name} (no modules)`];
  const failed: Array<string> = [];
  for (const module of plan.modules) {
    const result = await runModule(plan.id, module);
    if (!ACCEPTED.has(result)) failed.push(`${module.testModule} (${result})`);
  }
  return failed;
};

const runPlans = async (): Promise<Array<string>> => {
  const failed: Array<string> = [];
  for (const plan of PLANS) failed.push(...(await runPlan(plan)));
  return failed;
};

const stop = await startProvider();
if (process.argv.includes("--serve")) {
  console.log(`serving ${ISSUER}`);
} else {
  await waitForSuite();
  const failed = await runPlans();
  stop();
  if (failed.length > 0) throw new Error(`conformance failures:\n${failed.join("\n")}`);
  console.log("\noidc-conformance: every OP plan passes");
}
