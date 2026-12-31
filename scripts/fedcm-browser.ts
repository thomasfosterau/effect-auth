/**
 * Signs in with FedCM in a real Chromium: this library's OIDC provider at
 * `op.test`, a relying party using its browser client at `rp.test`, both the
 * in-memory server fixture served over TLS from this process.
 *
 * `vp run test:fedcm-browser` uses the installed Chrome, or the browser
 * `CHROMIUM_PATH` names.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as MutableHashMap from "effect/MutableHashMap";
import { type CDPSession, chromium, type Page } from "playwright-core";
import { makeServerFixture } from "../packages/effect-auth/dist/client/testing/fixture.js";

const OP = "https://op.test";
const RP = "https://rp.test";
const EMAIL = "ada@example.com";
const PASSWORD = "correct horse battery staple";

type Handler = (request: Request) => Promise<Response>;

// -----------------------------------------------------------------------------
// The two sites
// -----------------------------------------------------------------------------

const op = makeServerFixture({
  oidcProvider: {
    issuer: OP,
    loginPage: `${OP}/login`,
    trustedClients: ["rp", "other"].map((clientId) => ({
      clientId,
      name: clientId,
      redirectUris: [`${clientId === "rp" ? RP : "https://other.test"}/cb`],
      skipConsent: false,
    })),
    fedCm: {
      clientMetadata: () => ({
        privacyPolicyUrl: `${RP}/privacy`,
        termsOfServiceUrl: `${RP}/terms`,
      }),
    },
  },
});

const provider = (id: string, clientId: string) => ({
  id,
  configUrl: `${OP}/fedcm/config.json${id === "op" ? "" : `?${id}`}`,
  clientId,
  issuer: OP,
  jwksEndpoint: `${OP}/.well-known/jwks.json`,
});

const rp = makeServerFixture({
  fedCm: {
    providers: [provider("op", "rp")],
    fetch: (input, init) => op.handler(new Request(input, init)),
  },
});

const html = (body: string) =>
  new Response(`<!doctype html><meta charset="utf-8"><title>t</title>${body}`, {
    headers: { "content-type": "text/html" },
  });

/** A page of either site, with the library's client on `window.client`. */
const PAGE = `
<script type="importmap">{"imports":{"effect/":"/effect/"}}</script>
<script type="module">
  import { createAuthClient } from "/client/Client.js";
  window.client = createAuthClient({ baseUrl: location.origin });
</script>
<button>Sign in</button>`;

const DIST = fileURLToPath(new URL("../packages/effect-auth/dist/", import.meta.url));
const EFFECT = fileURLToPath(new URL("./", import.meta.resolve("effect/Option")));

/** An ES module of the client or of `effect`, by its path on the RP's site. */
const moduleFile = (pathname: string): string => {
  const [, root = "", name = ""] = /^\/(client|effect)\/([\w/.-]+)$/.exec(pathname) ?? [];
  const file = name.endsWith(".js") ? name : `${name}.js`;
  return root === "effect" ? join(EFFECT, file) : join(DIST, "client", file);
};

const script = async (request: Request) =>
  new Response(readFileSync(moduleFile(new URL(request.url).pathname)), {
    headers: { "content-type": "text/javascript" },
  });

const isScript = (path: string) => path.startsWith("/client/") || path.startsWith("/effect/");

const withPage =
  (handler: Handler): Handler =>
  async (request) => {
    const { pathname } = new URL(request.url);
    if (pathname === "/") return html(PAGE);
    return isScript(pathname) ? script(request) : handler(request);
  };

const sites = {
  "op.test": withPage(op.handler),
  "rp.test": withPage(rp.handler),
};

const siteAt = (host: string): Handler =>
  host === "op.test" || host === "rp.test"
    ? sites[host]
    : async () => new Response(null, { status: 404 });

/** What the browser itself asked the provider: the path and its `Sec-Fetch-Dest`. */
const asked: Array<{ readonly path: string; readonly dest: string | undefined }> = [];

const record = ({ headers, url = "" }: IncomingMessage) => {
  const dest = headers["sec-fetch-dest"];
  if (headers.host === "op.test" && /fedcm|web-identity/.test(url)) {
    asked.push({
      path: url.replace(/\?.*/, ""),
      dest: typeof dest === "string" ? dest : undefined,
    });
  }
};

const headersOf = (incoming: IncomingMessage): Headers => {
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) {
    if (value !== undefined) headers.set(name, String(value));
  }
  return headers;
};

const bodyOf = async (incoming: IncomingMessage) => {
  const chunks: Array<Uint8Array> = [];
  for await (const chunk of incoming) chunks.push(chunk);
  return Buffer.concat(chunks);
};

const listener = async (incoming: IncomingMessage, outgoing: ServerResponse): Promise<void> => {
  record(incoming);
  const { host = "" } = incoming.headers;
  const body = await bodyOf(incoming);
  const answer = await siteAt(host)(
    new Request(`https://${host}${incoming.url}`, {
      method: incoming.method ?? "GET",
      headers: headersOf(incoming),
      ...(body.length > 0 && { body }),
    }),
  );
  outgoing.setHeaders(answer.headers);
  outgoing.writeHead(answer.status);
  outgoing.end(Buffer.from(await answer.arrayBuffer()));
};

const serve = async () => {
  const directory = mkdtempSync(join(tmpdir(), "fedcm-browser-"));
  const [key, cert] = [join(directory, "key.pem"), join(directory, "cert.pem")];
  execFileSync(
    "openssl",
    `req -x509 -nodes -days 2 -newkey rsa:2048 -subj /CN=op.test -keyout ${key} -out ${cert}`.split(
      " ",
    ),
    { stdio: "ignore" },
  );
  const server = createServer(
    { key: readFileSync(key), cert: readFileSync(cert) },
    (item, options) => {
      listener(item, options).catch((error: unknown) => {
        console.error("fedcm-browser:", error);
        options.writeHead(500).end();
      });
    },
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return server;
};

// -----------------------------------------------------------------------------
// The browser
// -----------------------------------------------------------------------------

/** What the prompt offered, newest last. */
const prompts: Array<{ readonly type: string; readonly accounts: ReadonlyArray<string> }> = [];

const lastPrompt = () => prompts.at(-1);

/** Play the user, who picks the first account the prompt offers and closes an error. */
const answerPrompts = async (cdp: CDPSession): Promise<void> => {
  await cdp.send("FedCm.enable", { disableRejectionDelay: true });
  cdp.on("FedCm.dialogShown", ({ accounts, dialogId, dialogType }) => {
    prompts.push({
      type: dialogType,
      accounts: accounts.map(({ email, loginState }) => `${email} ${loginState}`),
    });
    const answered =
      dialogType === "AccountChooser"
        ? cdp.send("FedCm.selectAccount", { dialogId, accountIndex: 0 })
        : dialogType === "Error"
          ? cdp.send("FedCm.clickDialogButton", { dialogId, dialogButton: "ErrorGotIt" })
          : Promise.resolve();
    answered.catch((error: unknown) => console.error("fedcm-browser: prompt", error));
  });
};

/** Run `code`, an async function body, in the page; a rejection comes back as its name. */
const run = (page: Page, code: string): Promise<string | number | boolean> =>
  page.evaluate<string | number | boolean>(
    `(async () => { ${code} })().catch((error) => error.name)`,
  );

const ADA = `{ email: "${EMAIL}", password: "${PASSWORD}" }`;
const WHO = `
  const session = await client.getSession();
  return session._tag === "Some" ? session.value.user.name : "nobody";`;
/** A prompt of the page's own, whose token no client checks. */
const prompt = (clientId: string) => `
  await navigator.credentials.get({
    identity: { providers: [{
      configURL: "${OP}/fedcm/config.json", clientId: "${clientId}", params: { nonce: "n" },
    }] },
  });
  return "a token";`;

/** Mark the provider's one address verified, as following its email link would. */
const verifyEmail = () => {
  MutableHashMap.forEach(op.identifierRecords, (identifier, id) => {
    MutableHashMap.set(op.identifierRecords, id, { ...identifier, verified: true });
  });
};

const scenario = async (tab: Page, cdp: CDPSession): Promise<void> => {
  const step = async (name: string, check: () => Promise<void>) => {
    await check();
    await cdp.send("FedCm.resetCooldown");
    console.log(`PASSED      ${name}`);
  };
  const open = async (url: string) => {
    await tab.goto(url);
    await tab.waitForFunction("window.client !== undefined");
  };
  /** Run `code` in the page and return the `Set-Login` that answered the call it makes to `path`. */
  const loginStatus = async (path: string, code: string) => {
    const answered = tab.waitForResponse((answer) => answer.url() === `${OP}${path}`);
    assert.equal(await run(tab, `${code} return "done";`), "done");
    return (await answered).headers()["set-login"];
  };

  await step("signing up at the provider sends Set-Login: logged-in", async () => {
    await open(OP);
    const code = `await client.signUp({ ...${ADA}, name: "Ada" });`;
    assert.equal(await loginStatus("/users", code), "logged-in");
    verifyEmail();
  });

  await step("a page can't call the FedCM endpoints itself", async () => {
    assert.equal(await run(tab, `return (await fetch("/fedcm/accounts")).status`), 400);
    asked.length = 0;
  });

  await step("a click signs the user in to the client", async () => {
    await open(RP);
    assert.equal(await run(tab, "return client.fedCm.isSupported()"), true);
    assert.equal(await run(tab, WHO), "nobody");
    await tab.evaluate(`document.querySelector("button").onclick = () => {
      window.signedIn = client.fedCm.signIn().then(({ type }) => type, (error) => String(error));
    }`);
    await tab.click("button");
    assert.equal(await run(tab, "return await window.signedIn"), "signed-in");
    assert.equal(await run(tab, WHO), "Ada");
    assert.deepEqual(lastPrompt(), { type: "AccountChooser", accounts: [`${EMAIL} SignUp`] });
  });

  await step("the browser asked every endpoint as webidentity", async () => {
    assert.deepEqual([...new Set(asked.map(({ path }) => path))].toSorted(), [
      "/.well-known/web-identity",
      "/fedcm/accounts",
      "/fedcm/assertion",
      "/fedcm/client-metadata",
      "/fedcm/config.json",
    ]);
    assert.deepEqual([...new Set(asked.map(({ dest }) => dest))], ["webidentity"]);
  });

  await step("the next sign-in knows the client is approved", async () => {
    assert.equal(
      await run(tab, `return (await client.fedCm.signIn({ mode: "passive" })).type`),
      "signed-in",
    );
    assert.deepEqual(lastPrompt()?.accounts, [`${EMAIL} SignIn`]);
  });

  await step("another client's id gets no token on this origin", async () => {
    assert.equal(await run(tab, prompt("other")), "IdentityCredentialError");
  });

  await step("disconnecting makes the browser disclose again", async () => {
    const [account] = [...MutableHashMap.keys(op.usersById)];
    const disconnect = `
      await IdentityCredential.disconnect({
        configURL: "${OP}/fedcm/config.json", clientId: "rp", accountHint: "${account}",
      });
      return "disconnected";`;
    assert.equal(await run(tab, disconnect), "disconnected");
    assert.equal(await run(tab, prompt("rp")), "a token");
    assert.deepEqual(lastPrompt()?.accounts, [`${EMAIL} SignUp`]);
  });

  await step("signing out at the provider ends FedCM's offers", async () => {
    await open(OP);
    assert.equal(await loginStatus("/sessions/current", "await client.signOut();"), "logged-out");
    await open(RP);
    asked.length = 0;
    assert.equal(await run(tab, prompt("rp")), "NetworkError");
    // Told the user signed out, the browser doesn't ask who is signed in.
    assert.equal(
      asked.some(({ path }) => path === "/fedcm/accounts"),
      false,
    );
  });

  await step("signing in there brings them back", async () => {
    await open(OP);
    assert.equal(await loginStatus("/sessions", `await client.signIn(${ADA});`), "logged-in");
    await open(RP);
    assert.equal(await run(tab, prompt("rp")), "a token");
  });
};

const server = await serve();
const address = server.address();
assert(address !== null && typeof address !== "string");
const { port } = address;
const executablePath = process.env["CHROMIUM_PATH"];
const browser = await chromium.launch({
  ...(executablePath === undefined ? { channel: "chrome" } : { executablePath }),
  args: [
    `--host-resolver-rules=MAP *.test 127.0.0.1:${port}`,
    "--ignore-certificate-errors",
    "--no-proxy-server",
  ],
});
try {
  console.log(`Chromium ${browser.version()}`);
  const context = await browser.newContext();
  const tab = await context.newPage();
  tab.setDefaultTimeout(20_000);
  const cdp = await context.newCDPSession(tab);
  await answerPrompts(cdp);
  await scenario(tab, cdp);
} finally {
  await browser.close();
  server.close();
  server.closeAllConnections();
}
console.log("\nfedcm-browser: every step passes");
