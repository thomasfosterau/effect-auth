/**
 * Test support: present a request the way a same-origin browser page does,
 * with `Sec-Fetch-Site: same-origin`, unless it already names where it came
 * from. `Http.make` refuses a cookie-bearing write with no origin signal, so
 * suites that exercise the endpoints rather than the CSRF gate send one.
 */
const sameOriginRequest = (request: Request): Request => {
  const { headers } = request;
  if (headers.has("sec-fetch-site") || headers.has("origin") || headers.has("referer")) {
    return request;
  }
  const out = new Request(request);
  out.headers.set("sec-fetch-site", "same-origin");
  return out;
};

/** {@link sameOriginRequest} in front of a Web handler. */
export const asSameOriginBrowser =
  <A extends ReadonlyArray<unknown>>(
    handler: (request: Request, ...rest: A) => Promise<Response>,
  ): ((request: Request, ...rest: A) => Promise<Response>) =>
  (request, ...rest) =>
    handler(sameOriginRequest(request), ...rest);
