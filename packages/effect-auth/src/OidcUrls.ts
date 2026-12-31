import * as Option from "effect/Option";
import * as Record from "effect/Record";

/** `base` with `params` set on its query string, whatever it already carries. */
export const buildRedirect = (base: string, params: Record<string, string>): string => {
  const url = new URL(base);
  Record.toEntries(params).forEach(([key, value]) => {
    url.searchParams.set(key, value);
  });
  return url.toString();
};

/** The scheme, host and port of an http(s) `uri`; `None` for any other. */
export const webOrigin = (uri: string): Option.Option<string> =>
  URL.canParse(uri) && /^https?:$/.test(new URL(uri).protocol)
    ? Option.some(new URL(uri).origin)
    : Option.none();
