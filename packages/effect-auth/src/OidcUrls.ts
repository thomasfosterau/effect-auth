import * as R from "effect/Record";

/** `base` with `params` set on its query string, whatever it already carries. */
export const buildRedirect = (base: string, params: Record<string, string>): string => {
  const url = new URL(base);
  R.toEntries(params).forEach(([key, value]) => {
    url.searchParams.set(key, value);
  });
  return url.toString();
};
