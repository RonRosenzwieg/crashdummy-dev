import type { HttpResponse } from "@crashdummy/core";

/**
 * True when a response is an HTML page. SPA hosts (Lovable, Netlify, Vercel) answer every unknown
 * path with index.html and a 200, so a 200 alone never proves that a file exists.
 */
export function looksLikeHtml(response: Pick<HttpResponse, "headers" | "body">): boolean {
  const type = response.headers.get("content-type") ?? "";
  return /\bhtml\b/i.test(type) || /^\s*</.test(response.body);
}

/** Same-origin http(s) URL, resolved against `base`; undefined for data:, foreign or bad URLs. */
export function sameOriginUrl(ref: string, base: string, origin: string): URL | undefined {
  try {
    const url = new URL(ref, base);
    return url.origin === origin ? url : undefined;
  } catch {
    return undefined;
  }
}
