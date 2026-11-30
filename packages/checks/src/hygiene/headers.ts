import { findingId, inputKey, type Check, type CheckContext, type Finding } from "@crashdummy/core";

/** The one input: the entry page recon loaded. */
const ENTRY_PAGE = inputKey("headers", "entry page");

export const HEADERS_CHECK_ID = "hygiene.security-headers";

export interface MissingHeader {
  name: string;
  /** A safe value to add. */
  value: string;
  why: string;
}

const CSP: MissingHeader = {
  name: "Content-Security-Policy",
  value: "default-src 'self'; frame-ancestors 'none' (plus your backend in connect-src)",
  why: "limits what an injected script can load or send",
};
const FRAMING: MissingHeader = {
  name: "X-Frame-Options",
  value: "DENY (or frame-ancestors 'none' in the CSP)",
  why: "stops other sites from framing the app to trick clicks (clickjacking)",
};
const NOSNIFF: MissingHeader = {
  name: "X-Content-Type-Options",
  value: "nosniff",
  why: "stops browsers from running uploads or text as scripts",
};
const HSTS: MissingHeader = {
  name: "Strict-Transport-Security",
  value: "max-age=31536000; includeSubDomains",
  why: "keeps browsers on HTTPS",
};

/**
 * The security headers the entry page is missing. Only headers that still change browser
 * behaviour count: Referrer-Policy is left out because browsers default to a safe policy now.
 * `Content-Security-Policy-Report-Only` does not count, it enforces nothing.
 */
export function missingSecurityHeaders(
  headers: Headers,
  html: string,
  https: boolean,
): MissingHeader[] {
  const csp = headers.get("content-security-policy") ?? "";
  const metaCsp = /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/i.test(
    html,
  );
  const xfo = (headers.get("x-frame-options") ?? "").trim().toUpperCase();
  const hsts = /max-age\s*=\s*"?([1-9]\d*)/i.test(headers.get("strict-transport-security") ?? "");

  const missing: MissingHeader[] = [];
  if (csp === "" && !metaCsp) missing.push(CSP);
  // frame-ancestors is ignored in a <meta> CSP, so only the header counts here.
  if (xfo !== "DENY" && xfo !== "SAMEORIGIN" && !/\bframe-ancestors\b/i.test(csp)) {
    missing.push(FRAMING);
  }
  if ((headers.get("x-content-type-options") ?? "").trim().toLowerCase() !== "nosniff") {
    missing.push(NOSNIFF);
  }
  if (https && !hsts) missing.push(HSTS);
  return missing;
}

/** Reads the headers recon already fetched. Sends no requests. */
export const securityHeadersCheck: Check = {
  id: HEADERS_CHECK_ID,
  title: "Security headers on the app",
  modes: ["passive", "full"],
  readsRecon: true, // judges recon's inputs: a recon gap makes it incomplete
  appliesTo: () => true,
  run(ctx: CheckContext): Promise<Finding[]> {
    const page = ctx.recon.html;
    if (page === undefined) {
      ctx.timeline.step("anonymous", "reads the response headers", {
        label: "has no entry page to read headers from",
        ok: false,
      });
      ctx.inconclusive("no entry page");
      return Promise.resolve([]);
    }
    const path = new URL(page.url).pathname;
    const missing = missingSecurityHeaders(
      page.headers,
      page.body,
      new URL(page.url).protocol === "https:",
    );
    if (missing.length === 0) {
      const event = ctx.timeline.step("anonymous", "reads the response headers", {
        label: "finds the security headers in place",
        detail: path,
      });
      // The runner keeps this only when recon's entry page was a real answer (`readsRecon`).
      ctx.verified(findingId(HEADERS_CHECK_ID, "response headers"), {
        observed: "every checked security header is set on the entry page",
        events: [event],
        inputs: [ENTRY_PAGE],
      });
      return Promise.resolve([]);
    }

    const names = missing.map((m) => m.name);
    const event = ctx.timeline.step("anonymous", "reads the response headers", {
      label: `finds ${String(missing.length)} security header${missing.length === 1 ? "" : "s"} missing`,
      detail: path,
      note: `missing: ${names.join(", ")}`,
      impact: true,
    });
    const list = missing.map((m) => `${m.name}: ${m.value}`).join("; ");
    const finding: Finding = {
      id: findingId(HEADERS_CHECK_ID, "response headers"),
      checkId: HEADERS_CHECK_ID,
      severity: "scratch",
      confidence: "confirmed",
      title: "Security headers are missing",
      plainEnglish: `Your app is served without ${names.join(", ")}. None of them is a hole by itself, but each one is a safety net browsers apply for free: ${missing.map((m) => m.why).join("; ")}.`,
      location: `response headers of ${path}`,
      evidence: { events: [event] },
      fix: {
        generic: `Add these response headers in your hosting config (vercel.json "headers", Netlify "_headers", your server or CDN): ${list}. Test the app after adding the CSP: it must allow your own backend in connect-src.`,
        prompts: {
          lovable: `Security fix: add these HTTP response headers to every page the app serves: ${list}. Make sure the Content-Security-Policy still allows the app's Supabase URL in connect-src so the app keeps working. Don't change anything else.`,
          cursor: `Add these response headers for all routes in the hosting config (vercel.json headers, netlify.toml / _headers, or the server middleware): ${list}. Include the Supabase project URL in the CSP connect-src, then load the app and check the console for CSP violations.`,
        },
        changes: missing.map((m) => ({ kind: "header" as const, name: m.name, hint: m.value })),
        verify: [`The response for ${path} includes ${names.join(", ")}.`],
      },
    };
    ctx.found(finding, [ENTRY_PAGE]);
    return Promise.resolve([finding]);
  },
};
