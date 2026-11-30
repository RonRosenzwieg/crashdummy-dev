import {
  findingId,
  inputKey,
  type Check,
  type CheckContext,
  type Finding,
  type HttpResponse,
} from "@crashdummy/core";
import { judgedRequest, recordInconclusive } from "../judge.js";

export const CORS_CHECK_ID = "hygiene.cors";

/** A reserved `.invalid` origin (RFC 2606): it can never belong to anyone. */
export const PROBE_ORIGIN = "https://cors-probe.crashdummy.invalid";

/**
 * One request to the app's own origin, sent as if from an unknown website. Reports CORS that
 * reflects any origin *with credentials*. `*` without credentials is normal for public files.
 *
 * Severity is Dent, confidence "likely": on a static frontend that keeps its session in
 * localStorage (the Supabase default) this changes little, but the same config in front of a
 * cookie-authenticated API lets any website read signed-in users' data. The authz milestone can
 * confirm it; until then it doesn't move the Safety Rating.
 */
/** The response trusts the probe origin with credentials: the finding's whole evidence. */
function trustsProbe(response: HttpResponse): boolean {
  const allowOrigin = response.headers.get("access-control-allow-origin")?.trim();
  const credentials =
    response.headers.get("access-control-allow-credentials")?.trim().toLowerCase() === "true";
  return allowOrigin === PROBE_ORIGIN && credentials;
}

export const corsCheck: Check = {
  id: CORS_CHECK_ID,
  title: "CORS trusts any website",
  modes: ["passive", "full"],
  maxRequests: 2, // one retry if the answer can't be judged
  appliesTo: () => true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    // Reflection with credentials is evidence on any status: never retried away (PR #35 review 3).
    const judged = await judgedRequest(
      ctx,
      { url: ctx.target.url, headers: { origin: PROBE_ORIGIN }, followRedirects: false },
      { evidence: trustsProbe, ignoresBody: true },
    );
    if (judged.response === undefined) {
      recordInconclusive(ctx, "anonymous", judged, "the app trusts an unknown website");
      return [];
    }
    const response = judged.response;
    // Headers seen are evidence whatever the status: a 503 that reflects the origin with
    // credentials still does (PR #35 review). Only their absence on an error page proves nothing.
    const trusted = trustsProbe(response);
    if (!trusted && judged.observation === "inconclusive") {
      recordInconclusive(ctx, "anonymous", judged, "the app trusts an unknown website");
      return [];
    }

    if (!trusted) {
      const event = ctx.timeline.request("anonymous", response, {
        label: "sends a request from an unknown website and is not trusted",
        hashBody: false,
      });
      ctx.verified(findingId(CORS_CHECK_ID, ctx.target.origin), {
        observed: `a request from an unknown origin got ${String(response.status)} without credentialed CORS for it`,
        events: [event],
        inputs: [inputKey("cors", ctx.target.url)],
      });
      return [];
    }

    const path = new URL(response.url).pathname;
    const event = ctx.timeline.request("anonymous", response, {
      label: "sends a request from an unknown website and is trusted, with credentials",
      note: "Access-Control-Allow-Origin echoes the caller; Allow-Credentials: true",
      hashBody: false,
      impact: true,
    });
    const finding: Finding = {
      id: findingId(CORS_CHECK_ID, ctx.target.origin),
      checkId: CORS_CHECK_ID,
      severity: "dent",
      confidence: "likely",
      title: "CORS trusts any website, with credentials",
      plainEnglish:
        "Your app's server tells browsers that any website may call it with the visitor's cookies. If anything on this domain uses cookie-based sign-in, a malicious site a signed-in user visits can read their data. Only your own domains should be trusted.",
      location: `CORS on ${ctx.target.origin}${path}`,
      evidence: { events: [event] },
      fix: {
        generic:
          "Stop echoing the request's Origin header. Allow a fixed list of your own origins, or none for a static frontend, and only send Access-Control-Allow-Credentials: true for those origins.",
        prompts: {
          lovable:
            "Security fix: the server reflects any Origin in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true. Replace that with an allowlist of the app's own domains (or remove the CORS headers if nothing cross-origin needs them). Don't change anything else.",
          cursor:
            "Find the CORS config (server middleware, edge function, hosting headers) that copies the request Origin into Access-Control-Allow-Origin with credentials. Replace it with an explicit allowlist of our own origins, and send Allow-Credentials only for those. Add a test that an unknown Origin gets no CORS headers.",
        },
        changes: [
          {
            kind: "header",
            name: "Access-Control-Allow-Origin",
            hint: "an allowlist of your own origins, never the request's Origin",
          },
          {
            kind: "header",
            name: "Access-Control-Allow-Credentials",
            hint: "only for allowlisted origins",
          },
        ],
        verify: [
          `A request to ${ctx.target.origin}${path} with "Origin: ${PROBE_ORIGIN}" gets no Access-Control-Allow-Origin header.`,
        ],
      },
    };
    ctx.found(finding, [inputKey("cors", ctx.target.url)]);
    return [finding];
  },
};
