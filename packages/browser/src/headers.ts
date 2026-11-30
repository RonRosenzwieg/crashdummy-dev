import { decodeJwt } from "@crashdummy/recon";

/** Hop-by-hop and transport headers: the scoped client's transport sets its own. */
const NOISE = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "accept-encoding",
  "user-agent",
  "referer",
]);

/** Headers that carry a session. Kept apart from recordings (DESIGN §3.1.1). */
export const SESSION_HEADERS = new Set(["authorization", "cookie", "proxy-authorization"]);

/** Browser request headers fit to resend through the scoped client. */
export function forwardableHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => {
      const n = name.toLowerCase();
      return !n.startsWith(":") && !n.startsWith("sec-") && !NOISE.has(n);
    }),
  );
}

/** Forwardable headers without the session ones: what a recorded read keeps. */
export function recordableHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(forwardableHeaders(headers)).filter(
      ([name]) => !SESSION_HEADERS.has(name.toLowerCase()),
    ),
  );
}

export interface SessionSignal {
  /** Session headers to replay as this dummy. In memory only. */
  headers: Record<string, string>;
  /** The JWT `sub`, when the session is a bearer JWT. */
  userId?: string;
}

/**
 * Whether a request carries a signed-in session, and which headers do. Stack-agnostic:
 * - a bearer JWT with a `sub` (Supabase, Firebase, Auth0, Clerk…); a JWT without one is a
 *   public key, like Supabase's anon key;
 * - an opaque bearer token that isn't the public `apikey`;
 * - cookies whose names weren't there before the sign-in form was submitted.
 */
export function sessionSignal(
  headers: Record<string, string>,
  cookiesBeforeSignIn: ReadonlySet<string>,
): SessionSignal | undefined {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const out: Record<string, string> = {};
  let userId: string | undefined;

  const bearer = /^Bearer\s+(\S+)$/i.exec(lower.authorization ?? "")?.[1];
  if (bearer !== undefined && lower.authorization !== undefined) {
    const jwt = decodeJwt(bearer);
    const sub = jwt?.payload.sub;
    if (jwt !== undefined && typeof sub === "string" && sub !== "") {
      out.authorization = lower.authorization;
      userId = sub;
    } else if (jwt === undefined && bearer !== lower.apikey) {
      out.authorization = lower.authorization;
    }
  }

  const cookie = lower.cookie ?? "";
  const names = cookie
    .split(";")
    .map((c) => c.split("=")[0]?.trim() ?? "")
    .filter((n) => n !== "");
  if (names.some((n) => !cookiesBeforeSignIn.has(n))) out.cookie = cookie;

  if (Object.keys(out).length === 0) return undefined;
  return userId === undefined ? { headers: out } : { headers: out, userId };
}
