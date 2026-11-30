import type { HttpMethod, RequestAction } from "../schemas/evidence.js";

/**
 * Redaction helpers. Everything that leaves a check (timeline events, audit entries, findings)
 * passes through here. See DESIGN §2 "Data minimization" and §3.3.
 */

const KNOWN_SECRET_PREFIXES = [
  "sb_secret_",
  "sb_publishable_",
  "sk_live_",
  "sk_test_",
  "rk_live_",
  "rk_test_",
  "pk_live_",
  "pk_test_",
  "whsec_",
  "sk-proj-",
  "sk-ant-",
  "sk-or-",
  "sk-",
  "github_pat_",
  "ghp_",
  "gho_",
  "xoxb-",
  "xoxp-",
  "AKIA",
  "AIza",
  "re_",
  "eyJ",
] as const;

const VISIBLE_AFTER_PREFIX = 4;
const ELLIPSIS = "…";

/** Masks a secret as `sk_live_ab12…`: the known prefix plus four characters. */
export function maskSecret(value: string): string {
  const prefix = KNOWN_SECRET_PREFIXES.find((p) => value.startsWith(p)) ?? "";
  const visible = Math.min(VISIBLE_AFTER_PREFIX, Math.max(0, value.length - prefix.length - 4));
  return `${value.slice(0, prefix.length + visible)}${ELLIPSIS}`;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const INTEGER = /^-?\d+$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const JWT = /^eyJ[\w-]*\.[\w-]*\.[\w-]*$/;
const HEX = /^[0-9a-f]{16,}$/i;
const OPAQUE_TOKEN = /^(?=.*\d)(?=.*[A-Za-z])[\w-]{24,}$/;

/** Replaces an identifier-like value with a placeholder, or returns undefined if it isn't one. */
function identifierPlaceholder(value: string): string | undefined {
  if (UUID.test(value)) return ":uuid";
  if (INTEGER.test(value)) return ":id";
  if (EMAIL.test(value)) return ":email";
  if (JWT.test(value)) return ":token";
  if (HEX.test(value)) return ":hash";
  if (OPAQUE_TOKEN.test(value)) return ":token";
  return undefined;
}

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** `/rest/v1/tasks/8812` → `/rest/v1/tasks/:id`. Static segments are kept. */
export function templatePath(pathname: string): string {
  const segments = pathname.split("/").map((segment) => {
    if (segment === "") return segment;
    const decoded = safeDecode(segment);
    return identifierPlaceholder(decoded) ?? (decoded.length > 64 ? ":long" : segment);
  });
  const path = segments.join("/");
  return path.startsWith("/") ? path : `/${path}`;
}

const SENSITIVE_KEY =
  /^(api[-_]?key|key|token|access[-_]?token|refresh[-_]?token|id[-_]?token|secret|client[-_]?secret|password|passwd|pwd|auth|authorization|session|sessionid|jwt|code|signature|sig|otp)$/i;

/** Keys whose values describe the query's structure (columns, paging), not user data. */
const STRUCTURAL_KEYS = new Set([
  "select",
  "order",
  "limit",
  "offset",
  "page",
  "per_page",
  "columns",
  "on_conflict",
  "count",
]);

/** PostgREST operators, kept in templates so `id=eq.8812` becomes `id=eq.:id`. */
const POSTGREST_OPERATOR =
  /^((?:not\.)?(?:eq|neq|gt|gte|lt|lte|like|ilike|match|imatch|is|in|cs|cd|ov|sl|sr|nxr|nxl|adj|fts|plfts|phfts|wfts))\.(.*)$/s;

const LITERALS = new Set(["true", "false", "null", "*"]);

function templateValue(value: string): string {
  const op = POSTGREST_OPERATOR.exec(value);
  if (op) return `${op[1] ?? ""}.${templateValue(op[2] ?? "")}`;
  if (LITERALS.has(value.toLowerCase())) return value;
  return identifierPlaceholder(value) ?? ":value";
}

export const REDACTED = "[redacted]";

/**
 * Redacts query params for the timeline. Sensitive keys become `[redacted]`, structural keys
 * are kept (truncated), and every other value is replaced by a placeholder. Conservative on
 * purpose: `name=eq.John` becomes `name=eq.:value`.
 */
export function redactParams(params: URLSearchParams): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of params) {
    let redacted: string;
    if (SENSITIVE_KEY.test(key)) redacted = REDACTED;
    else if (STRUCTURAL_KEYS.has(key.toLowerCase())) redacted = value.slice(0, 200);
    else redacted = templateValue(value);
    // Repeated keys are joined, so nothing is silently dropped.
    out[key] = out[key] === undefined ? redacted : `${out[key]},${redacted}`.slice(0, 200);
  }
  return out;
}

/**
 * Redacts a URL for the audit log. The audit log keeps the real path (it is our accountability
 * record of what we sent), but sensitive query values and JWT-looking segments are removed.
 */
/** A storage object URL: the bucket is kept, the object path (user folders, file names) is not. */
const STORAGE_OBJECT =
  /^(\/storage\/v1\/object\/(?:(?:sign|public|authenticated|info)\/)?[\w.-]+)\/.+$/;
const CONTAINS_EMAIL = /[^\s@/]+@[^\s@/]+\.[^\s@/]+/;

/**
 * A value that is a credential or a capability (a JWT, an opaque or long hex token, e.g. a
 * public-link token) or holds an email. PostgREST operators (`eq.`) are looked through.
 */
function secretOrPersonal(raw: string): boolean {
  const value = raw.replace(/^[a-z]+\./, "");
  if (UUID.test(value)) return false; // an identifier, not a secret
  return (
    JWT.test(value) ||
    OPAQUE_TOKEN.test(value) ||
    (HEX.test(value) && value.length >= 32) ||
    CONTAINS_EMAIL.test(value)
  );
}

/**
 * The URL as the audit log stores it (DESIGN §2.2.6): the real path for debugging, minus anything
 * secret or personal. In the path, credentials, capability tokens (a public-link token in
 * `/s/<token>`) and emails become placeholders, and a storage object keeps only its bucket. In the
 * query, parameter names stay but values become kinds (`id=eq.:uuid`, `name=eq.:value`), except
 * structural ones (`select`, `order`, `limit`…): a function argument or a filter value never
 * reaches the audit, whatever it holds.
 */
export function redactUrlForAudit(input: string | URL): string {
  const url = new URL(input);
  const query = new URLSearchParams();
  for (const [key, value] of url.searchParams) {
    if (SENSITIVE_KEY.test(key)) query.append(key, REDACTED);
    else if (STRUCTURAL_KEYS.has(key.toLowerCase())) query.append(key, value.slice(0, 200));
    else query.append(key, templateValue(value));
  }
  url.search = query.toString();
  const storage = STORAGE_OBJECT.exec(url.pathname);
  url.pathname =
    storage?.[1] !== undefined
      ? `${storage[1]}/:path`
      : url.pathname
          .split("/")
          .map((s) => {
            const decoded = safeDecode(s);
            if (EMAIL.test(decoded)) return ":email";
            return secretOrPersonal(decoded) ? ":token" : s;
          })
          .join("/");
  url.username = "";
  url.password = "";
  url.hash = "";
  return url.toString();
}

/** The request shape stored in a timeline event. */
export function describeRequest(method: HttpMethod, input: string | URL): RequestAction {
  const url = new URL(input);
  return {
    kind: "request",
    method,
    origin: url.origin,
    pathTemplate: templatePath(url.pathname),
    params: redactParams(url.searchParams),
  };
}

/** Truncates and scrubs a free-text note so it fits the evidence schema. */
export function safeNote(note: string, max = 200): string {
  const scrubbed = note
    .replace(/eyJ[\w-]*\.[\w-]*\.[\w-]*/g, (jwt) => maskSecret(jwt))
    .replace(/[^\s@]+@[^\s@]+\.[^\s@]+/g, ":email");
  return scrubbed.length > max ? `${scrubbed.slice(0, max - 1)}${ELLIPSIS}` : scrubbed;
}
