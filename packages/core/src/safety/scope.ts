import type { BackendKind } from "../schemas/stack.js";
import { isLoopbackHostname, type Target } from "../schemas/target.js";

export class ScopeViolationError extends Error {
  override readonly name = "ScopeViolationError";
  constructor(
    readonly url: string,
    readonly reason: string,
  ) {
    super(`Blocked by scope guard: ${url} (${reason})`);
  }
}

export type BackendAdmission =
  { admitted: true; origin: string } | { admitted: false; reason: string };

/**
 * Hosted backends we know how to recognize, as exact host shapes (no wildcards beyond the ID):
 * - Supabase: `<ref>.supabase.co|in`, refs are lowercase alphanumerics;
 * - Lovable Cloud (Supabase run by Lovable): `c--<project uuid>-<env>.lovable.cloud`, e.g.
 *   `c--00000000-0000-0000-0000-000000000000-prod.lovable.cloud`.
 */
export const HOSTED_BACKENDS: Partial<Record<BackendKind, readonly RegExp[]>> = {
  supabase: [
    /^[a-z0-9]{6,40}\.supabase\.(co|in)$/,
    /^c--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[a-z]{2,12}\.lovable\.cloud$/,
  ],
};

/**
 * The scope allowlist (DESIGN §2): the verified origin plus backends discovered from that
 * origin's own bundle. Every outbound request is checked here before it is sent.
 */
export class ScopeGuard {
  readonly #target: Target;
  readonly #allowed = new Set<string>();

  constructor(target: Target) {
    this.#target = target;
    this.#allowed.add(target.origin);
  }

  get allowedOrigins(): readonly string[] {
    return [...this.#allowed];
  }

  /** Returns why a URL is out of scope, or undefined if it is allowed. */
  check(input: string | URL): string | undefined {
    let url: URL;
    try {
      url = new URL(input);
    } catch {
      return "not a valid URL";
    }
    if (url.protocol !== "http:" && url.protocol !== "https:")
      return `scheme ${url.protocol} not allowed`;
    if (url.username !== "" || url.password !== "") return "credentials in URL";
    if (!this.#allowed.has(url.origin)) return `origin ${url.origin} is not in scope`;
    return undefined;
  }

  assertAllowed(input: string | URL): URL {
    const reason = this.check(input);
    if (reason !== undefined) throw new ScopeViolationError(String(input), reason);
    return new URL(input);
  }

  /**
   * Backend discovery rule (DESIGN §2.1): a backend found in the bundle is admitted only if it is
   * a known hosted backend over https, or if both the target and the backend are loopback.
   */
  admitBackend(kind: BackendKind, origin: string): BackendAdmission {
    let url: URL;
    try {
      url = new URL(origin);
    } catch {
      return { admitted: false, reason: "not a valid URL" };
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return { admitted: false, reason: `scheme ${url.protocol} not allowed` };
    }
    if (url.username !== "" || url.password !== "")
      return { admitted: false, reason: "credentials in URL" };

    const backendIsLoopback = isLoopbackHostname(url.hostname);
    if (backendIsLoopback) {
      if (!this.#target.isLoopback) {
        return {
          admitted: false,
          reason: "a public target cannot bring a loopback backend into scope",
        };
      }
    } else {
      const patterns = HOSTED_BACKENDS[kind];
      if (patterns === undefined)
        return { admitted: false, reason: `no hosted-backend rule for ${kind}` };
      if (!patterns.some((p) => p.test(url.hostname))) {
        return { admitted: false, reason: `${url.hostname} is not a recognized ${kind} host` };
      }
      if (url.protocol !== "https:")
        return { admitted: false, reason: "hosted backends must use https" };
    }

    this.#allowed.add(url.origin);
    return { admitted: true, origin: url.origin };
  }
}
