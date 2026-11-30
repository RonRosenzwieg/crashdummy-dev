import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { resolveTxt as dnsResolveTxt } from "node:dns/promises";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { dirname } from "node:path";
import { z } from "zod";
import { systemClock, type Clock } from "../clock.js";
import { CLI_COMMAND } from "../version.js";
import { ScopedHttp } from "../http/scoped-http.js";
import { nodeTransport, type Transport } from "../http/transport.js";
import type { OwnershipMethod } from "../schemas/report.js";
import type { Target } from "../schemas/target.js";
import { AuditLog, type AuditSink } from "./audit.js";
import { RateLimiter, RequestBudget } from "./budget.js";
import { KillSwitch } from "./kill-switch.js";
import { ScopeGuard } from "./scope.js";

/**
 * Ownership verification (DESIGN §2.1). The verifier issues a random challenge for an origin;
 * the target proves ownership by publishing exactly that token. Only `verifyOwnership()` can
 * mint a `VerifiedTarget`, and `runScan()` refuses anything else.
 */

export const VERIFY_META_NAME = "crashdummy-verify";
export const WELL_KNOWN_PATH = "/.well-known/crashdummy.txt";
export const DNS_TXT_PREFIX = "crashdummy-verify=";
export const VERIFICATION_TTL_MS = 15 * 60_000;
export const OWNERSHIP_CHECK_ID = "ownership";

const TOKEN_PATTERN = /^cd-verify-[0-9a-f]{32}$/;

export const Challenge = z
  .object({
    origin: z.string(),
    token: z.string().regex(TOKEN_PATTERN),
    createdAt: z.iso.datetime(),
  })
  .strict();
export type Challenge = z.infer<typeof Challenge>;

export interface ChallengeStore {
  get(origin: string): Promise<Challenge | undefined>;
  put(challenge: Challenge): Promise<void>;
}

export class MemoryChallengeStore implements ChallengeStore {
  readonly #byOrigin = new Map<string, Challenge>();
  get(origin: string): Promise<Challenge | undefined> {
    return Promise.resolve(this.#byOrigin.get(origin));
  }
  put(challenge: Challenge): Promise<void> {
    this.#byOrigin.set(challenge.origin, challenge);
    return Promise.resolve();
  }
}

const ChallengeFile = z.record(z.string(), Challenge);

/** Challenges in a JSON file, readable only by the current user (mode 0600). */
export class FileChallengeStore implements ChallengeStore {
  constructor(readonly path: string) {}

  #read(): Record<string, Challenge> {
    try {
      return ChallengeFile.parse(JSON.parse(readFileSync(this.path, "utf8")));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return {};
      throw err;
    }
  }

  get(origin: string): Promise<Challenge | undefined> {
    return Promise.resolve(this.#read()[origin]);
  }

  put(challenge: Challenge): Promise<void> {
    const all = { ...this.#read(), [challenge.origin]: challenge };
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path, `${JSON.stringify(all, null, 2)}\n`, { mode: 0o600 });
    return Promise.resolve();
  }
}

/**
 * CI enrollment (PR #50 review): the app publishes a challenge *derived* from a private
 * enrollment secret, `cd-verify-` + HMAC-SHA256(secret, origin). CI holds only the secret and
 * re-derives the challenge, so anyone who reads the published token still can't produce the
 * secret, and a public token is never accepted as proof by itself.
 */
const ENROLLMENT_SECRET = /^cd-enroll-[0-9a-f]{64}$/;

export function generateEnrollmentSecret(): string {
  return `cd-enroll-${randomBytes(32).toString("hex")}`;
}

export function isEnrollmentSecret(value: string): boolean {
  return ENROLLMENT_SECRET.test(value);
}

/** The challenge an enrolled app publishes for `origin`; throws for a malformed secret. */
export function deriveChallengeToken(secret: string, origin: string): string {
  if (!isEnrollmentSecret(secret)) throw new Error("not a Crash Dummy enrollment secret");
  return `cd-verify-${createHmac("sha256", secret).update(origin).digest("hex").slice(0, 32)}`;
}

export function generateChallengeToken(): string {
  return `cd-verify-${randomBytes(16).toString("hex")}`;
}

/** Returns the existing challenge for the origin, or issues a new one. Idempotent on purpose. */
export async function issueChallenge(
  target: Target,
  store: ChallengeStore,
  clock: Clock = systemClock,
): Promise<Challenge> {
  const existing = await store.get(target.origin);
  if (existing) return existing;
  const challenge: Challenge = {
    origin: target.origin,
    token: generateChallengeToken(),
    createdAt: clock.wallTime().toISOString(),
  };
  await store.put(challenge);
  return challenge;
}

/** How to publish the token, written so a coding agent can apply it directly. */
export function ownershipInstructions(challenge: Challenge): string {
  const host = new URL(challenge.origin).hostname;
  return [
    `Prove you own ${challenge.origin} with ONE of these, then run the scan again:`,
    `  1. Add to the <head> of your home page: <meta name="${VERIFY_META_NAME}" content="${challenge.token}">`,
    `  2. Serve ${challenge.origin}${WELL_KNOWN_PATH} containing exactly: ${challenge.token}`,
    `  3. Add a DNS TXT record on ${host}: ${DNS_TXT_PREFIX}${challenge.token}`,
  ].join("\n");
}

export interface VerifiedTarget {
  readonly target: Target;
  readonly method: OwnershipMethod;
  readonly verifiedAt: string;
}

/** Module-private registry of genuine verifications. A look-alike object is not in here. */
const minted = new WeakSet<VerifiedTarget>();

export interface VerificationAttempt {
  method: OwnershipMethod;
  outcome: "matched" | "missing" | "mismatch" | "unreachable" | "skipped";
  detail?: string;
}

export class OwnershipNotVerifiedError extends Error {
  override readonly name = "OwnershipNotVerifiedError";
  constructor(
    message: string,
    readonly attempts: readonly VerificationAttempt[] = [],
    readonly instructions?: string,
  ) {
    super(instructions ? `${message}\n${instructions}` : message);
  }
}

export interface VerifyOptions {
  store: ChallengeStore;
  transport?: Transport;
  clock?: Clock;
  resolveTxt?: (hostname: string) => Promise<string[][]>;
  /** Default: all three, in this order. */
  methods?: readonly OwnershipMethod[];
  auditSinks?: readonly AuditSink[];
}

const VERIFY_MAX_BODY = 512 * 1024;

export async function verifyOwnership(
  target: Target,
  options: VerifyOptions,
): Promise<VerifiedTarget> {
  const clock = options.clock ?? systemClock;
  const challenge = await options.store.get(target.origin);
  if (challenge === undefined) {
    throw new OwnershipNotVerifiedError(
      `No challenge has been issued for ${target.origin}. Run \`${CLI_COMMAND} verify init ${target.origin}\` first.`,
    );
  }

  // Verification requests get their own tiny, audited, origin-only client.
  const audit = new AuditLog(`verify:${target.origin}`, options.auditSinks ?? [], clock);
  const http = new ScopedHttp(
    {
      guard: new ScopeGuard(target),
      audit,
      scanBudget: new RequestBudget(8, "scan"),
      limiter: new RateLimiter(5, clock),
      kill: new KillSwitch(),
      transport: options.transport ?? nodeTransport,
      clock,
    },
    OWNERSHIP_CHECK_ID,
  );

  const attempts: VerificationAttempt[] = [];
  const methods = options.methods ?? (["well-known", "meta-tag", "dns-txt"] as const);
  try {
    for (const method of methods) {
      const attempt = await tryMethod(
        method,
        target,
        challenge.token,
        http,
        options.resolveTxt ?? dnsResolveTxt,
      );
      attempts.push(attempt);
      if (attempt.outcome === "matched") {
        const verified: VerifiedTarget = Object.freeze({
          target: Object.freeze({ ...target }),
          method,
          verifiedAt: clock.wallTime().toISOString(),
        });
        minted.add(verified);
        return verified;
      }
    }
  } finally {
    await audit.close();
  }
  throw new OwnershipNotVerifiedError(
    `Could not verify ownership of ${target.origin}.`,
    attempts,
    ownershipInstructions(challenge),
  );
}

async function tryMethod(
  method: OwnershipMethod,
  target: Target,
  token: string,
  http: ScopedHttp,
  resolveTxt: (hostname: string) => Promise<string[][]>,
): Promise<VerificationAttempt> {
  try {
    switch (method) {
      case "well-known": {
        const res = await http.request({
          url: new URL(WELL_KNOWN_PATH, target.origin),
          maxBodyBytes: VERIFY_MAX_BODY,
        });
        if (res.status !== 200) return { method, outcome: "missing", detail: `HTTP ${res.status}` };
        const lines = res.body.split(/\r?\n/).map((l) => l.trim());
        const found = lines.some(
          (l) => tokensEqual(l, token) || tokensEqual(l, `${DNS_TXT_PREFIX}${token}`),
        );
        return { method, outcome: found ? "matched" : "mismatch" };
      }
      case "meta-tag": {
        const res = await http.request({
          url: new URL("/", target.origin),
          maxBodyBytes: VERIFY_MAX_BODY,
        });
        if (res.status !== 200) return { method, outcome: "missing", detail: `HTTP ${res.status}` };
        const contents = findMetaContents(res.body, VERIFY_META_NAME);
        if (contents.length === 0) return { method, outcome: "missing" };
        return {
          method,
          outcome: contents.some((c) => tokensEqual(c.trim(), token)) ? "matched" : "mismatch",
        };
      }
      case "dns-txt": {
        if (target.isLoopback || isIP(target.hostname.replace(/^\[|\]$/g, "")) !== 0) {
          return { method, outcome: "skipped", detail: "no DNS for loopback or IP targets" };
        }
        const records = (await resolveTxt(target.hostname)).map((chunks) => chunks.join(""));
        const found = records.some((r) => tokensEqual(r.trim(), `${DNS_TXT_PREFIX}${token}`));
        return { method, outcome: found ? "matched" : records.length > 0 ? "mismatch" : "missing" };
      }
    }
  } catch (err) {
    return {
      method,
      outcome: "unreachable",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

function tokensEqual(candidate: string, token: string): boolean {
  const a = Buffer.from(candidate);
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Extracts `content` from every `<meta name="…">` with the given name, in any attribute order. */
export function findMetaContents(html: string, name: string): string[] {
  const contents: string[] = [];
  for (const tag of html.match(/<meta\b[^>]*>/gi) ?? []) {
    const attrs = new Map<string, string>();
    for (const m of tag.matchAll(/([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) {
      attrs.set((m[1] ?? "").toLowerCase(), m[2] ?? m[3] ?? m[4] ?? "");
    }
    const content = attrs.get("content");
    if (attrs.get("name")?.toLowerCase() === name && content !== undefined) contents.push(content);
  }
  return contents;
}

/**
 * The gate (DESIGN §2): throws unless `verified` was minted by `verifyOwnership()`, matches the
 * scan's origin and is fresh.
 */
export function assertVerified(
  verified: VerifiedTarget,
  origin: string,
  clock: Clock = systemClock,
): void {
  if (!minted.has(verified)) {
    throw new OwnershipNotVerifiedError(
      "Refusing to scan: this target was not verified by verifyOwnership().",
    );
  }
  if (verified.target.origin !== origin) {
    throw new OwnershipNotVerifiedError(
      `Refusing to scan ${origin}: ownership was verified for ${verified.target.origin}, not this origin.`,
    );
  }
  const age = clock.wallTime().getTime() - Date.parse(verified.verifiedAt);
  if (age > VERIFICATION_TTL_MS) {
    throw new OwnershipNotVerifiedError(
      `Refusing to scan ${origin}: the ownership verification has expired. Verify again.`,
    );
  }
}
