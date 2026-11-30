import type { Clock } from "./clock.js";
import type { ScopedHttp } from "./http/scoped-http.js";
import type { BackendAdmission } from "./safety/scope.js";
import type { CheckMeta } from "./schemas/check.js";
import type { TimelineEvent } from "./schemas/evidence.js";
import type { Finding } from "./schemas/finding.js";
import type { Accounts, Credentials, Mode } from "./schemas/scan-config.js";
import type { BackendKind, StackFingerprint } from "./schemas/stack.js";
import type { Target } from "./schemas/target.js";
import type { CheckTimeline } from "./timeline.js";

/** A bundle file the recon phase collected. In memory only; never persisted. */
export interface CollectedAsset {
  path: string;
  url: string;
  contentType: string;
  body: string;
}

/** A backend admitted into scope, with its public key. In memory only. */
export interface RuntimeBackend {
  kind: BackendKind;
  origin: string;
  /** The public (anon / publishable) key from the bundle, if any. */
  publicKey?: string;
}

/** What recon hands to the checks. `stack` is the serializable part that goes into the report. */
export interface ReconData {
  stack: StackFingerprint;
  /** The entry HTML, in memory only. */
  html?: { url: string; status: number; headers: Headers; body: string };
  assets: CollectedAsset[];
  backends: RuntimeBackend[];
  /** Inputs recon couldn't fetch (a script answering 503…), as reasons: the scan is incomplete. */
  inconclusive?: string[];
}

export interface BaseContext {
  scanId: string;
  mode: Mode;
  target: Target;
  http: ScopedHttp;
  timeline: CheckTimeline;
  signal: AbortSignal;
  clock: Clock;
}

/** What a check observed when it re-verified a finding id (see `CheckContext.verified`). */
export interface Proof {
  /** A fixed sentence with statuses and counts only: never a raw path, value or identifier. */
  observed: string;
  /** The timeline frames that show it, as returned by `ctx.timeline`. */
  events: readonly TimelineEvent[];
  /** The inputs it covers, as `inputKey(…)`s: the same keys `found` uses for that input. */
  inputs: readonly string[];
}

export interface ReconContext extends BaseContext {
  /** Applies the backend discovery rule (DESIGN §2.1) and, if admitted, adds the origin to scope. */
  admitBackend(kind: BackendKind, origin: string): BackendAdmission;
  /**
   * What recon has collected so far, handed over as it goes: if recon then stops (its timeout,
   * the budget), the checks still judge these inputs, and the rating stays incomplete (PR #35).
   */
  collected?(partial: ReconData): void;
}

export type DummyActor = "dummyA" | "dummyB";

/** A read the app sent while signed in as a dummy. In memory only; never persisted. */
export interface RecordedRequest {
  method: "GET" | "HEAD";
  url: string;
  /** Request headers without the session ones, which live in `DummySession.authHeaders`. */
  headers: Record<string, string>;
  status: number;
  body: string;
}

/**
 * A database function the app called for a dummy (`POST /rest/v1/rpc/<name>`), with its JSON
 * arguments. In memory only: arguments and results can hold the dummy's data (DESIGN §3.11).
 */
export interface RecordedRpcCall {
  url: string;
  /** Request headers without the session ones, like `RecordedRequest`. */
  headers: Record<string, string>;
  args: Record<string, unknown>;
  status: number;
  body: string;
}

export interface DummyIdentity {
  email: string;
  /** The user ID the backend knows this dummy by (e.g. the JWT `sub`), when it can be read. */
  userId?: string;
  /** Seeded markers from the accounts file. */
  markers: readonly string[];
  /** What Dummy A shares on purpose, from the accounts file (DESIGN §3.1.2). */
  shared?: { readonly dummyB?: readonly string[]; readonly anyone?: readonly string[] };
}

/** A signed-in dummy: who it is, the headers that carry its session, and what the app read. */
export interface DummySession {
  actor: DummyActor;
  identity: DummyIdentity;
  /**
   * The session headers the browser sent to each origin, by origin (PR #34 review): replays use
   * only the credentials sent to the replayed URL's origin, and a replay to an origin with no
   * entry doesn't run (it fails closed and marks the run incomplete). Never falls back to
   * `authHeaders`.
   */
  authHeadersByOrigin?: Readonly<Record<string, Readonly<Record<string, string>>>>;
  /** `authorization`, `cookie`… as first seen. In memory only; never persisted or logged. Replays don't use it (see `authHeadersByOrigin`). */
  authHeaders: Record<string, string>;
  requests: RecordedRequest[];
  /**
   * URLs the app touched while signed in, any method, including ones never sent (images) and
   * writes (e.g. creating a signed URL). Addresses only: no headers, no bodies. Checks use them
   * to find what the dummy owns, such as files under its own storage folder.
   */
  references?: readonly string[];
  /** Database functions the app called while signed in, with their arguments. */
  rpcCalls?: readonly RecordedRpcCall[];
  /**
   * What the app asked for that the browser refused, so it was never recorded (a redirect not
   * followed, by reason: `redirect.popup-first-hop`…). The capture is incomplete then: the runner
   * marks every session-based check inconclusive, so nothing is called clean or fixed from it
   * (PR #34 review, round 4).
   */
  captureGaps?: readonly string[];
}

export interface Sessions {
  dummyA: DummySession;
  dummyB: DummySession;
}

export interface SessionContext extends BaseContext {
  recon: ReconData;
  /** The scan's `budget.formWaitMs`, when set: overrides the provider's own default. */
  formWaitMs?: number;
}

/**
 * Signs a dummy in and records the reads the app makes for it (DESIGN §3.1.1). The browser
 * implementation lives outside core; tests use fakes. Every request must go through `ctx.http`.
 */
export interface SessionProvider {
  signIn(ctx: SessionContext, actor: DummyActor, credentials: Credentials): Promise<DummySession>;
  /** Per-dummy time limit. Defaults to the scan's per-check timeout. */
  timeoutMs?: number;
  /** Per-dummy request cap. */
  maxRequests?: number;
  /** Releases resources (a browser), called once when the scan ends. */
  close?(): Promise<void>;
}

export interface CheckContext extends BaseContext {
  recon: ReconData;
  /** Present only in `full` mode. */
  accounts?: Accounts;
  /** Present only in `full` mode, when both dummies signed in. */
  sessions?: Sessions;
  /**
   * Records that a request couldn't be judged (a 5xx, a 429, no response), so the check's clean
   * verdict wasn't observed. The run is marked inconclusive and the rating incomplete (§3.2); a
   * re-crash never calls a finding fixed on it. Findings the check did prove still count.
   */
  inconclusive(reason: string): void;
  /**
   * Records a finding the moment it's proven. If the check then stops early (budget, timeout),
   * the runner still reports it: a confirmed finding is never lost. Return it as well. `inputs`
   * (`inputKey`s) name what it was proven on; a re-crash can call it fixed only when a later
   * safe observation covers all of them. A finding without inputs is never called fixed.
   */
  found(finding: Finding, inputs?: readonly string[]): void;
  /**
   * Records a positive observation of the safe behavior for one finding id: the check's
   * preconditions held (sessions, the owner's own read, a reachable route) and the probe that
   * proves the finding was sent and came back safe. Only this lets a re-crash call that finding
   * fixed (issue #36). `events` are the timeline frames that show it, as recorded. Never call it
   * for a leg that didn't run, couldn't be judged, or was sampled away.
   */
  verified(findingId: string, proof: Proof): void;
  /** `verified` for the check's whole input space (every finding id it could report). */
  verifiedAll(proof: Proof): void;
}

export interface Check extends CheckMeta {
  appliesTo(stack: StackFingerprint): boolean;
  run(ctx: CheckContext): Promise<Finding[]>;
  /** Skip, with a clear message, unless Dummy A and Dummy B both signed in. */
  requiresSessions?: boolean;
}

export interface Recon {
  run(ctx: ReconContext): Promise<ReconData>;
}
