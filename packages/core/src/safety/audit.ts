import { createWriteStream, mkdirSync, type WriteStream } from "node:fs";
import { dirname } from "node:path";
import { z } from "zod";
import type { Clock } from "../clock.js";
import { HttpMethod } from "../schemas/evidence.js";
import { redactUrlForAudit } from "./redact.js";

export const AUDIT_OUTCOMES = ["sent", "blocked", "budget", "killed", "error"] as const;
export const AuditOutcome = z.enum(AUDIT_OUTCOMES);
export type AuditOutcome = z.infer<typeof AuditOutcome>;

/** One outbound request, as recorded in the audit log (DESIGN §2). */
export const AuditEntry = z
  .object({
    scanId: z.string(),
    seq: z.int().nonnegative(),
    ts: z.iso.datetime(),
    /** ms since scan start */
    t: z.number().nonnegative(),
    checkId: z.string(),
    method: HttpMethod,
    url: z.string(),
    outcome: AuditOutcome,
    status: z.int().optional(),
    durationMs: z.number().nonnegative().optional(),
    reason: z.string().optional(),
  })
  .strict();
export type AuditEntry = z.infer<typeof AuditEntry>;

export interface AuditSink {
  write(entry: AuditEntry): void;
  close?(): Promise<void>;
}

export class MemoryAuditSink implements AuditSink {
  readonly entries: AuditEntry[] = [];
  write(entry: AuditEntry): void {
    this.entries.push(entry);
  }
}

/** Appends one JSON object per line. Writes are ordered; `close()` flushes. */
export class JsonlFileAuditSink implements AuditSink {
  readonly #stream: WriteStream;

  constructor(readonly path: string) {
    mkdirSync(dirname(path), { recursive: true });
    this.#stream = createWriteStream(path, { flags: "a", mode: 0o600 });
  }

  write(entry: AuditEntry): void {
    this.#stream.write(`${JSON.stringify(entry)}\n`);
  }

  close(): Promise<void> {
    return new Promise((resolve, reject) => {
      this.#stream.end((err?: Error | null) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }
}

export interface AuditRecordInput {
  checkId: string;
  method: HttpMethod;
  url: string | URL;
  outcome: AuditOutcome;
  status?: number;
  durationMs?: number;
  reason?: string;
}

export class AuditLog {
  #seq = 0;
  readonly #counts: Record<AuditOutcome, number> = {
    sent: 0,
    blocked: 0,
    budget: 0,
    killed: 0,
    error: 0,
  };

  constructor(
    readonly scanId: string,
    private readonly sinks: readonly AuditSink[],
    private readonly clock: Clock,
    private readonly startedAt: number = clock.now(),
  ) {}

  record(input: AuditRecordInput): AuditEntry {
    let url: string;
    try {
      url = redactUrlForAudit(input.url);
    } catch {
      url = "[unparseable url]";
    }
    const entry: AuditEntry = {
      scanId: this.scanId,
      seq: this.#seq++,
      ts: this.clock.wallTime().toISOString(),
      t: Math.max(0, this.clock.now() - this.startedAt),
      checkId: input.checkId,
      method: input.method,
      url,
      outcome: input.outcome,
      ...(input.status === undefined ? {} : { status: input.status }),
      ...(input.durationMs === undefined ? {} : { durationMs: input.durationMs }),
      ...(input.reason === undefined ? {} : { reason: input.reason }),
    };
    this.#counts[input.outcome]++;
    for (const sink of this.sinks) sink.write(entry);
    return entry;
  }

  count(outcome: AuditOutcome): number {
    return this.#counts[outcome];
  }

  get total(): number {
    return this.#seq;
  }

  async close(): Promise<void> {
    await Promise.all(this.sinks.flatMap((s) => (s.close ? [s.close()] : [])));
  }
}
