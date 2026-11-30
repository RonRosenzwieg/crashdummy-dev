import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { Authorization, Builder, CheckId, Mode, Report } from "@crashdummy/core";
import { FIX_PLAN_FILENAME, FIX_PLAN_JSON_FILENAME } from "@crashdummy/report";
import { z } from "zod";
import { EngineErrorShape } from "./errors.js";
import { ScanState, type ScanPaths } from "./contracts.js";

/** Evidence retention (DESIGN §2): scans older than this are deleted. */
export const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * What a re-crash needs to repeat a scan. Holds the accounts file *path*, never the passwords
 * (DESIGN §3.7).
 */
export const ScanRecord = z
  .object({
    scanId: z.uuid(),
    createdAt: z.iso.datetime(),
    finishedAt: z.iso.datetime().optional(),
    state: ScanState,
    target: z.object({ url: z.string(), origin: z.string() }).strict(),
    mode: Mode,
    builder: Builder.optional(),
    only: z.array(CheckId).optional(),
    formWaitMs: z.int().positive().optional(),
    accountsFile: z.string().optional(),
    authorization: Authorization.optional(),
    previousScanId: z.uuid().optional(),
    error: EngineErrorShape.optional(),
  })
  .strict();
export type ScanRecord = z.infer<typeof ScanRecord>;

const SCAN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Filesystem layout: `<dataDir>/scans/<scanId>/{scan.json, report.json, audit.jsonl, fix plan}`. */
export class ScanStore {
  constructor(readonly dataDir: string) {}

  get challengesFile(): string {
    return join(this.dataDir, "challenges.json");
  }

  /** Creates the data dir with a `.gitignore`, so scan evidence is never committed by accident. */
  ensure(): void {
    mkdirSync(join(this.dataDir, "scans"), { recursive: true, mode: 0o700 });
    const gitignore = join(this.dataDir, ".gitignore");
    if (!existsSync(gitignore))
      writeFileSync(gitignore, "# Crash Dummy scan data: never commit it.\n*\n");
  }

  paths(scanId: string): ScanPaths {
    if (!SCAN_ID.test(scanId)) throw new Error(`invalid scan id: ${scanId}`);
    const dir = join(this.dataDir, "scans", scanId);
    return {
      dir,
      report: join(dir, "report.json"),
      audit: join(dir, "audit.jsonl"),
      fixPlanMarkdown: join(dir, FIX_PLAN_FILENAME),
      fixPlanJson: join(dir, FIX_PLAN_JSON_FILENAME),
    };
  }

  writeRecord(record: ScanRecord): void {
    const { dir } = this.paths(record.scanId);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeJson(join(dir, "scan.json"), ScanRecord.parse(record));
  }

  readRecord(scanId: string): ScanRecord | undefined {
    const file = join(this.paths(scanId).dir, "scan.json");
    return existsSync(file) ? ScanRecord.parse(readJson(file)) : undefined;
  }

  writeReport(report: Report): void {
    writeJson(this.paths(report.scanId).report, report);
  }

  get ledgerFile(): string {
    return join(this.dataDir, "ledger.jsonl");
  }

  /**
   * Appends a run's evidence ledger (#36), one line per entry. Append-only: nothing ever
   * rewrites or prunes it, so a confirmed finding stays on the record after its scan folder is
   * gone. Only ids, hashes, a redacted sentence and timeline `seq`s: no request or response data.
   */
  appendLedger(report: Report): void {
    const lines = (report.ledger ?? []).map(
      (entry) =>
        JSON.stringify({
          scanId: report.scanId,
          at: report.finishedAt,
          origin: report.target.origin,
          ...entry,
        }) + "\n",
    );
    if (lines.length > 0) appendFileSync(this.ledgerFile, lines.join(""), { mode: 0o600 });
  }

  readReport(scanId: string): Report | undefined {
    const file = this.paths(scanId).report;
    return existsSync(file) ? Report.parse(readJson(file)) : undefined;
  }

  writeText(path: string, content: string): void {
    writeFileSync(path, content, { mode: 0o600 });
  }

  /** Deletes scan folders older than the retention window. Returns the deleted scan IDs. */
  prune(now: Date, retentionMs = RETENTION_MS): string[] {
    const root = join(this.dataDir, "scans");
    if (!existsSync(root)) return [];
    const deleted: string[] = [];
    for (const scanId of readdirSync(root)) {
      if (!SCAN_ID.test(scanId)) continue;
      const dir = join(root, scanId);
      const createdAt = this.#createdAt(scanId) ?? statSync(dir).mtime.getTime();
      if (now.getTime() - createdAt > retentionMs) {
        rmSync(dir, { recursive: true, force: true });
        deleted.push(scanId);
      }
    }
    return deleted;
  }

  #createdAt(scanId: string): number | undefined {
    try {
      const record = this.readRecord(scanId);
      return record ? Date.parse(record.createdAt) : undefined;
    } catch {
      return undefined;
    }
  }
}

function writeJson(path: string, value: unknown): void {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}
