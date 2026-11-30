import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FakeClock } from "../testing/index.js";
import { AuditEntry, AuditLog, JsonlFileAuditSink, MemoryAuditSink } from "./audit.js";

describe("AuditLog", () => {
  it("records method, URL, status and check ID with a sequence and timestamps", () => {
    const clock = new FakeClock();
    const sink = new MemoryAuditSink();
    const audit = new AuditLog("scan-1", [sink], clock);
    clock.advance(42);
    audit.record({
      checkId: "recon",
      method: "GET",
      url: "http://127.0.0.1:4101/",
      outcome: "sent",
      status: 200,
    });

    expect(sink.entries).toEqual([
      {
        scanId: "scan-1",
        seq: 0,
        ts: "2026-11-15T09:00:00.042Z",
        t: 42,
        checkId: "recon",
        method: "GET",
        url: "http://127.0.0.1:4101/",
        outcome: "sent",
        status: 200,
      },
    ]);
    expect(AuditEntry.safeParse(sink.entries[0]).success).toBe(true);
  });

  it("redacts secrets in the logged URL", () => {
    const sink = new MemoryAuditSink();
    new AuditLog("s", [sink], new FakeClock()).record({
      checkId: "x",
      method: "GET",
      url: "https://a.supabase.co/rest/v1/?apikey=secret-value",
      outcome: "sent",
    });
    expect(sink.entries[0]?.url).not.toContain("secret-value");
  });

  it("counts outcomes", () => {
    const audit = new AuditLog("s", [], new FakeClock());
    audit.record({ checkId: "x", method: "GET", url: "https://a.test/", outcome: "sent" });
    audit.record({ checkId: "x", method: "GET", url: "https://b.test/", outcome: "blocked" });
    audit.record({ checkId: "x", method: "GET", url: "https://b.test/", outcome: "blocked" });
    expect([
      audit.total,
      audit.count("sent"),
      audit.count("blocked"),
      audit.count("error"),
    ]).toEqual([3, 1, 2, 0]);
  });
});

describe("JsonlFileAuditSink", () => {
  it("writes one valid JSON entry per line", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cd-audit-")), "nested", "audit.jsonl");
    const audit = new AuditLog("scan-2", [new JsonlFileAuditSink(path)], new FakeClock());
    audit.record({
      checkId: "a",
      method: "GET",
      url: "https://a.test/",
      outcome: "sent",
      status: 200,
    });
    audit.record({
      checkId: "b",
      method: "HEAD",
      url: "https://a.test/x",
      outcome: "error",
      reason: "ECONNRESET",
    });
    await audit.close();

    const lines = readFileSync(path, "utf8").trim().split("\n");
    expect(lines).toHaveLength(2);
    const entries = lines.map((line) => AuditEntry.parse(JSON.parse(line)));
    expect(entries.map((e) => [e.seq, e.checkId, e.outcome])).toEqual([
      [0, "a", "sent"],
      [1, "b", "error"],
    ]);
  });
});
