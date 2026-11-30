import { Finding } from "@crashdummy/core";
import { createCheckHarness, fakeTransport } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { ORIGIN, reconData } from "../test-helpers.js";
import {
  baselinePath,
  EXPOSED_FILES_CHECK_ID,
  exposedFilesCheck,
  isGitHead,
  isSecretName,
  parseDotenvNames,
} from "./exposed-files.js";

const SCAN_ID = "00000000-0000-4000-8000-000000000000";
const BASELINE = `GET ${ORIGIN}${baselinePath(SCAN_ID)}`;
const ENV = `GET ${ORIGIN}/.env`;
const GIT = `GET ${ORIGIN}/.git/HEAD`;

// Values are assembled at runtime, so no secret-shaped literal lives in the repo.
const SECRET_VALUE = ["sk", "test", "fixture0000000000000000"].join("_");
const DOTENV = [
  "# local settings",
  "VITE_SUPABASE_URL=http://127.0.0.1:56321",
  `STRIPE_SECRET_KEY=${SECRET_VALUE}`,
  "export DATABASE_URL=postgresql://postgres:hunter2@db:5432/postgres",
  "",
].join("\n");
const TEXT = { "content-type": "text/plain" };
const SPA = {
  status: 200,
  headers: { "content-type": "text/html" },
  body: "<!doctype html><div id=app>",
};

async function run(routes: Parameters<typeof fakeTransport>[0]) {
  const transport = fakeTransport(routes);
  const harness = createCheckHarness({ checkId: EXPOSED_FILES_CHECK_ID, transport });
  const findings = await exposedFilesCheck.run(harness.checkContext(reconData()));
  for (const f of findings) Finding.parse(f);
  return { findings, harness, transport };
}

describe("parseDotenvNames", () => {
  it("returns variable names, with or without export, and skips comments", () => {
    expect(parseDotenvNames(DOTENV)).toEqual([
      "VITE_SUPABASE_URL",
      "STRIPE_SECRET_KEY",
      "DATABASE_URL",
    ]);
  });

  it.each([
    ["an HTML page", "<!doctype html>\n<p>a=b</p>"],
    ["a JS file with one assignment", "const a = 1;\nwindow.x=2;\nconsole.log(a)\nfoo()\nbar()"],
    ["an empty body", "\n\n# just a comment\n"],
  ])("rejects %s", (_name, body) => {
    expect(parseDotenvNames(body)).toBeUndefined();
  });
});

describe("isGitHead / isSecretName", () => {
  it("accepts a ref or a commit hash, nothing else", () => {
    expect(isGitHead("ref: refs/heads/main\n")).toBe(true);
    expect(isGitHead(`${"a".repeat(40)}\n`)).toBe(true);
    expect(isGitHead("<!doctype html>")).toBe(false);
    expect(isGitHead("ref: refs/heads/main\n<html>")).toBe(false);
  });

  it("treats browser-public prefixes as public unless the name says secret", () => {
    expect(isSecretName("VITE_SUPABASE_URL")).toBe(false);
    expect(isSecretName("NEXT_PUBLIC_SITE")).toBe(false);
    expect(isSecretName("VITE_SUPABASE_SERVICE_ROLE_KEY")).toBe(true);
    expect(isSecretName("STRIPE_SECRET_KEY")).toBe(true);
    expect(isSecretName("DATABASE_URL")).toBe(true);
    expect(isSecretName("OPENAI_KEY")).toBe(true);
  });
});

describe("hygiene.exposed-files: true positives", () => {
  it("reports a public .env with secrets as a confirmed Crash, keeping names but never values", async () => {
    const { findings, harness } = await run({
      [BASELINE]: { status: 404 },
      [ENV]: { status: 200, headers: TEXT, body: DOTENV },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "crash",
      confidence: "confirmed",
      location: "/.env",
      title: "Your .env file is public",
    });
    expect(findings[0]?.fix.changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ kind: "secret", name: "STRIPE_SECRET_KEY" }),
        expect.objectContaining({ kind: "secret", name: "DATABASE_URL" }),
      ]),
    );
    expect(findings[0]?.fix.changes).not.toContainEqual(
      expect.objectContaining({ kind: "secret", name: "VITE_SUPABASE_URL" }),
    );
    expect(findings[0]?.evidence.events).toMatchObject([
      {
        impact: true,
        action: { kind: "request", pathTemplate: "/.env" },
        result: {
          status: 200,
          note: expect.stringContaining("values not stored") as string,
          responseHash: expect.stringMatching(/^sha256:/) as string,
        },
      },
    ]);
    const persisted = JSON.stringify({ findings, events: harness.recorder.events });
    expect(persisted).not.toContain(SECRET_VALUE);
    expect(persisted).not.toContain("hunter2");
  });

  it("rates a .env with only browser-public settings as a Scratch", async () => {
    const { findings } = await run({
      [BASELINE]: { status: 404 },
      [ENV]: {
        status: 200,
        headers: TEXT,
        body: "VITE_SUPABASE_URL=https://x.supabase.co\nVITE_APP_NAME=demo\n",
      },
    });
    expect(findings).toMatchObject([{ severity: "scratch", location: "/.env" }]);
  });

  it("reports a public .git/HEAD as a confirmed Crash", async () => {
    const { findings } = await run({
      [BASELINE]: { status: 404 },
      [GIT]: { status: 200, headers: TEXT, body: "ref: refs/heads/main\n" },
    });
    expect(findings).toMatchObject([
      { severity: "crash", confidence: "confirmed", location: "/.git/" },
    ]);
  });

  it("reports both, in a stable order, when both are exposed", async () => {
    const { findings } = await run({
      [BASELINE]: { status: 404 },
      [ENV]: { status: 200, headers: TEXT, body: DOTENV },
      [GIT]: { status: 200, headers: TEXT, body: "ref: refs/heads/main\n" },
    });
    expect(findings.map((f) => f.location)).toEqual(["/.env", "/.git/"]);
  });
});

describe("hygiene.exposed-files: no false positives", () => {
  it("reports nothing on an SPA host that answers every path with index.html", async () => {
    const { findings, harness } = await run({ [BASELINE]: SPA, [ENV]: SPA, [GIT]: SPA });
    expect(findings).toEqual([]);
    expect(harness.recorder.events.map((e) => [e.label, e.result.ok, e.result.note])).toEqual([
      ["asks for /.env and gets nothing", false, "the app's fallback page, not the file"],
      ["asks for /.git/HEAD and gets nothing", false, "the app's fallback page, not the file"],
    ]);
  });

  it("reports nothing when the fallback is served as text/plain but matches the not-found baseline", async () => {
    const fallback = { status: 200, headers: TEXT, body: "A=1\nB=2\n" };
    const { findings } = await run({ [BASELINE]: fallback, [ENV]: fallback, [GIT]: fallback });
    expect(findings).toEqual([]);
  });

  it("reports nothing for a 403, or for a redirect that matches what any unknown path gets", async () => {
    // A server app that sends every unknown path to its login page: the control shows it.
    const { findings, harness } = await run({
      // The login link echoes the requested path, the one part normalized when comparing.
      [BASELINE]: {
        status: 302,
        headers: { location: `/login?next=${encodeURIComponent(baselinePath(SCAN_ID))}` },
      },
      [ENV]: { status: 403, body: "VITE_X=1" },
      [GIT]: { status: 302, headers: { location: "/login?next=%2F.git%2FHEAD" } },
    });
    expect(findings).toEqual([]);
    expect(harness.inconclusive).toEqual([]);
    // Redirects are not followed and both answers are conclusive, so nothing is retried: three
    // requests in total. The declared cap leaves room for one retry per probe.
    expect(harness.sink.entries).toHaveLength(3);
    expect(exposedFilesCheck.maxRequests).toBe(5);
  });

  it("a redirect the control doesn't share leads somewhere unknown: inconclusive, never clean", async () => {
    const { findings, harness } = await run({
      [BASELINE]: { status: 404 },
      [ENV]: { status: 403 },
      [GIT]: { status: 302, headers: { location: "/login" } },
    });
    expect(findings).toEqual([]);
    expect(harness.inconclusive).toEqual(["302"]);
  });

  it("asks a path that can't exist first, derived from the scan id", async () => {
    const { transport } = await run({});
    expect(transport.calls).toEqual([BASELINE, ENV, GIT]);
    expect(baselinePath(SCAN_ID)).toBe("/crashdummy-not-found-00000000");
  });
});
