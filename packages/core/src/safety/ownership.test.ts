import { mkdtempSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { parseTarget, type Target } from "../schemas/target.js";
import { FakeClock, fakeTransport } from "../testing/index.js";
import { MemoryAuditSink } from "./audit.js";
import {
  assertVerified,
  FileChallengeStore,
  findMetaContents,
  issueChallenge,
  MemoryChallengeStore,
  OwnershipNotVerifiedError,
  ownershipInstructions,
  VERIFICATION_TTL_MS,
  verifyOwnership,
  type Challenge,
  type VerifiedTarget,
} from "./ownership.js";

/** A real local site whose responses each test configures. */
let server: Server;
let target: Target;
let site: { wellKnown?: string; html?: string; redirectWellKnownTo?: string };

beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.url === "/.well-known/crashdummy.txt") {
      if (site.redirectWellKnownTo)
        res.writeHead(302, { location: site.redirectWellKnownTo }).end();
      else if (site.wellKnown === undefined) res.writeHead(404).end("not found");
      else res.writeHead(200, { "content-type": "text/plain" }).end(site.wellKnown);
    } else {
      res
        .writeHead(200, { "content-type": "text/html" })
        .end(site.html ?? "<html><head></head></html>");
    }
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  target = parseTarget(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
});

afterAll(async () => {
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  });
});

let store: MemoryChallengeStore;
let challenge: Challenge;
let clock: FakeClock;

beforeEach(async () => {
  site = {};
  clock = new FakeClock();
  store = new MemoryChallengeStore();
  challenge = await issueChallenge(target, store, clock);
});

describe("issueChallenge", () => {
  it("issues a random cd-verify token per origin and reuses it on later calls", async () => {
    expect(challenge.token).toMatch(/^cd-verify-[0-9a-f]{32}$/);
    expect(await issueChallenge(target, store, clock)).toEqual(challenge);
    const other = await issueChallenge(parseTarget("http://127.0.0.1:1"), store, clock);
    expect(other.token).not.toBe(challenge.token);
  });
});

describe("verifyOwnership", () => {
  it("verifies via /.well-known/crashdummy.txt", async () => {
    site.wellKnown = `${challenge.token}\n`;
    const verified = await verifyOwnership(target, { store, clock });
    expect(verified).toMatchObject({ method: "well-known", target: { origin: target.origin } });
    expect(() => {
      assertVerified(verified, target.origin, clock);
    }).not.toThrow();
  });

  it("verifies via the meta tag, in any attribute order and quoting", async () => {
    site.html = `<html><head><meta content='${challenge.token}' name="crashdummy-verify"></head></html>`;
    const verified = await verifyOwnership(target, { store, clock });
    expect(verified.method).toBe("meta-tag");
  });

  it("verifies via DNS TXT for real hostnames", async () => {
    const publicTarget = parseTarget("https://taskly.example.test");
    const c = await issueChallenge(publicTarget, store, clock);
    const verified = await verifyOwnership(publicTarget, {
      store,
      clock,
      methods: ["dns-txt"],
      resolveTxt: (host) =>
        Promise.resolve(host === "taskly.example.test" ? [["crashdummy-verify=", c.token]] : []),
    });
    expect(verified.method).toBe("dns-txt");
  });

  it("refuses a token this verifier never issued (copied from someone else's site)", async () => {
    site.wellKnown = "cd-verify-00000000000000000000000000000000";
    site.html = `<meta name="crashdummy-verify" content="cd-verify-11111111111111111111111111111111">`;
    const error = await verifyOwnership(target, { store, clock }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OwnershipNotVerifiedError);
    expect((error as OwnershipNotVerifiedError).attempts).toEqual([
      { method: "well-known", outcome: "mismatch" },
      { method: "meta-tag", outcome: "mismatch" },
      { method: "dns-txt", outcome: "skipped", detail: "no DNS for loopback or IP targets" },
    ]);
  });

  it("does not accept the token as a substring of a longer line", async () => {
    site.wellKnown = `prefix-${challenge.token}`;
    await expect(
      verifyOwnership(target, { store, clock, methods: ["well-known"] }),
    ).rejects.toThrow(OwnershipNotVerifiedError);
  });

  it("explains exactly what to publish, so a coding agent can fix it", async () => {
    const error = (await verifyOwnership(target, { store, clock }).catch(
      (e: unknown) => e,
    )) as Error;
    expect(error.message).toContain(`<meta name="crashdummy-verify" content="${challenge.token}">`);
    expect(error.message).toContain(`${target.origin}/.well-known/crashdummy.txt`);
    expect(ownershipInstructions(challenge)).toContain(`crashdummy-verify=${challenge.token}`);
  });

  it("refuses an origin with no issued challenge, without sending a request", async () => {
    const transport = fakeTransport({});
    await expect(
      verifyOwnership(parseTarget("http://127.0.0.1:9"), {
        store: new MemoryChallengeStore(),
        transport,
      }),
    ).rejects.toThrow(/No challenge has been issued/);
    expect(transport.calls).toEqual([]);
  });

  it("does not follow a verification redirect to another origin", async () => {
    site.redirectWellKnownTo = "https://someone-else.example.test/.well-known/crashdummy.txt";
    const sink = new MemoryAuditSink();
    const error = (await verifyOwnership(target, {
      store,
      clock,
      methods: ["well-known"],
      auditSinks: [sink],
    }).catch((e: unknown) => e)) as OwnershipNotVerifiedError;
    expect(error.attempts[0]).toMatchObject({ method: "well-known", outcome: "unreachable" });
    expect(sink.entries.map((e) => e.outcome)).toEqual(["sent", "blocked"]);
    expect(sink.entries.every((e) => e.checkId === "ownership")).toBe(true);
  });
});

describe("assertVerified (the gate)", () => {
  let verified: VerifiedTarget;
  beforeEach(async () => {
    site.wellKnown = challenge.token;
    verified = await verifyOwnership(target, { store, clock });
  });

  it("refuses a hand-built object with the right shape", () => {
    const forged: VerifiedTarget = {
      target,
      method: "well-known",
      verifiedAt: clock.wallTime().toISOString(),
    };
    expect(() => {
      assertVerified(forged, target.origin, clock);
    }).toThrow(/not verified by verifyOwnership/);
  });

  it("refuses a copy of a genuine verification", () => {
    expect(() => {
      assertVerified({ ...verified }, target.origin, clock);
    }).toThrow(OwnershipNotVerifiedError);
  });

  it("is frozen, so the verified origin cannot be swapped", () => {
    expect(Object.isFrozen(verified)).toBe(true);
    expect(Object.isFrozen(verified.target)).toBe(true);
  });

  it("refuses a different origin", () => {
    expect(() => {
      assertVerified(verified, "https://someone-else.example.test", clock);
    }).toThrow(/verified for/);
  });

  it("expires after 15 minutes", () => {
    clock.advance(VERIFICATION_TTL_MS);
    expect(() => {
      assertVerified(verified, target.origin, clock);
    }).not.toThrow();
    clock.advance(1);
    expect(() => {
      assertVerified(verified, target.origin, clock);
    }).toThrow(/expired/);
  });
});

describe("FileChallengeStore", () => {
  it("persists challenges in a file only the user can read", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cd-challenges-")), "nested", "challenges.json");
    const fileStore = new FileChallengeStore(path);
    expect(await fileStore.get(target.origin)).toBeUndefined();
    const issued = await issueChallenge(target, fileStore, clock);
    expect(await new FileChallengeStore(path).get(target.origin)).toEqual(issued);
    expect(statSync(path).mode & 0o777).toBe(0o600);
  });
});

describe("findMetaContents", () => {
  it("ignores other meta tags and is case-insensitive on the tag and name", () => {
    const html = `<META NAME="CrashDummy-Verify" CONTENT="a"><meta name="description" content="b"><meta name=crashdummy-verify content=c>`;
    expect(findMetaContents(html, "crashdummy-verify")).toEqual(["a", "c"]);
  });
});
