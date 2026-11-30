import { describe, expect, it } from "vitest";
import { BudgetExceededError, RequestBudget } from "../safety/budget.js";
import { ScanKilledError } from "../safety/kill-switch.js";
import { ScopeViolationError } from "../safety/scope.js";
import { createHttpHarness, fakeTransport } from "../testing/index.js";

const APP = "http://127.0.0.1:4101";

describe("ScopedHttp", () => {
  it("sends in-scope requests and audits them with the check ID", async () => {
    const transport = fakeTransport({ [`GET ${APP}/`]: { status: 200, body: "<html></html>" } });
    const { http, sink } = createHttpHarness({ transport, checkId: "hygiene.headers" });

    const res = await http.request({ url: `${APP}/` });

    expect(res).toMatchObject({
      status: 200,
      body: "<html></html>",
      method: "GET",
      redirected: false,
    });
    expect(sink.entries).toMatchObject([
      { checkId: "hygiene.headers", method: "GET", url: `${APP}/`, outcome: "sent", status: 200 },
    ]);
  });

  it("blocks out-of-scope requests before they reach the network, and audits the block", async () => {
    const transport = fakeTransport({});
    const { http, sink } = createHttpHarness({ transport });

    await expect(http.request({ url: "https://third-party.example.test/" })).rejects.toThrow(
      ScopeViolationError,
    );

    expect(transport.calls).toEqual([]);
    expect(sink.entries).toMatchObject([
      { outcome: "blocked", url: "https://third-party.example.test/" },
    ]);
  });

  it("follows in-scope redirects, checking and auditing every hop", async () => {
    const transport = fakeTransport({
      [`GET ${APP}/old`]: { status: 302, headers: { location: "/new" } },
      [`GET ${APP}/new`]: { status: 200, body: "ok" },
    });
    const { http, sink } = createHttpHarness({ transport });

    const res = await http.request({ url: `${APP}/old` });

    expect(res).toMatchObject({ status: 200, url: `${APP}/new`, redirected: true });
    expect(sink.entries.map((e) => [e.url, e.status])).toEqual([
      [`${APP}/old`, 302],
      [`${APP}/new`, 200],
    ]);
  });

  it("refuses a redirect that leaves the scope, without contacting the other host", async () => {
    const transport = fakeTransport({
      [`GET ${APP}/login`]: {
        status: 302,
        headers: { location: "https://accounts.third-party.test/sso" },
      },
    });
    const { http, sink } = createHttpHarness({ transport });

    await expect(http.request({ url: `${APP}/login` })).rejects.toThrow(ScopeViolationError);

    expect(transport.calls).toEqual([`GET ${APP}/login`]);
    expect(sink.entries.map((e) => e.outcome)).toEqual(["sent", "blocked"]);
  });

  it("can return a redirect without following it", async () => {
    const transport = fakeTransport({
      [`GET ${APP}/a`]: { status: 301, headers: { location: "https://x.test/" } },
    });
    const { http } = createHttpHarness({ transport });
    expect((await http.request({ url: `${APP}/a`, followRedirects: false })).status).toBe(301);
  });

  it("gives up after too many redirects", async () => {
    const transport = fakeTransport({
      [`GET ${APP}/loop`]: { status: 302, headers: { location: "/loop" } },
    });
    const { http } = createHttpHarness({ transport });
    await expect(http.request({ url: `${APP}/loop` })).rejects.toThrow(/Too many redirects/);
    expect(transport.calls).toHaveLength(6);
  });

  it("enforces the scan-wide request cap and audits the refusal", async () => {
    const transport = fakeTransport({ [`GET ${APP}/`]: { status: 200 } });
    const { http, sink } = createHttpHarness({ transport, maxRequests: 2 });

    await http.request({ url: `${APP}/` });
    await http.request({ url: `${APP}/` });
    await expect(http.request({ url: `${APP}/` })).rejects.toThrow(BudgetExceededError);

    expect(transport.calls).toHaveLength(2);
    expect(sink.entries.map((e) => e.outcome)).toEqual(["sent", "sent", "budget"]);
  });

  it("enforces a per-check cap (abuse probes send at most 10 requests)", async () => {
    const transport = fakeTransport({ [`POST ${APP}/auth/v1/otp`]: { status: 200 } });
    const { root } = createHttpHarness({ transport });
    const probe = root.forCheck("abuse.otp-rate-limit", { budget: new RequestBudget(10, "check") });

    for (let i = 0; i < 10; i++) await probe.request({ method: "POST", url: `${APP}/auth/v1/otp` });
    await expect(probe.request({ method: "POST", url: `${APP}/auth/v1/otp` })).rejects.toThrow(
      expect.objectContaining({ scope: "check", limit: 10 }) as Error,
    );
    expect(probe.requestsUsed).toBe(10);
  });

  it("paces requests at the configured rate", async () => {
    const transport = fakeTransport({ [`GET ${APP}/`]: { status: 200 } });
    const { http, clock } = createHttpHarness({ transport, requestsPerSecond: 5 });
    for (let i = 0; i < 3; i++) await http.request({ url: `${APP}/` });
    expect(clock.sleeps).toEqual([0, 200, 200]);
  });

  it("refuses every request once the kill switch is pulled", async () => {
    const transport = fakeTransport({ [`GET ${APP}/`]: { status: 200 } });
    const { http, kill, sink } = createHttpHarness({ transport });

    kill.kill("operator pressed the kill switch");

    await expect(http.request({ url: `${APP}/` })).rejects.toThrow(ScanKilledError);
    expect(transport.calls).toEqual([]);
    expect(sink.entries).toMatchObject([
      { outcome: "killed", reason: "operator pressed the kill switch" },
    ]);
  });

  it("aborts an in-flight request when the scan is killed", async () => {
    const { http, kill, sink } = createHttpHarness({
      transport: (req) =>
        new Promise((_resolve, reject) => {
          req.signal.addEventListener("abort", () => {
            reject(new Error("aborted by signal"));
          });
          kill.kill("timeout");
        }),
    });

    await expect(http.request({ url: `${APP}/slow` })).rejects.toThrow(ScanKilledError);
    expect(sink.entries).toMatchObject([{ outcome: "killed" }]);
  });

  it("audits transport errors as a typed code, never the raw message, and rethrows them", async () => {
    // A raw message can carry a URL or a server's words (DESIGN §2.2.6).
    const refused = Object.assign(new TypeError("fetch failed: https://x.test/?email=a@b.test"), {
      cause: { code: "ECONNREFUSED" },
    });
    const { http, sink } = createHttpHarness({ transport: () => Promise.reject(refused) });
    await expect(http.request({ url: `${APP}/` })).rejects.toThrow("fetch failed");
    expect(sink.entries).toMatchObject([{ outcome: "error", reason: "transport.connection" }]);
    expect(JSON.stringify(sink.entries)).not.toContain("a@b.test");
  });

  it("records a refused request in the audit without sending it (DESIGN §2.2.2)", () => {
    let sent = 0;
    const { http, sink } = createHttpHarness({
      transport: () => {
        sent++;
        return Promise.resolve({ status: 200, headers: new Headers(), body: "", truncated: false });
      },
    });
    http.recordRefused(
      "PATCH",
      `${APP}/rest/v1/notifications?user_id=eq.someone@x.test`,
      "app-write.not-sent",
    );
    expect(sent).toBe(0);
    expect(sink.entries).toMatchObject([
      { method: "PATCH", outcome: "blocked", reason: "app-write.not-sent" },
    ]);
    expect(JSON.stringify(sink.entries)).not.toContain("someone@x.test");
  });
});
