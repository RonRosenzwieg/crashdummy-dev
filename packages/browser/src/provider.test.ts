import { emptyStack, type SessionProvider } from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { chromium, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startApp, tokenFor, USERS, type AppOptions, type TestApp } from "./__tests__/app.js";
import { browserSignIn } from "./provider.js";

// One real headless Chromium for the whole file; each test gets its own app and contexts.
let browser: Browser;
let launches = 0;
beforeAll(async () => {
  browser = await chromium.launch({ headless: true });
});
afterAll(async () => {
  await browser.close();
});

const shared = () => {
  launches++;
  return Promise.resolve(browser);
};

async function signIn(
  options: AppOptions,
  who: "a" | "b" = "a",
  extra: {
    password?: string;
    provider?: SessionProvider;
    maxPages?: number;
    formWaitMs?: number;
    shared?: { dummyB?: string[]; anyone?: string[] };
  } = {},
) {
  const app: TestApp = await startApp(options);
  const harness = createCheckHarness({
    target: app.url,
    checkId: "sign-in",
    mode: "full",
    maxRequests: 200,
  });
  const ctx = { ...harness.checkContext({ stack: emptyStack(), assets: [], backends: [] }) };
  // Never close the shared browser from a test's provider.
  const provider = extra.provider ?? {
    ...browserSignIn({
      launch: shared,
      // Generous for a loaded CI runner: success returns as soon as it happens; only the
      // failure-path tests wait this long (PR #35 review: one flaky uncached run).
      signInWaitMs: 10_000,
      formWaitMs: extra.formWaitMs ?? 8_000,
      ...(extra.maxPages === undefined ? {} : { maxPages: extra.maxPages }),
    }),
    close: () => Promise.resolve(),
  };
  const user = USERS[who];
  try {
    const session = await provider.signIn(ctx, who === "a" ? "dummyA" : "dummyB", {
      email: user.email,
      password: extra.password ?? user.password,
      markers: ["seeded marker value"],
      ...(extra.shared === undefined ? {} : { shared: extra.shared }),
    });
    return { session, harness, app };
  } finally {
    await app.close();
  }
}

describe("browserSignIn: token apps (bearer JWT, like Supabase)", () => {
  it("signs in through the form and returns the identity, the session and the signed-in reads", async () => {
    // No extra pages: only the sign-in page, so the one /api/public read happened signed out.
    const { session, app: app0 } = await signIn({ auth: "token" }, "a", { maxPages: 0 });
    expect(session.actor).toBe("dummyA");
    expect(session.identity).toEqual({
      email: USERS.a.email,
      userId: USERS.a.id,
      markers: ["seeded marker value"],
    });
    expect(session.authHeaders).toEqual({ authorization: `Bearer ${tokenFor(USERS.a.id)}` });
    const reads = session.requests.map(
      (r) => `${r.method} ${new URL(r.url).pathname}${new URL(r.url).search}`,
    );
    expect(reads).toContain("GET /api/me");
    expect(reads).toContain("GET /api/notes?select=id,title");
    // The read before sign-in carried only the public key: not Dummy A's, so not recorded.
    expect(app0.hits).not.toContain("GET /settings");
    expect(reads).not.toContain("GET /api/public");
    expect(session.requests.find((r) => r.url.endsWith("/api/me"))?.body).toContain(USERS.a.email);
  });

  it("keeps session headers out of recordings, so a replay can't accidentally be signed in", async () => {
    const { session } = await signIn({ auth: "token" });
    for (const r of session.requests) {
      expect(Object.keys(r.headers).map((h) => h.toLowerCase())).not.toContain("authorization");
      expect(r.headers.apikey).toBeDefined();
    }
  });

  it("records the database functions the app calls, with their arguments, without the session", async () => {
    const { session } = await signIn({ auth: "token" });
    // Once after signing in and again on each page browsed; the check dedupes them.
    const calls = new Set(
      session.rpcCalls?.map((c) => JSON.stringify([new URL(c.url).pathname, c.args, c.status])),
    );
    expect([...calls]).toEqual([JSON.stringify(["/rest/v1/rpc/my_notes", { max_rows: 5 }, 200])]);
    const [rpc] = session.rpcCalls ?? [];
    expect(rpc?.body).toContain(USERS.a.email);
    expect(Object.keys(rpc?.headers ?? {}).map((h) => h.toLowerCase())).not.toContain(
      "authorization",
    );
  });

  it("sends every browser request through the scoped client: audited, out-of-scope blocked, images skipped", async () => {
    const { harness, app } = await signIn({ auth: "token" });
    const audited = harness.sink.entries.map(
      (e) => `${e.outcome} ${e.method} ${new URL(e.url).pathname}`,
    );
    expect(audited).toContain("sent GET /");
    expect(audited).toContain("sent POST /api/login");
    expect(audited).toContain("blocked GET /analytics.js");
    expect(app.hits).not.toContain("GET /logo.png");
    // Nothing reached the app without an audit entry.
    expect(app.hits.length).toBe(harness.sink.entries.filter((e) => e.outcome === "sent").length);
  });

  it("records the step in the replay without the password", async () => {
    const { harness } = await signIn({ auth: "token" });
    expect(harness.recorder.events).toMatchObject([
      { actor: "dummyA", action: { kind: "step", verb: "signs in" } },
    ]);
    expect(JSON.stringify(harness.recorder.events)).not.toContain(USERS.a.password);
  });

  it("keeps the addresses the app touched after submitting, including skipped images and writes", async () => {
    const { session, app } = await signIn({ auth: "token" });
    const refs = session.references ?? [];
    expect(refs).toContain(`${app.url}api/login`);
    expect(refs).toContain(`${app.url}logo.png`); // never sent, still referenced
    expect(app.hits).not.toContain("GET /logo.png");
  });

  it("opens linked pages to see more, but never follows a log-out link", async () => {
    const { app } = await signIn({ auth: "token" });
    expect(app.hits).toContain("GET /settings");
    expect(app.hits).not.toContain("LOGGED OUT");
  });

  it("hands Dummy A's declared sharing to the checks with its identity", async () => {
    const shared = { dummyB: ["Dummy A shared task"], anyone: ["Dummy A public task"] };
    const { session } = await signIn({ auth: "token" }, "a", { shared });
    expect(session.identity.shared).toEqual(shared);
  });

  it("finds a form hidden behind a Log in button", async () => {
    const { session } = await signIn({ auth: "token", formBehindButton: true }, "b");
    expect(session.identity.userId).toBe(USERS.b.id);
  });

  it("waits for a client-rendered form (Lab #1: Lovable draws /auth after its scripts run)", async () => {
    const { session } = await signIn({ auth: "token", clientRendered: true });
    expect(session.identity.userId).toBe(USERS.a.id);
    expect(session.requests.map((r) => new URL(r.url).pathname)).toContain("/api/notes");
  });

  it("by default waits long enough for a form drawn after ~15 s (Lab #2: Base44 at a human pace)", async () => {
    // The provider's own default (no formWaitMs): 10 s used to give up here.
    const provider = {
      ...browserSignIn({ launch: shared, signInWaitMs: 10_000 }),
      close: () => Promise.resolve(),
    };
    const { session } = await signIn(
      { auth: "token", clientRendered: true, renderDelayMs: 15_000 },
      "a",
      {
        provider,
      },
    );
    expect(session.identity.userId).toBe(USERS.a.id);
  }, 60_000);

  it("waits only as long as formWaitMs for a form to render", async () => {
    await expect(
      // The shortest wait allowed (1 s) for a form drawn after 3 s.
      signIn({ auth: "token", clientRendered: true, renderDelayMs: 3_000 }, "a", {
        formWaitMs: 1_000,
      }),
    ).rejects.toThrow(/found no sign-in form/);
  });
});

describe("browserSignIn: browsing never writes (PR #28 review, R0b)", () => {
  it("never sends a write the app makes on page load, and says so in the replay", async () => {
    const { session, app, harness } = await signIn({ auth: "token" });
    expect(session.identity.userId).toBe(USERS.a.id); // signing in still works
    expect(app.hits).not.toContain("POST /api/mark-read");
    // Held back, and on the record: the audit shows it as refused, never as sent.
    const markRead = harness.sink.entries.filter((e) => e.url.includes("/api/mark-read"));
    expect(markRead.length).toBeGreaterThan(0);
    for (const entry of markRead) {
      expect(entry).toMatchObject({
        method: "POST",
        outcome: "blocked",
        reason: "app-write.not-sent",
      });
    }
    const step = harness.recorder.events.find((e) => e.label.startsWith("signs in"));
    expect(step?.result.note).toMatch(/\d+ app writes? not sent/);
  });

  it("sends database functions as GET, and never one whose arguments can't go in a URL", async () => {
    const { app } = await signIn({ auth: "token" });
    expect(app.hits).toContain("GET /rest/v1/rpc/my_notes");
    expect(app.hits).not.toContain("POST /rest/v1/rpc/my_notes");
    expect(app.hits.filter((h) => h.includes("find_contact"))).toEqual([]);
  });

  it("refuses live connections: WebSockets would bypass the scope guard and the audit", async () => {
    const { app, harness } = await signIn({ auth: "token" });
    expect(app.hits.filter((h) => h.startsWith("WS "))).toEqual([]);
    const step = harness.recorder.events.find((e) => e.label.startsWith("signs in"));
    expect(step?.result.note).toMatch(/live connections? refused/);
  });

  it("lets the sign-in request through only because it carries the password we typed", async () => {
    const { app } = await signIn({ auth: "cookie" });
    expect(app.hits).toContain("POST /api/login");
  });
});

describe("browserSignIn: cookie apps", () => {
  it("signs in to a classic app: form POST → 302 + session cookie → static dashboard (PR #34 review)", async () => {
    const { session, app } = await signIn({ auth: "form" });
    // The session is seen on the redirected dashboard request itself, which carries the cookie
    // Chromium stored from the 302; the dashboard makes no further request.
    expect(session.authHeaders.cookie).toContain(`sid=${USERS.a.id}`);
    expect(app.hits).toEqual(expect.arrayContaining(["GET /", "POST /login", "GET /dashboard"]));
  });

  it("signs in when the app lands back on the sign-in page with a new fragment (PR #34 re-review)", async () => {
    // POST /login → 302 /#dashboard: the same page with a new fragment. A same-document change
    // makes no request, so without a real document load the signed-in view would never appear.
    const { session, app } = await signIn({ auth: "form", landing: "fragment" });
    expect(session.authHeaders.cookie).toContain(`sid=${USERS.a.id}`);
    expect(app.hits.filter((h) => h === "GET /").length).toBeGreaterThanOrEqual(2);
  });

  it("binds the session to the origin the browser sent it to", async () => {
    const { session, app } = await signIn({ auth: "form" });
    expect(Object.keys(session.authHeadersByOrigin ?? {})).toEqual([new URL(app.url).origin]);
  });

  it("a wrong password on a classic app fails clearly, not by timing out on a redirect", async () => {
    await expect(signIn({ auth: "form" }, "a", { password: "nope" })).rejects.toThrow(
      /never made a signed-in request/,
    );
  });

  it("uses the new session cookie as the session and records cookie-authenticated reads", async () => {
    const { session } = await signIn({ auth: "cookie" });
    expect(session.authHeaders.cookie).toContain(`sid=${USERS.a.id}`);
    expect(session.identity.userId).toBeUndefined();
    expect(session.requests.map((r) => new URL(r.url).pathname)).toContain("/api/notes");
  });
});

describe("browserSignIn: failures say what went wrong", () => {
  it("wrong password", async () => {
    await expect(signIn({ auth: "token" }, "a", { password: "nope" })).rejects.toThrow(
      /never made a signed-in request/,
    );
  });

  it("no sign-in form on the page", async () => {
    await expect(signIn({ auth: "token", noForm: true })).rejects.toThrow(/found no sign-in form/);
  });
});

describe("browserSignIn: lifecycle", () => {
  it("launches one browser for both dummies and closes it once", async () => {
    let closed = 0;
    const launched = launches;
    const provider = browserSignIn({
      launch: () => {
        launches++;
        return Promise.resolve({
          newContext: (o?: object) => browser.newContext(o),
          close: () => {
            closed++;
            return Promise.resolve();
          },
        } as unknown as Browser);
      },
      // Generous for a loaded CI runner: success returns as soon as it happens; only the
      // failure-path tests wait this long (PR #35 review: one flaky uncached run).
      signInWaitMs: 10_000,
    });
    await signIn({ auth: "token" }, "a", { provider });
    await signIn({ auth: "token" }, "b", { provider });
    expect(launches - launched).toBe(1);
    await provider.close?.();
    await provider.close?.();
    expect(closed).toBe(1);
  });
});
