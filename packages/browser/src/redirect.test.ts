import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { emptyStack, MAX_REDIRECTS } from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { bridge, settleRedirects, type BridgeState } from "./bridge.js";

/**
 * Redirects and the scope guard (PR #34, after the independent review of 20.11).
 *
 * Probed on Playwright 1.64.1 / Chromium: for a 3xx handed over with `route.fulfill()`, Chromium
 * follows the next hop itself and it never re-enters the route, for navigations, fetch, XHR and
 * scripts alike. So the bridge never hands the browser a followable redirect:
 * - a navigation is re-navigated to the target (a fresh, routed request with the true URL), after
 *   a 204 that carries the redirect's cookies to Chromium's own jar;
 * - any other request isn't followed: a network error, recorded in the audit with the reason.
 */

interface Reply {
  status: number;
  headers?: Record<string, string | string[]>;
  body?: string;
  type?: string;
}

interface Site {
  url: string;
  hits: string[];
  cookies: Map<string, string>;
  close(): Promise<void>;
}

function serve(handler: (path: string, method: string) => Reply): Promise<Site> {
  const hits: string[] = [];
  const cookies = new Map<string, string>();
  const server: Server = createServer((req, res) => {
    const path = req.url ?? "/";
    hits.push(`${req.method ?? "GET"} ${path}`);
    cookies.set(path, req.headers.cookie ?? "");
    const {
      status,
      headers = {},
      body = "",
      type = "text/html",
    } = handler(path, req.method ?? "GET");
    res.writeHead(status, { "content-type": type, ...headers });
    res.end(body);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        url: `http://127.0.0.1:${String(port)}`,
        hits,
        cookies,
        close: () =>
          new Promise((done) =>
            server.close(() => {
              done();
            }),
          ),
      });
    });
  });
}

let browser: Browser;
let outside: Site;
let app: Site;

beforeAll(async () => {
  browser = await chromium.launch({ headless: true });
  // Out of scope: another origin (a different port is a different origin).
  outside = await serve(() => ({ status: 200, body: "<p>outside</p>" }));
  app = await serve((path, method): Reply => {
    const p = path.split("?")[0] ?? path;
    if (p === "/go-out") return { status: 302, headers: { location: `${outside.url}/stolen` } };
    if (p === "/go") return { status: 302, headers: { location: "/area/landing#done" } };
    if (p === "/area/landing") {
      return { status: 200, body: `<p>landing</p><script src="entry.js"></script>` };
    }
    if (p === "/area/entry.js") {
      return { status: 200, type: "text/javascript", body: "document.title = 'entry ran';" };
    }
    if (p === "/set-cookies") {
      return {
        status: 302,
        headers: {
          location: "/area/landing",
          "set-cookie": ["scoped=1; Path=/area", "wide=2; Path=/", "gone=x; Path=/; Max-Age=0"],
        },
      };
    }
    if (p === "/loop") {
      // A chain of distinct URLs: /loop?n=1 → /loop?n=2 → …
      const n = Number(new URL(path, "http://x").searchParams.get("n") ?? "0");
      return { status: 302, headers: { location: `/loop?n=${String(n + 1)}` } };
    }
    if (p === "/self") return { status: 302, headers: { location: "/self" } };
    if (p === "/loopa" || p === "/loopb") {
      const n = Number(new URL(path, "http://x").searchParams.get("n") ?? "0");
      return { status: 302, headers: { location: `${p}?n=${String(n + 1)}` } };
    }
    if (p === "/frames") {
      return { status: 200, body: `<iframe src="/loopa"></iframe><iframe src="/loopb"></iframe>` };
    }
    if (p === "/popup") return { status: 200, body: `<a href="/go" target="_blank">open</a>` };
    if (p === "/popup-frag")
      return { status: 200, body: `<a href="/self-frag" target="_blank">open</a>` };
    if (p === "/self-frag") {
      return {
        status: 302,
        headers: { location: "/self-frag#landing", "set-cookie": "sid=ok; Path=/" },
      };
    }
    if (p === "/two-popups") {
      return {
        status: 200,
        body: `<a id="first" href="/go" target="_blank">one</a><a id="second" href="/plain" target="_blank">two</a>`,
      };
    }
    if (p === "/clear-frag") return { status: 302, headers: { location: "/area/landing#" } };
    if (p === "/plain") return { status: 302, headers: { location: "/area/landing" } };
    if (p === "/login-frag" && method === "POST") {
      return {
        status: 302,
        headers: { location: "/frag#dashboard", "set-cookie": "sid=ok; Path=/" },
      };
    }
    if (p === "/bad-location") return { status: 302, headers: { location: "http://[::1" } };
    if (p === "/write-307" && method === "POST")
      return { status: 307, headers: { location: "/elsewhere" } };
    if (p === "/api/redirects") return { status: 302, headers: { location: "/api/dest" } };
    if (p === "/api/redirects-out")
      return { status: 307, headers: { location: `${outside.url}/api` } };
    if (p === "/api/created")
      return {
        status: 201,
        type: "application/json",
        headers: { location: "/things/7" },
        body: "{}",
      };
    if (p === "/api/no-location") return { status: 302, body: "" };
    if (p === "/other") return { status: 200, type: "text/plain", body: "other" };
    if (p === "/frag") {
      // The page that shows the form, and the signed-in view once the session cookie comes along.
      return app.cookies.get(path)?.includes("sid=ok") === true
        ? { status: 200, body: "<p>signed-in view</p>" }
        : {
            status: 200,
            body: `<form method="post" action="/login-frag"><input name="password" value="pw-a"></form>`,
          };
    }
    return { status: 200, body: "<p>home</p>" };
  });
});

afterAll(async () => {
  await browser.close();
  await outside.close();
  await app.close();
});

function newState(password?: string): BridgeState {
  return {
    requests: [],
    rpcCalls: [],
    references: [],
    blocked: 0,
    blockedWrites: 0,
    blockedSockets: 0,
    refusedRedirects: 0,
    captureGaps: [],
    sessionsByOrigin: new Map(),
    chains: new Map(),
    navigations: new Map(),
    fragments: new Map(),
    ...(password === undefined ? {} : { password }),
  };
}

/** A context routed through the bridge, closed even when an assertion fails. */
async function withBridge<T>(
  fn: (
    page: Page,
    ctx: {
      state: BridgeState;
      audit: () => [string, string, string, string?][];
      context: BrowserContext;
    },
  ) => Promise<T>,
  options: { maxRequests?: number; password?: string } = {},
): Promise<T> {
  const harness = createCheckHarness({
    target: app.url,
    checkId: "sign-in",
    mode: "full",
    maxRequests: options.maxRequests ?? 100,
  });
  const state = newState(options.password);
  const { http } = harness.checkContext({ stack: emptyStack(), assets: [], backends: [] });
  const context = await browser.newContext();
  const appHitsBefore = app.hits.length;
  const outsideHitsBefore = outside.hits.length;
  try {
    await context.route("**/*", (route) => bridge(route, http, state));
    const page = await context.newPage();
    const audit = () =>
      harness.sink.entries.map(
        (e) =>
          [
            e.method,
            e.outcome,
            new URL(e.url).pathname,
            ...(e.reason === undefined ? [] : [e.reason]),
          ] as [string, string, string, string?],
      );
    const result = await fn(page, { state, audit, context });
    // The invariant behind all of this: every request a server saw went through the scoped client
    // and is in the audit as sent. One unguarded hop (a browser-followed redirect) breaks it.
    await settleRedirects(state);
    const sent = harness.sink.entries
      .filter((e) => e.outcome === "sent")
      .map((e) => `${e.method} ${new URL(e.url).pathname}`);
    // Paths only: the audit stores query values as kinds (R0a), the server sees the real ones.
    const seen = app.hits.slice(appHitsBefore).map((h) => h.split("?")[0] ?? h);
    expect(seen.sort()).toEqual(sent.sort());
    expect(outside.hits.slice(outsideHitsBefore)).toEqual([]);
    return result;
  } finally {
    await context.close();
  }
}

/** Starts a navigation and waits for any redirect chain the bridge took over. */
async function open(page: Page, state: BridgeState, url: string): Promise<void> {
  await page.goto(url, { waitUntil: "domcontentloaded" }).catch(() => undefined);
  await settleRedirects(state);
  await page.waitForLoadState("load").catch(() => undefined);
}

const fetchIn = (
  page: Page,
  url: string,
  init: { method?: string; body?: string; redirect?: string } = {},
) =>
  page.evaluate(
    async ([u, i]) => {
      try {
        // Runs in the page, not in Node: this is the browser request under test.
        // eslint-disable-next-line no-restricted-globals
        const r = await fetch(u, i as RequestInit);
        return { status: r.status, type: r.type, url: r.url, location: r.headers.get("location") };
      } catch (err) {
        return { rejected: err instanceof Error ? err.message : String(err) };
      }
    },
    [url, init] as const,
  );

describe("navigations: re-navigated inside the guard, with the browser's own semantics", () => {
  it("a redirect to another origin is never fetched; the page stays; the audit says why", async () => {
    const before = outside.hits.length;
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/`);
      await open(page, state, `${app.url}/go-out`);
      expect(outside.hits.length).toBe(before);
      expect(page.url()).toBe(`${app.url}/`); // stayed put (a 204), never followed
      expect(audit()).toEqual([
        ["GET", "sent", "/"],
        ["GET", "sent", "/go-out"],
        ["GET", "blocked", "/stolen", "scope.redirect-target"],
      ]);
      expect(state.blocked).toBe(1);
    });
  });

  it("an in-scope redirect lands on the true URL: fragment, relative assets, history", async () => {
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/`);
      await open(page, state, `${app.url}/go`);
      expect(page.url()).toBe(`${app.url}/area/landing#done`);
      expect(await page.title()).toBe("entry ran"); // entry.js resolved against /area/
      expect(audit().map(([m, o, p]) => `${m} ${o} ${p}`)).toEqual([
        "GET sent /",
        "GET sent /go",
        "GET sent /area/landing",
        "GET sent /area/entry.js",
      ]);
      await page.goBack();
      expect(page.url()).toBe(`${app.url}/`);
    });
  });

  it("cookies a redirect sets follow Chromium's own rules: path, deletion", async () => {
    await withBridge(async (page, { state, context }) => {
      await open(page, state, `${app.url}/set-cookies`);
      const jar = new Map((await context.cookies()).map((c) => [c.name, c.path]));
      expect(jar).toEqual(
        new Map([
          ["scoped", "/area"],
          ["wide", "/"],
        ]),
      ); // gone (Max-Age=0) isn't kept
      expect(app.cookies.get("/area/landing")).toBe("scoped=1; wide=2");
      await fetchIn(page, `${app.url}/other`);
      expect(app.cookies.get("/other")).toBe("wide=2"); // a /area cookie never reaches /other
    });
  });

  it("a write is never repeated: POST → 307 is refused, and /elsewhere is never reached", async () => {
    await withBridge(
      async (page, { state, audit }) => {
        await open(page, state, `${app.url}/`);
        await page.setContent(
          `<form method="post" action="${app.url}/write-307"><input name="password" value="pw-a"><button>Go</button></form>`,
        );
        // Submit from the page: Playwright's click would wait for a navigation that, by design,
        // never happens (the refused redirect keeps the page where it is).
        await page.locator("form").evaluate((form: { submit(): void }) => {
          form.submit();
        });
        await expect
          .poll(() => audit().some(([, , p, r]) => p === "/elsewhere" && r !== undefined))
          .toBe(true);
        expect(app.hits.filter((h) => h.includes("/elsewhere"))).toEqual([]);
        expect(audit()).toContainEqual([
          "POST",
          "blocked",
          "/elsewhere",
          "redirect.would-repeat-write",
        ]);
      },
      { password: "pw-a" },
    );
  });

  it(`a redirect loop stops after exactly ${String(MAX_REDIRECTS)} hops, with the reason`, async () => {
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/loop`);
      const sent = audit().filter(([, o, p]) => o === "sent" && p === "/loop");
      expect(sent).toHaveLength(MAX_REDIRECTS + 1);
      expect(audit().at(-1)).toEqual(["GET", "blocked", "/loop", "redirect.too-many"]);
      // A later, unrelated visit to the same URL starts a new chain (counts aren't left behind).
      await open(page, state, `${app.url}/loop`);
      expect(audit().filter(([, o, p]) => o === "sent" && p === "/loop")).toHaveLength(
        2 * (MAX_REDIRECTS + 1),
      );
    });
  });

  it("a redirect to the very same URL never becomes an unguarded hop", async () => {
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/self`);
      // However Chromium treats a re-navigation to the identical URL, nothing went around the
      // guard (the helper checks server hits against the audit) and the chain is bounded.
      const sent = audit().filter(([, o, p]) => o === "sent" && p === "/self");
      expect(sent.length).toBeGreaterThanOrEqual(1);
      expect(sent.length).toBeLessThanOrEqual(MAX_REDIRECTS + 1);
    });
  });

  it("the scan budget still stops a chain: a budget entry, not an unguarded hop", async () => {
    await withBridge(
      async (page, { state, audit }) => {
        await open(page, state, `${app.url}/loop`);
        expect(audit().map(([, o]) => o)).toEqual(["sent", "sent", "budget"]);
      },
      { maxRequests: 2 },
    );
  });

  it("a malformed Location is recorded and refused, and the session carries on", async () => {
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/bad-location`);
      expect(audit()).toContainEqual([
        "GET",
        "blocked",
        "/bad-location",
        "redirect.invalid-location",
      ]);
      expect(state.fatal).toBeUndefined();
      await open(page, state, `${app.url}/`);
      expect(await page.content()).toContain("home");
    });
  });
});

describe("PR #34 re-review: popups, same-page landings, concurrent chains, fragments", () => {
  /** Opens the popup behind the link on `page`, and waits until it has settled. */
  async function openPopup(
    page: Page,
    context: BrowserContext,
    state: BridgeState,
    selector = "a",
  ) {
    const popup = context.waitForEvent("page");
    await page.click(selector);
    const opened = await popup;
    await opened.waitForLoadState("domcontentloaded").catch(() => undefined);
    await settleRedirects(state);
    return opened;
  }

  it("a popup whose FIRST request redirects opens, is refused with a reason, and never crashes", async () => {
    await withBridge(async (page, { state, audit, context }) => {
      await open(page, state, `${app.url}/popup`);
      const opened = await openPopup(page, context, state);
      // Playwright exposes no frame for a popup's first request, so the hop can't be bound to it
      // (round 3): refused and audited; the popup opens on a blank document. The helper checks
      // that no request reached a server outside the audit.
      expect(opened.isClosed()).toBe(false);
      expect(audit()).toContainEqual([
        "GET",
        "blocked",
        "/area/landing",
        "redirect.popup-first-hop",
      ]);
      expect(audit().filter(([, o, p]) => o === "sent" && p === "/area/landing")).toEqual([]);
    });
  });

  it("a popup's first redirect to the same path with a new fragment: refused, never a blank unaudited page", async () => {
    await withBridge(async (page, { state, audit, context }) => {
      await open(page, state, `${app.url}/popup-frag`);
      await openPopup(page, context, state);
      expect(audit()).toContainEqual(["GET", "blocked", "/self-frag", "redirect.popup-first-hop"]);
    });
  });

  it("two popups at once: each refusal is its own, with no state shared between them", async () => {
    await withBridge(async (page, { state, audit, context }) => {
      await open(page, state, `${app.url}/two-popups`);
      await openPopup(page, context, state, "#first");
      await openPopup(page, context, state, "#second");
      expect(audit().filter(([, , , r]) => r === "redirect.popup-first-hop")).toHaveLength(2);
      expect(state.chains.size).toBe(0);
    });
  });

  it("an explicit empty fragment in Location clears the one the navigation started with", async () => {
    await withBridge(async (page, { state }) => {
      state.fragments.set(page.mainFrame(), "#original");
      await open(page, state, `${app.url}/clear-frag#original`);
      expect(page.url()).toBe(`${app.url}/area/landing#`);
    });
  });

  it("a sign-in that lands back on the same page with a new fragment loads the real document", async () => {
    await withBridge(
      async (page, { state, audit }) => {
        await open(page, state, `${app.url}/frag`);
        await page.locator("form").evaluate((form: { submit(): void }) => {
          form.submit();
        });
        await expect.poll(async () => (await page.content()).includes("signed-in view")).toBe(true);
        expect(page.url()).toBe(`${app.url}/frag#dashboard`);
        // The authenticated document request happened, through the guard, with the cookie.
        expect(audit().map(([m, o, p]) => `${m} ${o} ${p}`)).toEqual([
          "GET sent /frag",
          "POST sent /login-frag",
          "GET sent /frag",
        ]);
        expect(app.cookies.get("/frag")).toContain("sid=ok");
      },
      { password: "pw-a" },
    );
  });

  it("concurrent chains in two iframes each stop at their own cap", async () => {
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/frames`);
      await settleRedirects(state);
      await expect
        .poll(() => audit().filter(([, , , r]) => r === "redirect.too-many").length, {
          timeout: 15_000,
        })
        .toBe(2);
      for (const path of ["/loopa", "/loopb"]) {
        expect(audit().filter(([, o, p]) => o === "sent" && p === path)).toHaveLength(
          MAX_REDIRECTS + 1,
        );
      }
    });
  });

  it("a Location without a fragment keeps the one the navigation started with", async () => {
    await withBridge(async (page, { state }) => {
      state.fragments.set(page.mainFrame(), "#original"); // as the provider's navigate() does
      await open(page, state, `${app.url}/plain#original`);
      expect(page.url()).toBe(`${app.url}/area/landing#original`);
    });
  });

  it("the session is bound to the origin it was sent to", async () => {
    await withBridge(async (page, { state }) => {
      state.cookiesBeforeSignIn = new Set();
      await open(page, state, `${app.url}/set-cookies`);
      expect([...state.sessionsByOrigin.keys()]).toEqual([app.url]);
    });
  });
});

describe("subresources (fetch, XHR): a redirect is never followed", () => {
  it("XHR: a network error; the target is never requested", async () => {
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/`);
      // Runs in the page: the browser request under test (a string, as this package has no DOM types).
      const status = await page.evaluate<string>(
        `new Promise((resolve) => {
        const xhr = new XMLHttpRequest();
        xhr.open("GET", ${JSON.stringify("__URL__")});
        xhr.onload = () => resolve("loaded " + xhr.status);
        xhr.onerror = () => resolve("error");
        xhr.send();
      })`.replace("__URL__", `${app.url}/api/redirects`),
      );
      expect(status).toBe("error");
      expect(audit()).toContainEqual([
        "GET",
        "blocked",
        "/api/dest",
        "redirect.subresource-not-followed",
      ]);
    });
  });

  it.each(["follow", "manual", "error"])(
    "fetch redirect=%s: a network error; the target is never requested",
    async (mode) => {
      const before = app.hits.filter((h) => h.startsWith("GET /api/dest")).length;
      await withBridge(async (page, { state, audit }) => {
        await open(page, state, `${app.url}/`);
        const result = await fetchIn(page, `${app.url}/api/redirects`, { redirect: mode });
        expect(result).toHaveProperty("rejected");
        expect(app.hits.filter((h) => h.startsWith("GET /api/dest")).length).toBe(before);
        expect(audit()).toEqual([
          ["GET", "sent", "/"],
          ["GET", "sent", "/api/redirects"],
          ["GET", "blocked", "/api/dest", "redirect.subresource-not-followed"],
        ]);
      });
    },
  );

  it("an off-origin 307 from fetch: the first request ran, the target is never requested", async () => {
    const before = outside.hits.length;
    await withBridge(async (page, { state, audit }) => {
      await open(page, state, `${app.url}/`);
      expect(await fetchIn(page, `${app.url}/api/redirects-out`)).toHaveProperty("rejected");
      expect(outside.hits.length).toBe(before);
      expect(audit()).toContainEqual(["GET", "sent", "/api/redirects-out"]);
      expect(audit()).toContainEqual([
        "GET",
        "blocked",
        "/api",
        "redirect.subresource-not-followed",
      ]);
    });
  });

  it("a non-redirect Location (201 Created) and a 302 without one pass through unchanged", async () => {
    await withBridge(async (page, { state }) => {
      await open(page, state, `${app.url}/`);
      expect(await fetchIn(page, `${app.url}/api/created`)).toMatchObject({
        status: 201,
        location: "/things/7",
      });
      expect(
        await fetchIn(page, `${app.url}/api/no-location`, { redirect: "manual" }),
      ).toMatchObject({
        type: "opaqueredirect",
      });
    });
  });
});
