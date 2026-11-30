// A tiny app for the browser tests: a sign-in form, a JSON API and a few links. Two auth styles:
// "token" (bearer JWT in localStorage, like Supabase) and "cookie" (session cookie, like a classic
// server app). Passwords and tokens here are test fixtures only.
import { createServer, type Server } from "node:http";

export const USERS = {
  a: { email: "dummy-a@app.test", password: "pw-a", id: "11111111-aaaa-4aaa-8aaa-111111111111" },
  b: { email: "dummy-b@app.test", password: "pw-b", id: "22222222-bbbb-4bbb-8bbb-222222222222" },
};

export interface AppOptions {
  /**
   * token: bearer JWT in localStorage (Supabase-like). cookie: a fetch login that sets a cookie.
   * form: a classic server app, no JavaScript: the form POSTs /login, which answers 302 with the
   * session cookie to a static, server-rendered /dashboard that makes no further request.
   */
  auth: "token" | "cookie" | "form";
  /**
   * form only: where /login lands. dashboard (default): a separate /dashboard page. fragment: back
   * on the page showing the form, with a new fragment (`/#dashboard`), which renders the signed-in
   * view server-side when the session cookie comes with it.
   */
  landing?: "dashboard" | "fragment";
  /** Hide the form behind a "Log in" button. */
  formBehindButton?: boolean;
  /** No sign-in form at all. */
  noForm?: boolean;
  /**
   * Like a Lovable (TanStack Start) app: the server sends an empty shell, and the script draws the
   * form only after a delay, on a client-side redirect to `/auth`.
   */
  clientRendered?: boolean;
  /** With `clientRendered`: how long the script takes to draw the form. */
  renderDelayMs?: number;
}

/** How long a client-rendered test app takes to draw its form. */
export const CLIENT_RENDER_DELAY_MS = 600;

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
export const tokenFor = (id: string) =>
  `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: id, role: "authenticated" })}.${"s".repeat(43)}`;
/** A public key, like Supabase's anon key: a JWT without `sub`. */
export const PUBLIC_KEY = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon" })}.${"p".repeat(43)}`;

function page(options: AppOptions): string {
  const form = options.noForm
    ? "<p>No accounts here.</p>"
    : `<form id="sign-in" ${options.formBehindButton ? 'style="display:none"' : ""}>
        <input name="email" type="email" placeholder="Email" />
        <input name="password" type="password" />
        <button>Continue</button>
      </form>
      ${options.formBehindButton ? '<button id="open">Log in</button>' : ""}`;
  return `<!doctype html><html><head><title>Test app</title>
  <script src="https://cdn.example.invalid/analytics.js"></script>
  </head><body>
  <img src="/logo.png" alt="" />
  ${options.clientRendered === true ? `<template id="later">${form}</template>` : form}
  <a href="/settings">Settings</a> <a href="/logout">Log out</a>
  <div id="out"></div>
  <script type="module" src="/app.js"></script>
  </body></html>`;
}

const APP_JS = (auth: AppOptions["auth"], renderDelayMs = CLIENT_RENDER_DELAY_MS) => `
const later = document.getElementById("later");
if (later) {
  await new Promise((r) => setTimeout(r, ${String(renderDelayMs)}));
  history.replaceState(null, "", "/auth");
  document.body.prepend(later.content.cloneNode(true));
}
const KEY = ${JSON.stringify(PUBLIC_KEY)};
const headers = () => {
  const t = localStorage.getItem("token");
  return { apikey: KEY, authorization: "Bearer " + (t ?? KEY) };
};
fetch("/api/public", { headers: headers() });
// What a careless app does on every page load: a write (marks notifications read), and a live
// connection. Neither may reach the server while Crash Dummy browses.
fetch("/api/mark-read", { method: "POST", headers: headers() });
try { new WebSocket(location.origin.replace("http", "ws") + "/realtime"); } catch {}
const open = document.getElementById("open");
if (open) open.onclick = () => { document.getElementById("sign-in").style.display = "block"; };
const form = document.getElementById("sign-in");
async function load() {
  await fetch("/api/me", { headers: headers() });
  await fetch("/api/notes?select=id,title", { headers: headers() });
  // Database function calls, the way supabase-js makes them: one with safe arguments, one with an
  // email (which must never go into a URL).
  await fetch("/rest/v1/rpc/my_notes", { method: "POST",
    headers: { ...headers(), "content-type": "application/json" }, body: JSON.stringify({ max_rows: 5 }) });
  await fetch("/rest/v1/rpc/find_contact", { method: "POST",
    headers: { ...headers(), "content-type": "application/json" }, body: JSON.stringify({ _email: "someone@app.test" }) });
}
if (form) form.onsubmit = async (e) => {
  e.preventDefault();
  const data = new FormData(form);
  const res = await fetch("/api/login", { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: data.get("email"), password: data.get("password") }) });
  if (!res.ok) return;
  ${auth === "token" ? 'localStorage.setItem("token", (await res.json()).token);' : ""}
  await load();
};
if (localStorage.getItem("token") || ${auth === "cookie" ? "document.cookie.includes('seen')" : "false"}) load();
`;

export interface TestApp {
  url: string;
  hits: string[];
  close(): Promise<void>;
}

export function startApp(options: AppOptions): Promise<TestApp> {
  const hits: string[] = [];
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    hits.push(`${req.method ?? "GET"} ${url.pathname}`);
    const user = Object.values(USERS).find(
      (u) =>
        req.headers.authorization === `Bearer ${tokenFor(u.id)}` ||
        (req.headers.cookie ?? "").includes(`sid=${u.id}`),
    );
    const json = (status: number, body: unknown, extra: Record<string, string | string[]> = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...extra });
      res.end(JSON.stringify(body));
    };
    if (options.auth === "form") {
      if (url.pathname === "/" && req.method === "GET" && user && options.landing === "fragment") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<!doctype html><p>Dashboard of ${user.email}</p>`);
        return;
      }
      if (url.pathname === "/" && req.method === "GET") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<!doctype html><title>Classic app</title><form method="post" action="/login">
          <input name="email" type="email" placeholder="Email" />
          <input name="password" type="password" />
          <button type="submit">Sign in</button></form>`);
        return;
      }
      if (url.pathname === "/login" && req.method === "POST") {
        let body = "";
        req.on("data", (c: Buffer) => (body += c.toString()));
        req.on("end", () => {
          const form = new URLSearchParams(body);
          const match = Object.values(USERS).find(
            (u) => u.email === form.get("email") && u.password === form.get("password"),
          );
          res.writeHead(302, {
            location: match
              ? options.landing === "fragment"
                ? "/#dashboard"
                : "/dashboard"
              : "/?error=1",
            ...(match ? { "set-cookie": `sid=${match.id}; Path=/; HttpOnly` } : {}),
          });
          res.end();
        });
        return;
      }
      if (url.pathname === "/dashboard") {
        res.writeHead(user ? 200 : 302, user ? { "content-type": "text/html" } : { location: "/" });
        res.end(user ? `<!doctype html><p>Dashboard of ${user.email}</p>` : "");
        return;
      }
    }
    if (url.pathname === "/" || url.pathname === "/settings") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(page(options));
      return;
    }
    if (url.pathname === "/app.js") {
      res.writeHead(200, { "content-type": "text/javascript" });
      res.end(APP_JS(options.auth, options.renderDelayMs));
      return;
    }
    if (url.pathname === "/api/login" && req.method === "POST") {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        const { email, password } = JSON.parse(body) as { email: string; password: string };
        const match = Object.values(USERS).find(
          (u) => u.email === email && u.password === password,
        );
        if (!match) {
          json(401, { error: "invalid login" });
          return;
        }
        if (options.auth === "token") {
          json(200, { token: tokenFor(match.id) });
          return;
        }
        json(
          200,
          { ok: true },
          { "set-cookie": [`sid=${match.id}; Path=/; HttpOnly`, "seen=1; Path=/"] },
        );
      });
      return;
    }
    if (url.pathname === "/api/public") {
      json(200, [{ title: "Hello" }]);
      return;
    }
    if (url.pathname === "/api/me") {
      if (user) json(200, { id: user.id, email: user.email });
      else json(401, {});
      return;
    }
    if (url.pathname === "/api/notes") {
      if (user) json(200, [{ id: 1, title: `note of ${user.email}` }]);
      else json(401, []);
      return;
    }
    if (url.pathname === "/rest/v1/rpc/my_notes") {
      if (user) json(200, [{ id: 1, title: `note of ${user.email}` }]);
      else json(401, []);
      return;
    }
    if (url.pathname === "/logout") {
      hits.push("LOGGED OUT");
      res.writeHead(302, { location: "/" });
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });
  // A WebSocket upgrade never reaches the request handler: count it here.
  server.on("upgrade", (req, socket) => {
    hits.push(`WS ${new URL(req.url ?? "/", "http://x").pathname}`);
    socket.destroy();
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      resolve({
        url: `http://127.0.0.1:${String(port)}/`,
        hits,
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
