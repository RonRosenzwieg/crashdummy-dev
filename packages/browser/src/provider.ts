import type {
  Credentials,
  DummyActor,
  DummySession,
  SessionContext,
  SessionProvider,
} from "@crashdummy/core";
import { normalizeFormWaitMs } from "@crashdummy/core";
import { chromium, type Browser, type Locator, type Page } from "playwright-core";
import { bridge, settleRedirects, type BridgeState } from "./bridge.js";

export interface BrowserSignInOptions {
  /** Launches the browser. Default: headless Chromium. Tests inject their own. */
  launch?: () => Promise<Browser>;
  /** Per-dummy limit, including page loads. Default 60 s. */
  timeoutMs?: number;
  /** Per-dummy request cap, including the app's own scripts. Default 150. */
  maxRequests?: number;
  /** How long to wait for a signed-in request after submitting the form. Default 15 s. */
  signInWaitMs?: number;
  /** Extra same-origin pages to open after signing in, to see more reads. Default 3. */
  maxPages?: number;
  /**
   * How long to wait for a sign-in form, or a Sign in button, to appear. Client-rendered apps
   * draw it only after their scripts run, often after redirecting to `/auth`, and at a human
   * request rate that can take well over 10 s (Lab #2, Base44). Default 30 s. A scan's
   * `budget.formWaitMs` overrides it.
   */
  formWaitMs?: number;
}

/** How long sign-in waits for a form by default. */
export const DEFAULT_FORM_WAIT_MS = 30_000;

const SIGN_IN_LABEL = /^\s*(sign|log)\s*-?\s*in\s*$|^\s*login\s*$/i;
/** Never followed while browsing: they end the session or change data. */
const UNSAFE_LINK = /log\s*-?\s*out|sign\s*-?\s*out|delete|remove|destroy|unsubscribe|cancel/i;

const EMAIL_FIELD = [
  'input[type="email"]',
  'input[autocomplete="username"]',
  'input[autocomplete="email"]',
  'input[name*="email" i]',
  'input[id*="email" i]',
  'input[placeholder*="email" i]',
].join(", ");

/**
 * Signs a dummy in through the app's own sign-in form in headless Chromium and records the reads
 * the app makes for it (DESIGN §3.1.1). Stack-agnostic: it doesn't call any auth API itself, it
 * types the owner's test credentials into the form like a person would.
 *
 * One browser per scan, one isolated context per dummy. Every request goes through `ctx.http`.
 * Credentials are typed into the page only; they are never logged or stored.
 */
export function browserSignIn(options: BrowserSignInOptions = {}): SessionProvider {
  let browser: Promise<Browser> | undefined;
  const launch = options.launch ?? (() => chromium.launch({ headless: true }));

  return {
    timeoutMs: options.timeoutMs ?? 60_000,
    maxRequests: options.maxRequests ?? 150,

    async signIn(ctx: SessionContext, actor: DummyActor, credentials: Credentials) {
      browser ??= launch();
      const context = await (await browser).newContext({ serviceWorkers: "block" });
      const closeOnAbort = () => void context.close().catch(() => undefined);
      ctx.signal.addEventListener("abort", closeOnAbort, { once: true });

      const state: BridgeState = {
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
      };
      const signedIn = new Promise<void>((resolve) => (state.onSignedIn = resolve));
      await context.route("**/*", (route) => bridge(route, ctx.http, state));
      // page.route doesn't see WebSockets (e.g. Supabase Realtime): they'd go straight to the
      // network, past the scope guard and the audit. None is connected (DESIGN §2.2.2).
      await context.routeWebSocket(/.*/, (socket) => {
        state.blockedSockets++;
        void socket.close({ code: 1008, reason: "Crash Dummy doesn't open live connections" });
      });

      try {
        const page = await context.newPage();
        page.setDefaultTimeout(10_000);
        await navigate(page, ctx.target.url, state);

        const form = await findSignInForm(
          page,
          normalizeFormWaitMs(ctx.formWaitMs ?? options.formWaitMs ?? DEFAULT_FORM_WAIT_MS),
        );
        state.cookiesBeforeSignIn = new Set((await context.cookies()).map((c) => c.name));
        await form.email.fill(credentials.email);
        state.password = credentials.password; // lets the sign-in request itself through
        await form.password.fill(credentials.password);
        await form.password.press("Enter");
        const waitMs = options.signInWaitMs ?? 15_000;
        if (!(await within(signedIn, 3_000)) && form.submit !== undefined) {
          await form.submit.click().catch(() => undefined); // forms that ignore Enter
        }
        if (!(await within(signedIn, waitMs))) {
          throw (
            state.fatal ??
            new Error(
              "submitted the sign-in form, but the app never made a signed-in request (wrong password, email not confirmed, or a sign-in flow we don't support yet)",
            )
          );
        }
        await settle(page, state);
        const pages = await browse(page, ctx.target.origin, options.maxPages ?? 3, state);
        if (state.fatal) throw state.fatal;

        const session = state.session;
        if (session === undefined) throw new Error("lost the session after signing in");
        ctx.timeline.step(actor, "signs in", {
          label: `signs in and the app makes ${String(state.requests.length)} signed-in read${state.requests.length === 1 ? "" : "s"}`,
          detail: `${String(pages)} page${pages === 1 ? "" : "s"}`,
          ...(blockedNote(state) === undefined ? {} : { note: blockedNote(state) }),
        });
        const result: DummySession = {
          actor,
          identity: {
            email: credentials.email,
            markers: credentials.markers ?? [],
            ...(credentials.shared === undefined ? {} : { shared: credentials.shared }),
            ...(session.userId === undefined ? {} : { userId: session.userId }),
          },
          authHeaders: session.headers,
          // Bound to where the browser sent them: replays attach only same-origin credentials.
          authHeadersByOrigin: Object.fromEntries(
            [...state.sessionsByOrigin].map(([origin, signal]) => [origin, signal.headers]),
          ),
          requests: state.requests,
          references: state.references,
          rpcCalls: state.rpcCalls,
          // A refused redirect means part of the app was never captured: the checks that use
          // this session can't call anything clean from it (the runner marks them incomplete).
          ...(state.captureGaps.length === 0 ? {} : { captureGaps: [...state.captureGaps] }),
        };
        return result;
      } finally {
        ctx.signal.removeEventListener("abort", closeOnAbort);
        await context.close().catch(() => undefined);
      }
    },

    async close() {
      if (browser === undefined) return;
      const b = browser;
      browser = undefined;
      await (await b).close().catch(() => undefined);
    },
  };
}

interface SignInForm {
  email: Locator;
  password: Locator;
  submit?: Locator;
}

/**
 * Finds the email and password fields, clicking a "Sign in" link or button first if needed.
 * Waits up to `waitMs` for either to render: `domcontentloaded` is long before a client-rendered
 * app (Lovable, Bolt, most SPAs) has drawn anything.
 */
export async function findSignInForm(page: Page, waitMs: number): Promise<SignInForm> {
  const password = page.locator('input[type="password"]').filter({ visible: true }).first();
  const trigger = page
    .getByRole("link", { name: SIGN_IN_LABEL })
    .or(page.getByRole("button", { name: SIGN_IN_LABEL }))
    .first();
  await password
    .or(trigger)
    .first()
    .waitFor({ state: "visible", timeout: waitMs })
    .catch(() => undefined); // nothing rendered: reported below as "no sign-in form"
  if ((await password.count()) === 0) {
    if ((await trigger.count()) > 0) {
      await trigger.click();
      await password.waitFor({ state: "visible", timeout: 5_000 }).catch(() => undefined);
    }
  }
  if ((await password.count()) === 0) {
    throw new Error(
      `found no sign-in form within ${String(Math.round(waitMs / 1000))} s (no visible password field, no Sign in link; raise formWaitMs if the app draws it later)`,
    );
  }
  const form = password.locator("xpath=ancestor::form[1]");
  const inForm = (await form.count()) > 0;
  const scope = inForm ? form : page.locator("body");
  let email = scope.locator(EMAIL_FIELD).filter({ visible: true }).first();
  if ((await email.count()) === 0) {
    email = scope
      .locator('input[type="text"], input:not([type])')
      .filter({ visible: true })
      .first();
  }
  if ((await email.count()) === 0) throw new Error("found a password field but no email field");
  const submit = inForm
    ? form.locator('button[type="submit"], button:not([type]), input[type="submit"]').first()
    : undefined;
  return {
    email,
    password,
    ...(submit !== undefined && (await submit.count()) > 0 ? { submit } : {}),
  };
}

/** Opens a few same-origin pages the app links to, never ones that sign out or change data. */
async function browse(
  page: Page,
  origin: string,
  maxPages: number,
  state: BridgeState,
): Promise<number> {
  // Read through the locator API: typed, and capped so a link-heavy page stays cheap.
  const anchors = page.locator("a[href]");
  const links: { href: string; text: string }[] = [];
  const count = Math.min(await anchors.count(), 50);
  for (let i = 0; i < count; i++) {
    const anchor = anchors.nth(i);
    const href = await anchor.getAttribute("href").catch(() => null);
    if (href !== null) {
      links.push({ href, text: (await anchor.textContent().catch(() => null)) ?? "" });
    }
  }
  const start = new URL(page.url());
  const seen = new Set([start.pathname]);
  const targets: string[] = [];
  for (const { href, text } of links) {
    if (targets.length >= maxPages) break;
    let url: URL;
    try {
      url = new URL(href, page.url());
    } catch {
      continue;
    }
    if (
      url.origin !== origin ||
      seen.has(url.pathname) ||
      UNSAFE_LINK.test(`${url.pathname} ${text}`)
    )
      continue;
    seen.add(url.pathname);
    targets.push(url.href);
  }
  for (const href of targets) {
    await navigate(page, href, state).catch(() => undefined);
    await settle(page, state);
  }
  return 1 + targets.length;
}

/**
 * Opens a URL. When the app redirects, the bridge takes the navigation over (DESIGN §2.1): the
 * original one ends as aborted in Chromium, and the page lands on the target a moment later.
 */
async function navigate(page: Page, url: string, state: BridgeState): Promise<void> {
  const frame = page.mainFrame();
  const fragment = new URL(url).hash;
  if (fragment !== "") state.fragments.set(frame, fragment);
  try {
    await page.goto(url, { waitUntil: "domcontentloaded" }).catch((err: unknown) => {
      if (!state.navigations.has(frame)) throw err;
    });
    await settleRedirects(state, frame);
  } finally {
    state.fragments.delete(frame);
  }
  await page.waitForLoadState("domcontentloaded").catch(() => undefined);
}

/** Waits for redirects to land and the network to go quiet, but never longer than a few seconds. */
async function settle(page: Page, state: BridgeState): Promise<void> {
  await settleRedirects(state);
  await page.waitForLoadState("networkidle", { timeout: 5_000 }).catch(() => undefined);
}

async function within(promise: Promise<void>, ms: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<false>((resolve) => {
    timer = setTimeout(() => {
      resolve(false);
    }, ms);
  });
  try {
    return await Promise.race([promise.then(() => true as const), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** "2 app writes not sent, 4 out-of-scope requests blocked, 1 live connection refused" */
function blockedNote(state: BridgeState): string | undefined {
  const parts = [
    [state.blockedWrites, "app write", "not sent"],
    [state.blocked, "out-of-scope request", "blocked"],
    [state.blockedSockets, "live connection", "refused"],
    [state.refusedRedirects, "redirect", "not followed"],
  ] as const;
  const text = parts
    .filter(([n]) => n > 0)
    .map(([n, what, verb]) => `${String(n)} ${what}${n === 1 ? "" : "s"} ${verb}`)
    .join(", ");
  return text === "" ? undefined : text;
}
