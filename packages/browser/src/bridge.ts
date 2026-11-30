import {
  HTTP_METHODS,
  MAX_REDIRECTS,
  isRpcPath,
  rpcGetUrl,
  ScopeViolationError,
  type HttpMethod,
  type HttpResponse,
  type RecordedRequest,
  type RecordedRpcCall,
  type ScopedHttp,
} from "@crashdummy/core";
import type { Frame, Route } from "playwright-core";
import {
  forwardableHeaders,
  recordableHeaders,
  sessionSignal,
  type SessionSignal,
} from "./headers.js";

/** Not needed to sign in or to see what the app reads; skipping them saves budget and time. */
const SKIPPED_TYPES = new Set(["image", "media", "font"]);
const RECORDED_TYPES = new Set(["fetch", "xhr"]);

export interface BridgeState {
  /** Cookie names present before the sign-in form was submitted. Undefined until then. */
  cookiesBeforeSignIn?: ReadonlySet<string>;
  /** The latest session seen after submitting. */
  session?: SessionSignal;
  /**
   * The session the browser sent to each origin, by origin. Replays attach only what was sent to
   * the same origin, so an app-origin cookie never reaches a separate API origin.
   */
  sessionsByOrigin: Map<string, SessionSignal>;
  onSignedIn?: () => void;
  requests: RecordedRequest[];
  /** Database functions the app called while signed in (`POST /rest/v1/rpc/<name>`). */
  rpcCalls: RecordedRpcCall[];
  /** URLs seen after submitting the form, any method, sent or not. Capped; addresses only. */
  references: string[];
  blocked: number;
  /** App writes not sent: anything outside the closed list in `classify` (DESIGN §2.2.2). */
  blockedWrites: number;
  /** Live connections (WebSockets, e.g. Supabase Realtime) refused: they'd bypass the scoped client. */
  blockedSockets: number;
  /** The password being typed, so the sign-in request itself can pass. In memory only. */
  password?: string;
  /** Redirects not followed: out of chain limits, a repeated write, a subresource (audited). */
  refusedRedirects: number;
  /**
   * Why each refused or out-of-scope redirect wasn't followed (`redirect.popup-first-hop`…):
   * what the app asked for there was never recorded, so the session's capture is incomplete
   * (`DummySession.captureGaps`, PR #34 review 4).
   */
  captureGaps: string[];
  /**
   * The redirect chain each frame is following, if any. A frame has one navigation at a time, so
   * the chain is bound to the frame and to the target it is heading for; subresource requests and
   * other frames never touch it.
   */
  chains: Map<Frame, Chain>;
  /** Navigations the bridge took over after a redirect, by frame, until they commit or fail. */
  navigations: Map<Frame, Promise<void>>;
  /** The fragment of a navigation the provider started, by frame, for redirects that drop it. */
  fragments: Map<Frame, string>;

  /** A safety stop (kill switch, budget) that must end the sign-in, not just fail one request. */
  fatal?: Error;
}

export type Classification = "forward" | "rpc-as-get" | "block";

/**
 * What the browser may send while the dummies sign in and browse, decided **before** anything is
 * forwarded (DESIGN §2.2.2). Reads pass. Of everything else, only a closed list does: signing in,
 * signing and listing storage files (no row is written), and database functions, which are sent
 * as GET so PostgREST runs them in a read-only transaction. Every other app write is not sent.
 */
export function classify(
  method: string,
  url: string,
  body: string | null = null,
  password?: string,
): Classification {
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return "forward";
  if (method !== "POST") return "block";
  // Signing in: the request that carries the password we typed (any app), or Supabase Auth.
  if (password !== undefined && body !== null && carries(body, password)) return "forward";
  const path = new URL(url).pathname;
  if (path === "/auth/v1/token") return "forward";
  if (/^\/storage\/v1\/object\/(?:sign|list)\/[\w.-]+/.test(path)) return "forward";
  if (isRpcPath(path)) return "rpc-as-get";
  return "block";
}

/** The password as typed, JSON-escaped or form-encoded. */
function carries(body: string, password: string): boolean {
  return [
    password,
    JSON.stringify(password).slice(1, -1),
    encodeURIComponent(password),
    new URLSearchParams({ p: password }).toString().slice(2),
  ].some((form) => form !== "" && body.includes(form));
}

const BLOCKED_WRITE = JSON.stringify({
  code: "CRASHDUMMY_BLOCKED",
  message: "Crash Dummy doesn't send app writes while it browses as a test account.",
});

/**
 * Every browser request goes through the scoped client, so the scope guard, budgets, rate limit
 * and audit log apply to the browser exactly as to checks (DESIGN §2.1). Nothing reaches the
 * network any other way: out-of-scope requests are aborted, never continued, and app writes
 * outside `classify`'s list get a synthetic 503 without being sent.
 */
export async function bridge(route: Route, http: ScopedHttp, state: BridgeState): Promise<void> {
  const request = route.request();
  const url = request.url();
  const method = request.method().toUpperCase();
  if (state.cookiesBeforeSignIn !== undefined) addReference(state, url);
  if (
    SKIPPED_TYPES.has(request.resourceType()) ||
    !/^https?:/.test(url) ||
    !isMethod(method) ||
    state.fatal !== undefined
  ) {
    await route.abort("blockedbyclient");
    return;
  }

  // Decide before forwarding: a write the app makes on page load must never reach the backend.
  const postData = request.postData();
  const decision = classify(method, url, postData, state.password);
  const args = decision === "rpc-as-get" ? rpcArgs(method, url, postData) : undefined;
  const asGet = args === undefined ? undefined : rpcGetUrl(url, args);
  if (decision === "block" || (decision === "rpc-as-get" && asGet === undefined)) {
    state.blockedWrites++;
    http.recordRefused(
      method,
      url,
      decision === "block" ? "app-write.not-sent" : "rpc.arguments-unsafe-for-url",
    );
    await route.fulfill({ status: 503, contentType: "application/json", body: BLOCKED_WRITE });
    return;
  }

  const headers = await request.allHeaders();
  const signal =
    state.cookiesBeforeSignIn === undefined
      ? undefined
      : sessionSignal(headers, state.cookiesBeforeSignIn);

  // Where this navigation sits in the frame's redirect chain (none: a fresh navigation). Any new
  // navigation in the frame ends the previous chain; subresource requests never touch it.
  const frame = request.isNavigationRequest() ? frameOf(route) : undefined;
  let chain: Chain | undefined;
  if (frame !== undefined) {
    const pending = state.chains.get(frame);
    state.chains.delete(frame);
    if (pending?.target === withoutHash(url)) {
      pending.arrived = true;
      chain = pending;
    }
  }

  const sendMethod: HttpMethod = asGet === undefined ? method : "GET";
  let response: HttpResponse;
  try {
    response = await http.request({
      method: sendMethod,
      url: asGet ?? url,
      headers: forwardableHeaders(headers),
      ...(asGet !== undefined || postData === null ? {} : { body: postData }),
      followRedirects: false,
    });
  } catch (err) {
    if (err instanceof ScopeViolationError) state.blocked++;
    else state.fatal = err instanceof Error ? err : new Error(String(err));
    await route.abort(err instanceof ScopeViolationError ? "blockedbyclient" : "failed");
    return;
  }

  if (signal !== undefined) {
    state.session = signal;
    state.sessionsByOrigin.set(new URL(url).origin, signal);
    state.onSignedIn?.();
  }

  // Never hand the browser a followable redirect: Chromium follows a fulfilled 3xx itself, and the
  // next hop never re-enters this route (20.11 probe: navigation, fetch, XHR, script alike).
  const location = response.headers.get("location");
  if (REDIRECT_STATUSES.has(response.status) && location !== null) {
    await redirect(route, http, state, {
      method: sendMethod,
      url,
      location,
      response,
      hops: chain?.hops ?? 0,
      fragment: chain?.fragment ?? (frame === undefined ? "" : (state.fragments.get(frame) ?? "")),
      ...(frame === undefined ? {} : { frame }),
    });
    return;
  }

  if (signal !== undefined) {
    if ((method === "GET" || method === "HEAD") && RECORDED_TYPES.has(request.resourceType())) {
      state.requests.push({
        method,
        url,
        headers: recordableHeaders(headers),
        status: response.status,
        body: response.body,
      });
    }
    if (args !== undefined && RECORDED_TYPES.has(request.resourceType())) {
      if (state.rpcCalls.length < MAX_RPC_CALLS) {
        state.rpcCalls.push({
          url,
          headers: recordableHeaders(headers),
          args,
          status: response.status,
          body: response.body,
        });
      }
    }
  }

  await route.fulfill({
    status: response.status,
    headers: responseHeaders(response.headers),
    body: method === "HEAD" ? "" : response.body,
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

interface RedirectHop {
  /** The method the hop was sent with. */
  method: HttpMethod;
  /** The URL that answered with the redirect. */
  url: string;
  location: string;
  response: HttpResponse;
  /** Hops already taken in this navigation's chain. */
  hops: number;
  /** The fragment of the URL that started this navigation, for a Location without one. */
  fragment: string;
  /** The frame navigating; absent for subresources, and for a popup Chromium hasn't exposed yet. */
  frame?: Frame;
}

/** A redirect chain in progress in one frame. */
export interface Chain {
  /** The URL (without fragment) the frame was sent to. */
  target: string;
  hops: number;
  fragment: string;
  /** Set when the routed request for `target` arrived. */
  arrived: boolean;
}

/**
 * The frame of a navigation request, or undefined. Playwright routes a popup's first request
 * before it exposes the popup's frame, and `request.frame()` then throws.
 */
function frameOf(route: Route): Frame | undefined {
  try {
    return route.request().frame();
  } catch {
    return undefined;
  }
}

/**
 * A redirect, handled so that the next hop goes through the scoped client and the browser keeps
 * its own semantics (DESIGN §2.1, §2.2.2):
 *
 * - **Navigation:** the redirect's cookies reach Chromium on a 204 (so its own jar applies path,
 *   domain, `Secure` and expiry, and the page doesn't move), then the frame navigates to the target
 *   itself: a fresh, routed request with the true URL, fragment, history and origin. When the
 *   target is the page already shown with a new fragment, the document is reloaded so the real
 *   request happens.
 * - **A popup's first request:** its frame isn't exposed yet, so the hop can't be bound to it:
 *   refused and audited (`redirect.popup-first-hop`); the popup opens on a blank document.
 * - **Anything else** (fetch, XHR, script…): not followed. The route can't see fetch's redirect
 *   mode or set `response.url`, and handing the 3xx over means an unguarded hop. The browser gets
 *   a network error, and the audit records why.
 * - **Never:** a hop out of scope, a 307/308 that would repeat a write, more than `MAX_REDIRECTS`
 *   hops in one chain, or a Location that isn't an http(s) URL. Each is recorded, and none stops
 *   the rest of the session.
 */
async function redirect(
  route: Route,
  http: ScopedHttp,
  state: BridgeState,
  hop: RedirectHop,
): Promise<void> {
  const request = route.request();
  const keepsMethod = hop.response.status === 307 || hop.response.status === 308;
  const nextMethod: HttpMethod = keepsMethod || hop.method === "HEAD" ? hop.method : "GET";
  // The browser keeps the redirect's cookies, under its own rules, and stays where it is.
  const stayPut = { status: 204, headers: cookieHeaders(hop.response.headers) };
  const refuse = async (reason: string, target: string) => {
    state.refusedRedirects++;
    state.captureGaps.push(reason);
    http.recordRefused(nextMethod, target, reason);
    if (request.isNavigationRequest()) await route.fulfill(stayPut);
    else await route.abort("failed");
  };

  let target: URL;
  try {
    target = new URL(hop.location, hop.url);
  } catch {
    await refuse("redirect.invalid-location", hop.url);
    return;
  }
  if (target.protocol !== "http:" && target.protocol !== "https:") {
    await refuse("redirect.unsupported-scheme", hop.url);
    return;
  }
  if (!request.isNavigationRequest()) {
    await refuse("redirect.subresource-not-followed", target.href);
    return;
  }
  if (keepsMethod && hop.method !== "GET" && hop.method !== "HEAD") {
    await refuse("redirect.would-repeat-write", target.href);
    return;
  }
  if (http.scopeViolation(target) !== undefined) {
    state.blocked++;
    state.captureGaps.push("scope.redirect-target");
    http.recordRefused(nextMethod, target.href, "scope.redirect-target");
    await route.fulfill(stayPut);
    return;
  }
  const hops = hop.hops + 1;
  if (hops > MAX_REDIRECTS) {
    await refuse("redirect.too-many", target.href);
    return;
  }
  // A Location that omits a fragment keeps the one the navigation started with, as browsers do;
  // an explicit empty one ("…#") clears it.
  if (!hop.location.includes("#") && hop.fragment !== "") target.hash = hop.fragment;
  const frame = hop.frame;
  if (frame === undefined) {
    // A popup's first request: Playwright routes it before it exposes the popup's frame, so the
    // continuation can't be bound to the popup that started it (PR #34 review, round 3), and a
    // popup whose only navigation got a 204 never opens. So the redirect is refused and audited,
    // and the popup gets a blank document (it opens, and stays there). Nothing leaves the guard.
    state.refusedRedirects++;
    state.captureGaps.push("redirect.popup-first-hop");
    http.recordRefused(nextMethod, target.href, "redirect.popup-first-hop");
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      headers: cookieHeaders(hop.response.headers),
      body: "<!doctype html><title>Redirect not followed</title>",
    });
    return;
  }
  const record: Chain = {
    target: withoutHash(target.href),
    hops,
    fragment: target.hash,
    arrived: false,
  };
  state.chains.set(frame, record);

  // Mark the navigation in progress before the 204 lands, so whoever started it (page.goto, a
  // form submit) can wait for this frame's chain instead of reading the 204 as a failure.
  let done = (): void => undefined;
  const mine = new Promise<void>((resolve) => {
    done = resolve;
  });
  state.navigations.set(frame, mine);
  await route.fulfill(stayPut);
  void follow(frame, target, record)
    .catch(() => undefined)
    .then(() => {
      // A follow-up that never reached the route (cancelled, frame gone) is on the record too.
      if (!record.arrived && state.chains.get(frame) === record) {
        state.chains.delete(frame);
        state.refusedRedirects++;
        state.captureGaps.push("redirect.follow-up-failed");
        http.recordRefused(nextMethod, target.href, "redirect.follow-up-failed");
      }
      // Only this hop's own entry: the next hop of the chain may already have replaced it.
      if (state.navigations.get(frame) === mine) state.navigations.delete(frame);
      done();
    });
}

/**
 * Sends the frame to the redirect's target as a fresh, routed navigation. When the target is the
 * page already shown with only a different fragment, `goto` alone would be a same-document change
 * with no request (the app's authenticated landing would never load), so the document is then
 * reloaded: a real request, with the fragment already in place, as a native redirect would do.
 */
async function follow(frame: Frame, target: URL, record: Chain): Promise<void> {
  // A frame on its first navigation (an iframe, a popup) has no URL yet: never "the same page".
  const current = frame.url();
  const sameDocument = /^https?:/.test(current) && withoutHash(current) === record.target;
  await frame.goto(target.href, { waitUntil: "commit" });
  if (sameDocument && !record.arrived) {
    const page = frame.page();
    await Promise.all([
      // The response, not the request: by then the route has seen it and marked the arrival.
      page.waitForResponse((r) => r.frame() === frame && r.request().isNavigationRequest(), {
        timeout: 10_000,
      }),
      frame.evaluate("location.reload()"),
    ]);
  }
}

function withoutHash(url: string): string {
  const u = new URL(url);
  u.hash = "";
  return u.href;
}

/** Only the `Set-Cookie` lines, for the browser's own cookie jar. */
function cookieHeaders(headers: Headers): Record<string, string> {
  const cookies = headers.getSetCookie();
  return cookies.length > 0 ? { "set-cookie": cookies.join("\n") } : {};
}

/**
 * Waits for the navigation chain the bridge took over in `frame` (or in every frame) to commit or
 * fail. A navigation that met a redirect ends in Chromium as an aborted request, so whoever
 * started it waits here for the frame's own chain, never another frame's.
 */
export async function settleRedirects(state: BridgeState, frame?: Frame): Promise<void> {
  for (let n = 0; n <= MAX_REDIRECTS + 1; n++) {
    const pending =
      frame === undefined ? [...state.navigations.values()] : [state.navigations.get(frame)];
    const waiting = pending.filter((p): p is Promise<void> => p !== undefined);
    if (waiting.length === 0) return;
    await Promise.all(waiting);
  }
}

export const MAX_REFERENCES = 200;
export const MAX_RPC_CALLS = 50;
const MAX_RPC_BODY = 16 * 1024;

/** The JSON object a PostgREST function call carries, or undefined if it isn't one. */
export function rpcArgs(
  method: string,
  url: string,
  body: string | null,
): Record<string, unknown> | undefined {
  if (method !== "POST" || !/^\/rest\/v1\/rpc\/[A-Za-z_]\w*$/.test(new URL(url).pathname)) {
    return undefined;
  }
  if (body === null || body.trim() === "") return {};
  if (body.length > MAX_RPC_BODY) return undefined;
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

function addReference(state: BridgeState, url: string): void {
  if (!/^https?:/.test(url) || state.references.length >= MAX_REFERENCES) return;
  if (!state.references.includes(url)) state.references.push(url);
}

/** The transport already decoded the body; length and encoding headers would now be wrong. */
function responseHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, name) => {
    if (!["content-encoding", "content-length", "transfer-encoding", "set-cookie"].includes(name))
      out[name] = value;
  });
  const cookies = headers.getSetCookie();
  // Playwright takes several Set-Cookie values as one header, separated by newlines.
  if (cookies.length > 0) out["set-cookie"] = cookies.join("\n");
  return out;
}

function isMethod(method: string): method is HttpMethod {
  return (HTTP_METHODS as readonly string[]).includes(method);
}
