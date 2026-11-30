import {
  findingId,
  inputKey,
  responseHash,
  type Check,
  type CheckContext,
  type ChangeTarget,
  type Finding,
  type HttpResponse,
  type Observation,
  type Severity,
} from "@crashdummy/core";
import { looksLikeHtml } from "./shared.js";
import { judgedRequest, recordInconclusive } from "../judge.js";

export const EXPOSED_FILES_CHECK_ID = "hygiene.exposed-files";

/** Variable names that browsers get anyway: listing them in a public .env leaks nothing new. */
const PUBLIC_PREFIX = /^(VITE_|NEXT_PUBLIC_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_)/;
/** …unless the name says it is a secret, prefix or not. */
const SECRET_NAME = /SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD|TOKEN|DATABASE_URL|_DSN$/;

/** Names of the variables in a dotenv body, or undefined if it isn't one. Values are discarded. */
export function parseDotenvNames(body: string): string[] | undefined {
  const lines = body
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "" && !l.startsWith("#"));
  if (lines.length === 0) return undefined;
  const names = lines.flatMap((l) => {
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(l);
    return m?.[1] === undefined ? [] : [m[1]];
  });
  // Most lines must be assignments: a page or a JS file with one "a=b" in it is not a .env.
  return names.length > 0 && names.length / lines.length >= 0.8 ? names : undefined;
}

/** A real `.git/HEAD`: a ref or a detached commit hash, and nothing else. */
export function isGitHead(body: string): boolean {
  return /^(ref: refs\/\S+|[0-9a-f]{40}|[0-9a-f]{64})\s*$/.test(body);
}

export function isSecretName(name: string): boolean {
  return SECRET_NAME.test(name) || !PUBLIC_PREFIX.test(name);
}

interface Exposure {
  severity: Severity;
  title: string;
  plainEnglish: string;
  location: string;
  label: string;
  note: string;
  fix: Finding["fix"];
}

interface Probe {
  path: string;
  /** The finding's location (and so its id) if this file is exposed. */
  location: string;
  /** Returns an exposure if the body really is that file. */
  inspect(body: string): Exposure | undefined;
}

const DOTFILES_FIX =
  "Block dotfiles at the host as well (any path starting with /.), so a stray file can't be served again.";

const ENV_PROBE: Probe = {
  path: "/.env",
  location: "/.env",
  inspect(body) {
    const names = parseDotenvNames(body);
    if (names === undefined) return undefined;
    const secrets = names.filter(isSecretName);
    const shown = names.slice(0, 8).join(", ") + (names.length > 8 ? ", …" : "");
    return {
      severity: secrets.length > 0 ? "crash" : "scratch",
      title: "Your .env file is public",
      plainEnglish:
        secrets.length > 0
          ? `Anyone can download your app's .env file. It holds ${String(names.length)} settings, including ${String(secrets.length)} that look secret (${secrets.slice(0, 4).join(", ")}). Treat every one of them as leaked.`
          : `Anyone can download your app's .env file. It only holds browser-public settings (${shown}), so nothing new leaks today, but the next secret added to it would be public.`,
      location: "/.env",
      label: "downloads the app's .env file",
      note: `${String(names.length)} variable(s): ${shown}; values not stored`,
      fix: {
        generic: `${secrets.length > 0 ? `Rotate every secret in it first (${secrets.join(", ")}): they are already public. Then r` : "R"}emove .env from the deployed files (it usually sits in public/ or is copied into the build output) and keep it out of git. Put server secrets in the host's secret settings instead. ${DOTFILES_FIX}`,
        prompts: {
          lovable: `Security fix: the .env file is publicly downloadable from the deployed site at /.env. Make sure no .env file is inside public/ or copied into the build output, add .env to .gitignore, and move any server-only secrets (${secrets.join(", ") || "none today"}) into Supabase Edge Function secrets. Don't change anything else.`,
          cursor: `The deployed site serves /.env. Remove it from public/ and from the build output, add .env* to .gitignore, and configure the host to deny dotfiles. Rotate these secrets, which are already public: ${secrets.join(", ") || "none"}.`,
        },
        changes: [
          { kind: "file", name: ".env", hint: "must not be in public/ or the build output" },
          ...secrets.slice(0, 10).map((name): ChangeTarget => ({
            kind: "secret",
            name,
            hint: "rotate it: it was publicly downloadable",
          })),
          { kind: "route", name: "/.*", hint: "deny dotfiles at the host" },
        ],
        verify: [
          "Requesting /.env returns 404 (or your app's normal not-found page), not the file.",
          ...(secrets.length > 0 ? ["The old values of the rotated secrets no longer work."] : []),
        ],
      },
    };
  },
};

const GIT_PROBE: Probe = {
  path: "/.git/HEAD",
  location: "/.git/",
  inspect(body) {
    if (!isGitHead(body)) return undefined;
    return {
      severity: "crash",
      title: "Your .git folder is public",
      plainEnglish:
        "Your site serves its .git folder. With it, anyone can usually rebuild your whole repository: all the source code and its history, including any secret that was ever committed and later deleted.",
      location: "/.git/",
      label: "downloads the app's .git/HEAD",
      note: "a git repository is served from the site root",
      fix: {
        generic: `Deploy only the build output, never the repository folder, so .git is not on the server. Assume every secret that was ever committed is public and rotate it. ${DOTFILES_FIX}`,
        prompts: {
          lovable:
            "Security fix: the deployed site serves the .git folder (/.git/HEAD is downloadable). Change the deploy so only the build output (e.g. dist/) is published, and make the host deny every path that starts with /.git. Don't change anything else.",
          cursor:
            "The deployed site serves /.git/. Publish only the build output directory (dist/ or .next/), deny /.* at the host, and audit git history for committed secrets (e.g. gitleaks), rotating any you find.",
        },
        changes: [
          {
            kind: "route",
            name: "/.git/",
            hint: "must not be served; deploy only the build output",
          },
          { kind: "secret", name: "anything ever committed", hint: "rotate it" },
        ],
        verify: ["Requesting /.git/HEAD returns 404, not a git ref."],
      },
    };
  },
};

export const PROBES: readonly Probe[] = [ENV_PROBE, GIT_PROBE];

/**
 * "302 https://app.test/login?next=:path": a redirect's status and full destination, or undefined
 * if the response isn't a followable redirect. The whole destination counts, query and fragment
 * included (PR #35 review 3: `/login?file=/.env` is not `/login?file=/x`); the only thing
 * normalized is a query value that echoes the requested path (`?next=/.env`), which is how a
 * catch-all redirect looks for every path. Anything else that differs is a different answer.
 */
export function redirectTarget(
  r: Pick<HttpResponse, "status" | "url" | "headers">,
): string | undefined {
  if (![301, 302, 303, 307, 308].includes(r.status)) return undefined;
  const location = r.headers.get("location");
  if (location === null) return undefined;
  let target: URL;
  let requested: URL;
  try {
    target = new URL(location, r.url);
    requested = new URL(r.url);
  } catch {
    return undefined;
  }
  const echoes = new Set([
    requested.pathname,
    `${requested.pathname}${requested.search}`,
    requested.href,
    `${requested.origin}${requested.pathname}`,
  ]);
  const params = [...target.searchParams].map(([k, v]) => `${k}=${echoes.has(v) ? ":path" : v}`);
  params.sort();
  const query = params.length === 0 ? "" : `?${params.join("&")}`;
  return `${String(r.status)} ${target.origin}${target.pathname}${query}${target.hash}`;
}

/** A path that can't exist, so its answer shows what this host's SPA fallback looks like. */
export function baselinePath(scanId: string): string {
  return `/crashdummy-not-found-${scanId.slice(0, 8)}`;
}

/**
 * Asks for a few files that must never be public (/.env, /.git/HEAD). A 200 is not enough: the
 * body must parse as that file and differ from the host's answer for a path that can't exist,
 * which rules out SPA fallbacks. Contents are inspected in memory; only names and counts are kept.
 */
export const exposedFilesCheck: Check = {
  id: EXPOSED_FILES_CHECK_ID,
  title: "Private files served to the public",
  modes: ["passive", "full"],
  maxRequests: 1 + PROBES.length * 2, // one retry per probe if the answer can't be judged
  appliesTo: () => true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    // The control: what this host answers for a path that can't exist (its SPA fallback, if any,
    // or the redirect it sends every unknown path to). A redirect is a real answer here: it's what
    // the probes are compared with.
    const control = await judgedRequest(
      ctx,
      {
        url: new URL(baselinePath(ctx.scanId), ctx.target.origin),
        followRedirects: false,
        maxBodyBytes: 256 * 1024,
      },
      { accept: (r) => (redirectTarget(r) === undefined ? undefined : "answered") },
    );
    // Without it, a file-shaped fallback page can't be told apart from the real file: nothing is
    // confirmed from a 200 then, and the run is incomplete (PR #35 review).
    const controlFailed = control.response === undefined || control.observation === "inconclusive";
    if (controlFailed) {
      recordInconclusive(
        ctx,
        "anonymous",
        control,
        "this host has a fallback page for unknown paths",
      );
    }
    const baseline = control.response;
    const fallbackHash =
      baseline?.status === 200 && baseline.body !== "" ? responseHash(baseline.body) : undefined;
    const isFallback = (r: HttpResponse) =>
      fallbackHash !== undefined && responseHash(r.body) === fallbackHash;

    const findings: Finding[] = [];
    // A probe that redirects exactly like a path that can't exist (same status, same destination)
    // isn't specially served: that's evidence. Any other redirect leads somewhere unknown, so it
    // stays inconclusive (PR #35 review: a destination named "auth" proves nothing).
    const controlRedirect =
      control.response === undefined ? undefined : redirectTarget(control.response);
    const sameAsControl = (r: HttpResponse): Observation | undefined =>
      controlRedirect !== undefined && redirectTarget(r) === controlRedirect ? "denied" : undefined;
    for (const probe of PROBES) {
      const judged = await judgedRequest(
        ctx,
        {
          url: new URL(probe.path, ctx.target.origin),
          followRedirects: false,
          maxBodyBytes: 256 * 1024,
        },
        {
          accept: sameAsControl,
          // The file itself, even on an error status or cut short, is never retried away.
          evidence: (r) =>
            r.status === 200 &&
            !looksLikeHtml(r) &&
            !isFallback(r) &&
            probe.inspect(r.body) !== undefined,
        },
      );
      // A 5xx or a 429 isn't "not exposed": it's no answer (DESIGN §3.2).
      if (judged.response === undefined || judged.observation === "inconclusive") {
        recordInconclusive(ctx, "anonymous", judged, `${probe.path} is public`);
        continue;
      }
      const response = judged.response;
      if (controlFailed && response.status === 200) {
        ctx.inconclusive("control unavailable");
        ctx.timeline.request("anonymous", response, {
          label: `can't confirm whether ${probe.path} is public: the fallback control failed`,
          ok: false,
          hashBody: false,
        });
        continue;
      }
      const exposure =
        response.status === 200 && !looksLikeHtml(response) && !isFallback(response)
          ? probe.inspect(response.body)
          : undefined;
      if (exposure === undefined) {
        const clean = ctx.timeline.request("anonymous", response, {
          label: `asks for ${probe.path} and gets nothing`,
          ok: false,
          hashBody: false,
          ...(response.status === 200 ? { note: "the app's fallback page, not the file" } : {}),
        });
        // A real answer that isn't the file (judged above, with the control when it's a 200).
        ctx.verified(findingId(EXPOSED_FILES_CHECK_ID, probe.location), {
          observed: `${probe.path}: ${String(response.status)}${response.status === 200 ? " (not the file)" : ""}`,
          events: [clean],
          inputs: [inputKey("exposed-files", probe.path)],
        });
        continue;
      }
      const event = ctx.timeline.request("anonymous", response, {
        label: exposure.label,
        note: exposure.note,
        impact: true,
      });
      const finding: Finding = {
        id: findingId(EXPOSED_FILES_CHECK_ID, exposure.location),
        checkId: EXPOSED_FILES_CHECK_ID,
        severity: exposure.severity,
        confidence: "confirmed",
        title: exposure.title,
        plainEnglish: exposure.plainEnglish,
        location: exposure.location,
        evidence: { events: [event] },
        fix: exposure.fix,
      };
      findings.push(finding);
      ctx.found(finding, [inputKey("exposed-files", probe.path)]); // kept if a later probe stops
    }
    return findings;
  },
};
