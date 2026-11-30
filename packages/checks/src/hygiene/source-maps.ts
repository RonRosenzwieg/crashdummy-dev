import {
  findingId,
  inputKey,
  type Check,
  type CheckContext,
  type Finding,
  type HttpResponse,
  type TimelineEvent,
} from "@crashdummy/core";
import { sourceMapRef } from "@crashdummy/recon";
import { looksLikeHtml, sameOriginUrl } from "./shared.js";
import { judgedRequest, recordInconclusive } from "../judge.js";

export const SOURCE_MAPS_CHECK_ID = "hygiene.source-maps";

/** Maps fetched to confirm. One proves the issue; a few give a count without crawling the app. */
export const MAX_MAPS_PROBED = 3;

export interface SourceMapSummary {
  sources: number;
  withContent: boolean;
}

/**
 * Parses a body as a v3 source map. Returns only counts: the map's contents (the app's source
 * code) are never kept or written anywhere.
 */
export function parseSourceMap(body: string): SourceMapSummary | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const map = parsed as Record<string, unknown>;
  if (map.version !== 3 || typeof map.mappings !== "string" || !Array.isArray(map.sources)) {
    return undefined;
  }
  return {
    sources: map.sources.length,
    withContent: Array.isArray(map.sourcesContent) && map.sourcesContent.some((c) => c !== null),
  };
}

/** One script of the bundle, by path: the same key the secrets check uses for it. */
function scriptInput(path: string): string {
  return inputKey("asset", path);
}

/**
 * A source map cut short by the body limit (maps are often megabytes): the start of a v3 map is
 * proof enough that one is served, so a truncated map is evidence, never absence (PR #35 review 3).
 */
export function parseSourceMapPrefix(body: string): SourceMapSummary | undefined {
  // Keys come in any order, but `version` is near the start (it's a short header field).
  if (!/^\s*\{/.test(body) || !/"version"\s*:\s*3\b/.test(body.slice(0, 2048))) return undefined;
  if (!/"(?:mappings|sources)"\s*:/.test(body)) return undefined;
  const sources = /"sources"\s*:\s*\[([^\]]*)\]/.exec(body)?.[1];
  return {
    sources: sources === undefined ? 0 : (sources.match(/"(?:[^"\\]|\\.)*"/g) ?? []).length,
    withContent: /"sourcesContent"\s*:\s*\[\s*"/.test(body),
  };
}

function summarize(response: HttpResponse): SourceMapSummary | undefined {
  if (response.status !== 200 || looksLikeHtml(response)) return undefined;
  return response.truncated ? parseSourceMapPrefix(response.body) : parseSourceMap(response.body);
}

/**
 * Follows `//# sourceMappingURL=` comments in the collected bundle (never guesses `.map` URLs)
 * and confirms that a map is really served, not the SPA fallback. Inline `data:` maps are in the
 * bundle itself and are reported without a request.
 */
export const sourceMapsCheck: Check = {
  id: SOURCE_MAPS_CHECK_ID,
  title: "Source maps served to the public",
  modes: ["passive", "full"],
  readsRecon: true, // judges recon's inputs: a recon gap makes it incomplete
  maxRequests: MAX_MAPS_PROBED * 2, // one retry per map if the answer can't be judged
  appliesTo: () => true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const scripts = ctx.recon.assets.filter((a) => !a.path.startsWith("/#"));
    const linked: { script: string; url: URL }[] = [];
    let inline = 0;
    // The scripts whose maps are proven exposed: a re-crash must see each of them again, clean.
    const exposedIn: string[] = [];
    for (const asset of scripts) {
      const ref = sourceMapRef(asset.body);
      if (ref === undefined) continue;
      if (ref.startsWith("data:")) {
        inline++;
        exposedIn.push(scriptInput(asset.path));
        continue;
      }
      const url = sameOriginUrl(ref, asset.url, ctx.target.origin);
      if (url !== undefined) linked.push({ script: asset.path, url });
    }

    const confirmed: { script: string; summary: SourceMapSummary }[] = [];
    const frames: TimelineEvent[] = [];
    // The finding as proven so far: recorded after each confirmed map, so a later probe that
    // stops the check can't erase it (PR #35 review).
    const build = (): Finding => {
      const exposed = confirmed.length + inline;
      const sourceFiles = confirmed.reduce((sum, c) => sum + c.summary.sources, 0);
      const withSource = inline > 0 || confirmed.some((c) => c.summary.withContent);
      return {
        id: findingId(SOURCE_MAPS_CHECK_ID, "bundle source maps"),
        checkId: SOURCE_MAPS_CHECK_ID,
        severity: "scratch",
        confidence: "confirmed",
        title: "Your source code is public through source maps",
        plainEnglish: `Your deployed JavaScript ships source maps${sourceFiles > 0 ? ` covering ${String(sourceFiles)} source files` : ""}${withSource ? ", including the original code and comments" : ""}. Anyone can read the app as you wrote it, which makes it much easier to find mistakes to exploit. It is not a hole by itself.`,
        location: "source maps of the JavaScript bundle",
        evidence: { events: frames },
        fix: {
          generic: `Turn off production source maps (Vite: build.sourcemap = false; Next.js: productionBrowserSourceMaps = false), or upload them privately to your error tracker instead of deploying them. ${String(exposed)} script file(s) are affected.`,
          prompts: {
            lovable:
              "Security fix: the production build publishes JavaScript source maps. Set build.sourcemap to false in vite.config.ts (or the equivalent for this project) so .map files are no longer deployed. Don't change anything else.",
            cursor:
              "Disable public source maps in the production build: set build.sourcemap = false in vite.config.ts (or productionBrowserSourceMaps = false in next.config). If the error tracker needs them, use 'hidden' maps and upload them in CI instead of deploying them.",
          },
          changes: [
            {
              kind: "file",
              name: "vite.config.ts (or the bundler config)",
              hint: "build.sourcemap = false",
            },
          ],
          verify: [
            "The built JavaScript has no sourceMappingURL comment, and no .map files are deployed.",
          ],
        },
      };
    };

    // Embedded maps are proven by the bundle alone, before any request: record that finding
    // first, so no later request (a budget stop, a timeout) can erase it (PR #35 review).
    if (inline > 0) {
      frames.push(
        ctx.timeline.step("anonymous", "inspects the bundle", {
          label: `finds ${String(inline)} source map(s) embedded in the JavaScript`,
          impact: true,
        }),
      );
      ctx.found(build(), exposedIn);
    }

    for (const { script, url } of linked.slice(0, MAX_MAPS_PROBED)) {
      const judged = await judgedRequest(
        ctx,
        { url, followRedirects: false },
        { evidence: (r) => summarize(r) !== undefined },
      );
      if (judged.response === undefined || judged.observation === "inconclusive") {
        recordInconclusive(ctx, "anonymous", judged, `the source map of ${script} is public`);
        continue;
      }
      const response = judged.response;
      const summary = summarize(response);
      if (summary === undefined) {
        ctx.timeline.request("anonymous", response, {
          label: "asks for a source map and gets none",
          ok: false,
          hashBody: false,
        });
        continue;
      }
      confirmed.push({ script, summary });
      exposedIn.push(scriptInput(script));
      frames.push(
        ctx.timeline.request("anonymous", response, {
          label: `downloads the source map of ${script}`,
          note: `${String(summary.sources)} source file(s)${summary.withContent ? ", with full source code" : ""}; contents not stored`,
          hashBody: false,
          impact: true,
        }),
      );
      ctx.found(build(), exposedIn);
    }

    // Maps past the cap weren't probed. Once one is proven the finding stands and more change
    // nothing; before that, an unprobed map could be the one that's served (PR #35 review 3).
    if (frames.length === 0 && linked.length > MAX_MAPS_PROBED) {
      ctx.inconclusive(
        `sampling cap: ${String(MAX_MAPS_PROBED)} of ${String(linked.length)} linked source maps`,
      );
    }
    if (frames.length === 0) {
      if (linked.length === 0) {
        ctx.timeline.step("anonymous", "inspects the bundle", {
          label: `finds no source maps in ${String(scripts.length)} script file(s)`,
        });
      }
      // No safe observation (#46): an old map URL can stay public after its reference is
      // removed, so a source-map finding is never re-verified as fixed yet.
      return [];
    }

    return [build()];
  },
};
