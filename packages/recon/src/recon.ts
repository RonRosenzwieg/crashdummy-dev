import {
  BudgetExceededError,
  maskSecret,
  observe,
  ScanKilledError,
  ScopeViolationError,
  sha256Hex,
  transportErrorCode,
  type CollectedAsset,
  type HttpResponse,
  type DetectedBackend,
  type Recon,
  type ReconContext,
  type ReconData,
  type RuntimeBackend,
  emptyStack,
} from "@crashdummy/core";
import { extractChunkRefs, extractInlineScripts, extractScriptRefs } from "./bundle.js";
import { findHints, findSupabase, findTechnologies } from "./fingerprint.js";

export interface HttpReconOptions {
  /** Max JS files to collect. Default 40. */
  maxAssets?: number;
}

/**
 * Milestone 2 recon (DESIGN §3.5): HTTP only. Loads the entry HTML, follows same-origin scripts,
 * modulepreloads and imports, fingerprints the stack, and admits the app's own Supabase project
 * into scope through the backend discovery rule. Every request goes through ctx.http.
 */
export function httpRecon(options: HttpReconOptions = {}): Recon {
  const maxAssets = options.maxAssets ?? 40;
  return {
    async run(ctx: ReconContext): Promise<ReconData> {
      const page = await ctx.http.request({ url: ctx.target.url });
      ctx.timeline.request("anonymous", page, { label: "loads the app", hashBody: false });
      // What couldn't be fetched (a 5xx, a 429, no answer): the checks that read it can't be
      // complete, so the rating says so (PR #35 review). A 404 or an SPA fallback is a real absence.
      const unfetched: string[] = [];
      if (observe(page) === "inconclusive") unfetched.push(`entry page ${String(page.status)}`);
      if (page.truncated) unfetched.push("entry page truncated");

      const assets: CollectedAsset[] = [];
      extractInlineScripts(page.body).forEach((body, i) => {
        assets.push({
          path: `/#inline-${i + 1}`,
          url: `${page.url}#inline-${i + 1}`,
          contentType: "text/javascript",
          body,
        });
      });

      const html = { url: page.url, status: page.status, headers: page.headers, body: page.body };
      // Handed to the runner as it goes: if recon then times out, what it collected is still
      // judged (a secret in it is still a secret) and the rating says recon didn't finish.
      const handOver = () => {
        ctx.collected?.({
          stack: emptyStack(),
          html,
          assets: [...assets],
          backends: [],
          inconclusive: [...unfetched],
        });
      };
      handOver();

      const queue = extractScriptRefs(page.body, page.url).map((r) => r.url);
      const seen = new Set<string>();
      let skippedForeign = 0;
      const scriptCount = () => assets.filter((a) => !a.path.startsWith("/#")).length;
      while (queue.length > 0 && scriptCount() < maxAssets) {
        const url = queue.shift();
        if (url === undefined || seen.has(url.href)) continue;
        seen.add(url.href);
        if (url.origin !== ctx.target.origin) {
          // Third-party scripts (CDNs, analytics) are out of scope: never fetched.
          skippedForeign++;
          continue;
        }
        let res: HttpResponse;
        try {
          res = await ctx.http.request({ url });
        } catch (err) {
          if (err instanceof ScanKilledError) throw err;
          // A budget or scope stop ends collection, not recon: what's collected is still judged,
          // and the gap is on the record (PR #35 review 3).
          if (err instanceof BudgetExceededError || err instanceof ScopeViolationError) {
            unfetched.push(err instanceof BudgetExceededError ? "budget stop" : "scope stop");
            break;
          }
          unfetched.push(transportErrorCode(err));
          continue;
        }
        if (observe(res) === "inconclusive") {
          unfetched.push(String(res.status));
          continue;
        }
        const type = res.headers.get("content-type") ?? "";
        if (res.status !== 200 || /text\/html/i.test(type)) continue; // SPA fallback, not a script
        // A script cut short is judged as far as it goes, but the rest of it wasn't read.
        if (res.truncated) unfetched.push("truncated");
        assets.push({ path: url.pathname, url: url.href, contentType: type, body: res.body });
        queue.push(...extractChunkRefs(res.body, url.href));
        handOver();
      }
      // Scripts past the cap weren't collected: the checks that read the bundle can't be complete.
      const left = queue.filter((u) => !seen.has(u.href) && u.origin === ctx.target.origin);
      if (scriptCount() >= maxAssets && left.length > 0) {
        unfetched.push(`sampling cap: ${String(maxAssets)} scripts collected, more not fetched`);
      }
      const scripts = assets.filter((a) => !a.path.startsWith("/#"));
      ctx.timeline.step("anonymous", "collects the bundle", {
        label: `collects ${scripts.length} script file${scripts.length === 1 ? "" : "s"}`,
        ...(skippedForeign > 0 || unfetched.length > 0
          ? {
              note: [
                ...(skippedForeign > 0
                  ? [`${String(skippedForeign)} third-party script(s) not fetched`]
                  : []),
                ...(unfetched.length > 0
                  ? [`${String(unfetched.length)} couldn't be fetched (no real answer)`]
                  : []),
              ].join("; "),
            }
          : {}),
      });

      const backends: RuntimeBackend[] = [];
      const detected: DetectedBackend[] = [];
      for (const candidate of findSupabase(assets)) {
        const admission = ctx.admitBackend("supabase", candidate.origin);
        detected.push({
          kind: "supabase",
          origin: candidate.origin,
          ...(candidate.projectRef === undefined ? {} : { projectRef: candidate.projectRef }),
          ...(candidate.publicKey === undefined
            ? {}
            : { publicKeyMasked: maskSecret(candidate.publicKey) }),
          inScope: admission.admitted,
          foundIn: candidate.foundIn,
        });
        if (admission.admitted) {
          backends.push({
            kind: "supabase",
            origin: admission.origin,
            ...(candidate.publicKey === undefined ? {} : { publicKey: candidate.publicKey }),
          });
        }
        ctx.timeline.step("anonymous", "finds the backend", {
          label: admission.admitted
            ? "finds the app's Supabase project"
            : "finds a backend outside the scope",
          detail: candidate.origin,
          ok: admission.admitted,
          ...(admission.admitted ? {} : { note: admission.reason }),
        });
      }

      return {
        stack: {
          backends: detected,
          technologies: findTechnologies(page.body, assets),
          assets: assets.map((a) => ({
            path: a.path,
            bytes: Buffer.byteLength(a.body),
            sha256: sha256Hex(a.body),
          })),
          hints: findHints(assets),
        },
        html,
        assets,
        backends,
        ...(unfetched.length === 0 ? {} : { inconclusive: unfetched }),
      };
    },
  };
}
