/**
 * Bundle discovery from HTML and JS text. Vite 8 emits template literals, so every string
 * pattern accepts `"`, `'` and `` ` ``.
 */

/**
 * A string literal: quote, then content without quotes, whitespace or `${`. It adds two capture
 * groups (quote, content); `quoteGroup` is the index of the quote group in the full pattern, so
 * the closing-quote backreference stays right when other groups come first.
 */
export function literal(quoteGroup = 1): string {
  return String.raw`(["'\x60])([^"'\x60\s$]+)` + "\\" + String(quoteGroup);
}

export const LITERAL = literal(1);

export interface ScriptRef {
  url: URL;
  kind: "script" | "modulepreload";
}

/** `<script src>` and `<link rel="modulepreload" href>` URLs, resolved against the page. */
export function extractScriptRefs(html: string, pageUrl: string): ScriptRef[] {
  const refs: ScriptRef[] = [];
  for (const tag of html.match(/<(script|link)\b[^>]*>/gi) ?? []) {
    const attrs = attributes(tag);
    if (/^<script/i.test(tag) && attrs.src)
      refs.push({ url: new URL(attrs.src, pageUrl), kind: "script" });
    if (/^<link/i.test(tag) && attrs.rel?.toLowerCase() === "modulepreload" && attrs.href) {
      refs.push({ url: new URL(attrs.href, pageUrl), kind: "modulepreload" });
    }
  }
  return refs;
}

/** Bodies of inline `<script>` elements (no `src`). */
export function extractInlineScripts(html: string): string[] {
  const scripts: string[] = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    if (!/\bsrc\s*=/i.test(m[1] ?? "") && (m[2] ?? "").trim() !== "") scripts.push(m[2] ?? "");
  }
  return scripts;
}

/** Chunks a JS file imports, statically or dynamically, resolved against the chunk's URL. */
export function extractChunkRefs(js: string, chunkUrl: string): URL[] {
  const found = new Set<string>();
  const patterns = [
    new RegExp(String.raw`\bimport\s*\(\s*${LITERAL}\s*\)`, "g"),
    new RegExp(String.raw`\b(?:import|export)\b[^;"'\x60]*?\bfrom\s*${LITERAL}`, "g"),
    new RegExp(String.raw`\bimport\s*${LITERAL}`, "g"),
    // Vite's preload helper lists dependencies as plain strings: "assets/x.js".
    new RegExp(String.raw`(["'\x60])((?:\.{0,2}/)?assets/[\w.-]+\.m?js)\1`, "g"),
  ];
  for (const pattern of patterns) {
    for (const m of js.matchAll(pattern)) {
      const spec = m[2] ?? "";
      if (!/\.m?js(\?|$)/.test(spec)) continue;
      // Vite writes preload deps relative to the site root ("assets/x.js"), imports relative to the chunk.
      const base = spec.startsWith("assets/") ? new URL("/", chunkUrl).href : chunkUrl;
      found.add(new URL(spec, base).href);
    }
  }
  return [...found].map((href) => new URL(href));
}

/** `//# sourceMappingURL=…` of a JS file, if any. */
export function sourceMapRef(js: string): string | undefined {
  return /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m.exec(js)?.[1];
}

function attributes(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  for (const m of tag.matchAll(/([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) {
    attrs[(m[1] ?? "").toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
  }
  return attrs;
}
