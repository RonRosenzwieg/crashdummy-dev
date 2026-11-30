import { describe, expect, it } from "vitest";
import {
  extractChunkRefs,
  extractInlineScripts,
  extractScriptRefs,
  literal,
  sourceMapRef,
} from "./bundle.js";
import { INDEX_HTML, INDEX_JS } from "./test-bundles.js";

const PAGE = "http://127.0.0.1:4101/";

describe("extractScriptRefs", () => {
  it("finds module scripts and modulepreloads, resolved against the page", () => {
    expect(extractScriptRefs(INDEX_HTML, PAGE).map((r) => [r.kind, r.url.href])).toEqual([
      ["script", "http://127.0.0.1:4101/assets/index-AbC123.js"],
      ["modulepreload", "http://127.0.0.1:4101/assets/vendor-Xyz789.js"],
      ["script", "https://cdn.third-party.example.test/analytics.js"],
    ]);
  });

  it("ignores other <link> tags", () => {
    expect(
      extractScriptRefs(
        `<link rel="stylesheet" href="/a.css"><link rel="icon" href="/f.ico">`,
        PAGE,
      ),
    ).toEqual([]);
  });
});

describe("extractInlineScripts", () => {
  it("returns only inline script bodies", () => {
    expect(extractInlineScripts(INDEX_HTML)).toEqual([`window.__CONFIG__={env:"prod"}`]);
  });
});

describe("extractChunkRefs", () => {
  const chunk = "http://127.0.0.1:4101/assets/index-AbC123.js";

  it("follows static imports and backtick dynamic imports (Vite 8 output)", () => {
    expect(
      extractChunkRefs(INDEX_JS, chunk)
        .map((u) => u.pathname)
        .sort(),
    ).toEqual(["/assets/admin-Def456.js", "/assets/vendor-Xyz789.js"]);
  });

  it.each([
    [`import("./a.js")`, "/assets/a.js"],
    [`import('../b.mjs')`, "/b.mjs"],
    [`export{x}from"./c.js"`, "/assets/c.js"],
    [`import"./side-effect.js"`, "/assets/side-effect.js"],
    [`const deps=["assets/lazy-1.js","assets/style.css"]`, "/assets/lazy-1.js"],
  ])("resolves %s → %s", (js, path) => {
    expect(extractChunkRefs(js, chunk).map((u) => u.pathname)).toEqual([path]);
  });

  it("ignores non-JS specifiers and template literals with expressions", () => {
    expect(extractChunkRefs("import(`./x.css`);import(`./${name}.js`)", chunk)).toEqual([]);
  });
});

describe("sourceMapRef", () => {
  it("reads the trailing sourceMappingURL comment", () => {
    expect(sourceMapRef(INDEX_JS)).toBe("index-AbC123.js.map");
    expect(sourceMapRef("var a=1;")).toBeUndefined();
  });
});

describe("literal", () => {
  it("matches quoted, single-quoted and backtick strings, with a correct closing quote", () => {
    const re = new RegExp(literal(), "g");
    expect([...`"a" 'b' \`c\` "d'`.matchAll(re)].map((m) => m[2])).toEqual(["a", "b", "c"]);
  });

  it("keeps the backreference right when other groups come first", () => {
    const re = new RegExp(String.raw`(\w+)\(` + literal(2) + String.raw`\)`);
    expect(re.exec("from(`tasks`)")?.[3]).toBe("tasks");
    expect(re.exec('from(`tasks")')).toBeNull();
  });
});
