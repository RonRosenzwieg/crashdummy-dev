import type { CollectedAsset } from "@crashdummy/core";
import { describe, expect, it } from "vitest";
import { findHints, findSupabase, findTechnologies, isPublicSupabaseKey } from "./fingerprint.js";
import { ADMIN_JS, ANON, INDEX_HTML, INDEX_JS, jwt, LOCAL_API, SERVICE } from "./test-bundles.js";

const asset = (path: string, body: string): CollectedAsset => ({
  path,
  url: `http://127.0.0.1:4101${path}`,
  contentType: "text/javascript",
  body,
});

describe("findSupabase", () => {
  it("finds the compiled createClient(url, anonKey) pair, with backticks", () => {
    expect(findSupabase([asset("/assets/index.js", INDEX_JS)])).toEqual([
      { origin: LOCAL_API, publicKey: ANON, foundIn: "/assets/index.js" },
    ]);
  });

  it("never offers a service_role key as the key to scan with", () => {
    const onlyService = asset("/assets/admin.js", `fa(\`${LOCAL_API}\`,\`${SERVICE}\`)`);
    expect(findSupabase([onlyService])).toEqual([]);
    expect(isPublicSupabaseKey(SERVICE)).toBe(false);
    // With both chunks, the anon key wins and the service key is ignored.
    expect(
      findSupabase([asset("/assets/admin.js", ADMIN_JS), asset("/assets/index.js", INDEX_JS)])[0]
        ?.publicKey,
    ).toBe(ANON);
  });

  it("pairs a hosted project URL with the anon key for that project ref", () => {
    const ref = "abcdefghijklmnopqrst";
    const other = jwt({ iss: "supabase", role: "anon", ref: "zzzzzzzzzzzzzzzzzzzz" });
    const mine = jwt({ iss: "supabase", role: "anon", ref });
    const body = `const u="https://${ref}.supabase.co";const k1="${other}",k2="${mine}";`;
    expect(findSupabase([asset("/a.js", body)])).toEqual([
      { origin: `https://${ref}.supabase.co`, projectRef: ref, publicKey: mine, foundIn: "/a.js" },
    ]);
  });

  it("accepts publishable keys", () => {
    const key = ["sb_", "publishable_", "ACJWlzQHlZjBrEguHvfOxg"].join("");
    expect(findSupabase([asset("/a.js", `X("${LOCAL_API}","${key}")`)])[0]?.publicKey).toBe(key);
  });

  it("finds a Lovable Cloud backend and pairs it with the bundle's publishable key", () => {
    const host = "https://c--00000000-0000-0000-0000-000000000000-prod.lovable.cloud";
    const key = ["sb_", "publishable_", "bcD9QxA31EPFfufxQlWxkQ"].join("");
    // As Vite inlines the env vars into separate constants (not a createClient literal pair).
    const body = `const P=\`${host}\`;const K="${key}";export const s=Gt(P,K,{auth:{storage:localStorage}});`;
    expect(findSupabase([asset("/assets/index-x.js", body)])).toEqual([
      { origin: host, publicKey: key, foundIn: "/assets/index-x.js" },
    ]);
  });

  it("ignores lovable.cloud hosts that aren't a project backend", () => {
    expect(findSupabase([asset("/a.js", `fetch("https://api.lovable.cloud/x")`)])).toEqual([]);
  });

  it("ignores JWTs from other issuers", () => {
    const foreign = jwt({ iss: "https://auth.example.test", role: "anon" });
    expect(findSupabase([asset("/a.js", `X("${LOCAL_API}","${foreign}")`)])).toEqual([]);
  });
});

describe("findHints", () => {
  it("extracts tables, buckets and RPCs, and ignores Array.from / Buffer.from", () => {
    expect(findHints([asset("/assets/index.js", INDEX_JS)])).toEqual({
      tables: ["profiles", "tasks"],
      buckets: ["attachments"],
      rpcs: ["set_pro"],
    });
  });
});

describe("findTechnologies", () => {
  it("detects Vite and Supabase", () => {
    expect(findTechnologies(INDEX_HTML, [asset("/assets/vendor.js", "/* supabase-js */")])).toEqual(
      ["supabase", "vite"],
    );
  });
});
