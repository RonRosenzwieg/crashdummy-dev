import { describe, expect, it } from "vitest";
import { findingId, responseHash } from "./hashing.js";
import { FindingId, ResponseHash } from "./schemas/index.js";

describe("hashing", () => {
  it("formats response hashes as sha256:<hex>", () => {
    const hash = responseHash("[]");
    expect(ResponseHash.safeParse(hash).success).toBe(true);
    expect(hash).toBe("sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945");
  });

  it("derives a stable finding id from the check and the location", () => {
    const id = findingId("supabase.anon-readable-tables", "public.tasks");
    expect(FindingId.safeParse(id).success).toBe(true);
    expect(id).toBe(findingId("supabase.anon-readable-tables", "public.tasks"));
    expect(id).not.toBe(findingId("supabase.anon-readable-tables", "public.profiles"));
    expect(id.startsWith("supabase.anon-readable-tables:")).toBe(true);
  });
});
