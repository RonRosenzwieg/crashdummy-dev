import { describe, expect, it } from "vitest";
import {
  describeRequest,
  maskSecret,
  redactParams,
  redactUrlForAudit,
  safeNote,
  templatePath,
} from "./redact.js";

// Fake secrets are assembled at runtime so no secret-shaped literal lives in the repo.
const fake = (...parts: string[]) => parts.join("");

describe("maskSecret", () => {
  it.each([
    [fake("sk_", "live_", "ab12cd34ef56gh78"), "sk_live_ab12…"],
    [fake("sb_", "secret_", "Zx9yQ8wR7vT6uS5"), "sb_secret_Zx9y…"],
    [fake("sk-", "proj-", "aaaabbbbccccdddd"), "sk-proj-aaaa…"],
    [fake("eyJ", "hbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.sig"), "eyJhbGc…"],
    ["plainsecretvalue123", "plai…"],
  ])("masks %s as %s", (secret, masked) => {
    expect(maskSecret(secret)).toBe(masked);
  });

  it("never reveals more than four characters past the prefix, even for short values", () => {
    expect(maskSecret(fake("sk_", "live_", "abc"))).toBe("sk_live_…");
    expect(maskSecret("abc")).toBe("…");
  });
});

describe("templatePath", () => {
  it.each([
    ["/rest/v1/tasks", "/rest/v1/tasks"],
    ["/rest/v1/tasks/8812", "/rest/v1/tasks/:id"],
    ["/api/users/3f2b8c1e-9a4d-4e7b-8c2a-1d2e3f4a5b6c/orders", "/api/users/:uuid/orders"],
    ["/u/dummy-a%40crashtrack.test", "/u/:email"],
    ["/files/0123456789abcdef0123", "/files/:hash"],
    ["/share/Ab3dE5gH7jK9mN1pQ3sT5vW7", "/share/:token"],
    ["/", "/"],
    ["/assets/index-BxQ4.js", "/assets/index-BxQ4.js"],
  ])("%s → %s", (input, expected) => {
    expect(templatePath(input)).toBe(expected);
  });
});

describe("redactParams", () => {
  const params = (query: string) => redactParams(new URLSearchParams(query));

  it("keeps PostgREST operators and replaces the identifier", () => {
    expect(params("id=eq.8812&select=*")).toEqual({ id: "eq.:id", select: "*" });
    expect(params("user_id=eq.3f2b8c1e-9a4d-4e7b-8c2a-1d2e3f4a5b6c")).toEqual({
      user_id: "eq.:uuid",
    });
    expect(params("deleted_at=is.null&done=not.eq.true")).toEqual({
      deleted_at: "is.null",
      done: "not.eq.true",
    });
  });

  it("replaces free-text values, so names and other personal data never reach the timeline", () => {
    expect(params("name=eq.John%20Smith&email=eq.victim%40example.test&q=hello")).toEqual({
      name: "eq.:value",
      email: "eq.:email",
      q: ":value",
    });
  });

  it("redacts sensitive keys entirely", () => {
    expect(
      params(`apikey=${fake("eyJ", "a.b.c")}&access_token=abc&password=hunter2&code=123`),
    ).toEqual({
      apikey: "[redacted]",
      access_token: "[redacted]",
      password: "[redacted]",
      code: "[redacted]",
    });
  });

  it("keeps structural keys such as paging and ordering", () => {
    expect(params("limit=1&offset=20&order=created_at.desc")).toEqual({
      limit: "1",
      offset: "20",
      order: "created_at.desc",
    });
  });

  it("keeps repeated keys instead of silently dropping them", () => {
    expect(params("id=eq.1&id=eq.2")).toEqual({ id: "eq.:id,eq.:id" });
  });
});

describe("redactUrlForAudit", () => {
  it("keeps the real path but removes secrets from the query and JWT segments from the path", () => {
    const jwt = fake("eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln");
    expect(redactUrlForAudit(`https://x.supabase.co/rest/v1/tasks?id=eq.8812&apikey=${jwt}`)).toBe(
      "https://x.supabase.co/rest/v1/tasks?id=eq.%3Aid&apikey=%5Bredacted%5D",
    );
    expect(redactUrlForAudit(`https://x.test/verify/${jwt}?t=${jwt}`)).toBe(
      "https://x.test/verify/:token?t=%3Atoken",
    );
  });

  // Lab #1 drift 2: the audit log kept a dummy's file name and would have kept a public-link token.
  it("keeps only the bucket of a storage object: user folders and file names are user data", () => {
    const id = "53a67ec1-e1e1-41a0-aa2c-488d98d03126";
    for (const kind of ["", "public/", "authenticated/", "sign/", "info/"]) {
      expect(
        redactUrlForAudit(
          `https://p.lovable.cloud/storage/v1/object/${kind}task-files/${id}/t1/passport%20scan.pdf?token=abc`,
        ),
      ).toBe(
        `https://p.lovable.cloud/storage/v1/object/${kind}task-files/:path?token=%5Bredacted%5D`,
      );
    }
  });

  it("hides capability tokens and emails in the path, and keeps IDs and readable segments", () => {
    const linkToken = "9f".repeat(32);
    expect(redactUrlForAudit(`https://app.test/s/${linkToken}`)).toBe("https://app.test/s/:token");
    expect(redactUrlForAudit("https://app.test/invite/aB3dE5fG7hJ9kL1mN3pQ5rS7tU9")).toBe(
      "https://app.test/invite/:token",
    );
    expect(redactUrlForAudit("https://app.test/users/dummy-a%40crashtrack.test/tasks")).toBe(
      "https://app.test/users/:email/tasks",
    );
    const uuid = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
    expect(redactUrlForAudit(`https://x.supabase.co/rest/v1/tasks/${uuid}`)).toBe(
      `https://x.supabase.co/rest/v1/tasks/${uuid}`,
    );
    expect(redactUrlForAudit("https://app.test/assets/index-Bw6wWCux.js")).toBe(
      "https://app.test/assets/index-Bw6wWCux.js",
    );
  });

  it("keeps parameter names but turns values into kinds, through PostgREST operators", () => {
    const audited = (url: string) => decodeURIComponent(redactUrlForAudit(url));
    expect(
      audited(
        "https://x.supabase.co/rest/v1/profiles?select=id,email&email=eq.dummy-a@crashtrack.test&order=created_at.desc",
      ),
    ).toBe(
      "https://x.supabase.co/rest/v1/profiles?select=id,email&email=eq.:email&order=created_at.desc",
    );
    expect(
      audited(`https://x.supabase.co/rest/v1/rpc/get_public_task?_token=${"ab".repeat(32)}`),
    ).toBe("https://x.supabase.co/rest/v1/rpc/get_public_task?_token=:hash");
  });

  // PR #28 re-review, new blocker (a): a function argument must never reach a persisted file.
  it("never stores a filter or function argument value, whatever it holds", () => {
    const audited = (url: string) => decodeURIComponent(redactUrlForAudit(url));
    expect(
      audited(
        "https://x.supabase.co/rest/v1/rpc/find_contact?_name=Jane%20Doe&_phone=%2B972501234567&_open=true&_limit=5",
      ),
    ).toBe(
      "https://x.supabase.co/rest/v1/rpc/find_contact?_name=:value&_phone=:value&_open=true&_limit=:id",
    );
    expect(audited("https://x.supabase.co/rest/v1/tasks?title=ilike.*passport*&limit=10")).toBe(
      "https://x.supabase.co/rest/v1/tasks?title=ilike.:value&limit=10",
    );
  });
});

describe("describeRequest", () => {
  it("builds the request shape stored in timeline events", () => {
    expect(describeRequest("GET", "http://127.0.0.1:54321/rest/v1/tasks?id=eq.8812")).toEqual({
      kind: "request",
      method: "GET",
      origin: "http://127.0.0.1:54321",
      pathTemplate: "/rest/v1/tasks",
      params: { id: "eq.:id" },
    });
  });
});

describe("safeNote", () => {
  it("masks JWTs and emails and truncates", () => {
    const jwt = fake("eyJ", "hbGciOiJIUzI1NiJ9.eyJ.sig");
    expect(safeNote(`found ${jwt} for dummy-a@crashtrack.test`)).toBe("found eyJhbGc… for :email");
    expect(safeNote("x".repeat(300))).toHaveLength(200);
  });
});
