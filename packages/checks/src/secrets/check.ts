import {
  findingId,
  inputKey,
  maskSecret,
  sha256Hex,
  type Check,
  type CheckContext,
  type CollectedAsset,
  type Finding,
} from "@crashdummy/core";
import { findJwts, isSupabaseJwt, jwtRole } from "@crashdummy/recon";
import { SECRET_PATTERNS, type SecretPattern } from "./patterns.js";

export const SECRETS_CHECK_ID = "secrets.leaked-keys";

interface Hit {
  pattern: SecretPattern;
  secret: string;
  asset: CollectedAsset;
}

const SERVICE_ROLE: SecretPattern = {
  kind: "supabase-service-role",
  label: "Supabase service_role key",
  pattern: /$^/g,
  severity: "totaled",
  confidence: "confirmed",
  rotate: "Supabase dashboard → Project Settings → API Keys (roll the JWT secret / legacy keys)",
};

/** Finds secrets in the collected bundle. Sends no requests; a found key is never used. */
export function findSecrets(assets: readonly CollectedAsset[], nowSeconds: number): Hit[] {
  const hits = new Map<string, Hit>();
  for (const asset of assets) {
    for (const jwt of findJwts(asset.body)) {
      if (!isSupabaseJwt(jwt) || jwtRole(jwt) !== "service_role") continue;
      const exp = typeof jwt.payload.exp === "number" ? jwt.payload.exp : undefined;
      const expired = exp !== undefined && exp < nowSeconds;
      const pattern = expired ? { ...SERVICE_ROLE, confidence: "likely" as const } : SERVICE_ROLE;
      if (!hits.has(jwt.token)) hits.set(jwt.token, { pattern, secret: jwt.token, asset });
    }
    for (const pattern of SECRET_PATTERNS) {
      for (const m of asset.body.matchAll(pattern.pattern)) {
        if (!hits.has(m[0])) hits.set(m[0], { pattern, secret: m[0], asset });
      }
    }
  }
  return [...hits.values()];
}

export const secretsCheck: Check = {
  id: SECRETS_CHECK_ID,
  title: "Secrets shipped to the browser",
  modes: ["passive", "full"],
  readsRecon: true, // judges recon's inputs: a recon gap makes it incomplete
  appliesTo: () => true,
  run(ctx: CheckContext): Promise<Finding[]> {
    const nowSeconds = Math.floor(ctx.clock.wallTime().getTime() / 1000);
    const findings = findSecrets(ctx.recon.assets, nowSeconds).map((hit) => {
      const finding = toFinding(ctx, hit);
      ctx.found(finding, [assetInput(hit.asset.path)]); // proven in this script
      return finding;
    });
    ctx.timeline.step("anonymous", "inspects the bundle", {
      label:
        findings.length === 0
          ? `inspects ${String(ctx.recon.assets.length)} script file(s) and finds no secrets`
          : `inspects ${String(ctx.recon.assets.length)} script file(s)`,
    });
    // No safe observation (#46): a secret is never re-verified as fixed yet. Pathname, query
    // and every copy of a script would all have to match, and the old URL be probed directly.
    return Promise.resolve(findings);
  },
};

/** One script of the bundle, by path. */
function assetInput(path: string): string {
  return inputKey("asset", path);
}

function toFinding(ctx: CheckContext, { pattern, secret, asset }: Hit): Finding {
  const masked = maskSecret(secret);
  const event = ctx.timeline.step("anonymous", "inspects the bundle", {
    label: `finds a ${pattern.label} in the app's JavaScript`,
    detail: asset.path,
    note: masked,
    impact: true,
  });
  const isServiceRole =
    pattern.kind === "supabase-service-role" || pattern.kind === "supabase-secret-key";
  const plainEnglish = isServiceRole
    ? `Your app's public JavaScript contains the ${pattern.label} (${masked}). Anyone who opens the app can copy it and read, change or delete every row in your database, bypassing all row-level security.`
    : `Your app's public JavaScript contains a ${pattern.label} (${masked}). Anyone who opens the app can copy it and use it as you, including running up your bill.`;
  return {
    // Keyed on the secret, not the chunk name: stable across builds, gone once the key is rotated.
    id: findingId(SECRETS_CHECK_ID, `${pattern.kind}:${sha256Hex(secret).slice(0, 16)}`),
    checkId: SECRETS_CHECK_ID,
    severity: pattern.severity,
    confidence: pattern.confidence,
    title: `${pattern.label} is public`,
    plainEnglish,
    location: `${pattern.label} in ${asset.path}`,
    evidence: { events: [event] },
    fix: {
      generic: isServiceRole
        ? `Rotate the ${pattern.label} first (${pattern.rotate}): it is already public. Then remove it from all frontend code and from every browser-exposed variable (VITE_*, NEXT_PUBLIC_*). Move the admin operations that needed it into a server-side function (e.g. a Supabase Edge Function) that reads the key from server secrets.`
        : `Rotate the ${pattern.label} first (${pattern.rotate}): it is already public. Then remove it from all frontend code and browser-exposed variables, and call that API from a server-side function that reads the key from server secrets.`,
      prompts: {
        lovable: isServiceRole
          ? "Security fix: the Supabase service_role key is in the frontend code. Remove every use of it from the client, delete any VITE_ variable that holds it, and move the admin features that used it into a Supabase Edge Function that reads the key from Edge Function secrets. Keep using only the anon key in the browser. Don't change anything else."
          : `Security fix: a ${pattern.label} is in the frontend code. Move every call that uses it into a Supabase Edge Function that reads the key from Edge Function secrets, call that function from the client instead, and remove the key from the frontend and from any VITE_ variable. Don't change anything else.`,
        cursor: `Remove the ${pattern.label} from all client-side code and from any env var exposed to the browser (VITE_*, NEXT_PUBLIC_*). Move the code that needs it behind a server-side endpoint or edge function that reads it from server-only secrets. Search the repo for the key's prefix (${masked}) to find every use.`,
      },
      changes: [
        { kind: "secret", name: pattern.label, hint: `rotate it: ${pattern.rotate}` },
        {
          kind: "env",
          name: "browser-exposed variables (VITE_*, NEXT_PUBLIC_*)",
          hint: "must not hold this key",
        },
        { kind: "file", name: asset.path, hint: "built from the source file that uses the key" },
      ],
      verify: [
        `The old key no longer works (rotated in ${pattern.rotate}).`,
        `Searching the built JavaScript for "${masked.slice(0, -1)}" finds nothing.`,
      ],
    },
  };
}
