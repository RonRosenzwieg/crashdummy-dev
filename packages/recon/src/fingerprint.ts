import type { CollectedAsset } from "@crashdummy/core";
import { LITERAL, literal } from "./bundle.js";
import { decodeJwt, findJwts, isSupabaseJwt, jwtRole } from "./jwt.js";

export interface SupabaseCandidate {
  origin: string;
  /** The public key the app uses: an anon JWT or an `sb_publishable_` key. Never a privileged key. */
  publicKey?: string;
  projectRef?: string;
  foundIn: string;
}

const HOSTED = /https:\/\/([a-z0-9]{20})\.supabase\.(?:co|in)\b/g;
/** Lovable Cloud runs Supabase behind its own host; the project is identified by a UUID. */
const LOVABLE_CLOUD =
  /https:\/\/c--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[a-z]{2,12}\.lovable\.cloud\b/g;
const PUBLISHABLE = /sb_publishable_[\w-]{10,}/g;

/** A key that is safe to use the way a stranger would: anon JWT or publishable key. */
export function isPublicSupabaseKey(key: string): boolean {
  if (key.startsWith("sb_publishable_")) return true;
  const jwt = decodeJwt(key);
  return jwt !== undefined && isSupabaseJwt(jwt) && jwtRole(jwt) === "anon";
}

/**
 * Finds the Supabase project(s) an app talks to. Two signals:
 *  1. `createClient(url, key)` as compiled: a URL literal directly followed by a key literal.
 *  2. Hosted project URLs `https://<ref>.supabase.co`, paired with an anon key from the bundle.
 *  3. Lovable Cloud URLs `https://c--<uuid>-<env>.lovable.cloud`, paired with the bundle's
 *     publishable (or anon) key. Lovable Cloud is Supabase operated by Lovable.
 * Keys that are not public (e.g. a leaked service_role JWT) are never returned for use.
 */
export function findSupabase(assets: readonly CollectedAsset[]): SupabaseCandidate[] {
  const byOrigin = new Map<string, SupabaseCandidate>();
  const add = (candidate: SupabaseCandidate) => {
    const existing = byOrigin.get(candidate.origin);
    if (!existing || (existing.publicKey === undefined && candidate.publicKey !== undefined)) {
      byOrigin.set(candidate.origin, candidate);
    }
  };
  const pair = new RegExp(
    String.raw`${LITERAL}\s*,\s*(["'\x60])(eyJ[\w-]+\.[\w-]+\.[\w-]+|sb_publishable_[\w-]+)\3`,
    "g",
  );

  for (const asset of assets) {
    for (const m of asset.body.matchAll(pair)) {
      const url = m[2] ?? "";
      const key = m[4] ?? "";
      if (!/^https?:\/\//.test(url) || !isPublicSupabaseKey(key)) continue;
      add({ origin: new URL(url).origin, publicKey: key, foundIn: asset.path, ...ref(url) });
    }
  }

  const anonKeys = assets.flatMap((a) =>
    [...findJwts(a.body).filter((j) => isSupabaseJwt(j) && jwtRole(j) === "anon")].map((j) => ({
      key: j.token,
      ref: typeof j.payload.ref === "string" ? j.payload.ref : undefined,
    })),
  );
  const publishable = assets.flatMap((a) => [...a.body.matchAll(PUBLISHABLE)].map((m) => m[0]));
  for (const asset of assets) {
    for (const m of asset.body.matchAll(HOSTED)) {
      const projectRef = m[1] ?? "";
      const key =
        anonKeys.find((k) => k.ref === projectRef)?.key ?? anonKeys[0]?.key ?? publishable[0];
      add({
        origin: m[0],
        projectRef,
        foundIn: asset.path,
        ...(key === undefined ? {} : { publicKey: key }),
      });
    }
  }
  for (const asset of assets) {
    for (const m of asset.body.matchAll(LOVABLE_CLOUD)) {
      const key = publishable[0] ?? anonKeys[0]?.key;
      add({ origin: m[0], foundIn: asset.path, ...(key === undefined ? {} : { publicKey: key }) });
    }
  }
  return [...byOrigin.values()];
}

function ref(url: string): { projectRef?: string } {
  const m = /^https:\/\/([a-z0-9]{20})\.supabase\.(?:co|in)/.exec(url);
  return m?.[1] === undefined ? {} : { projectRef: m[1] };
}

export interface BundleHints {
  tables: string[];
  buckets: string[];
  rpcs: string[];
}

/** Table, bucket and RPC names the app's code uses, from `.from()`, `.storage.from()`, `.rpc()`. */
export function findHints(assets: readonly CollectedAsset[]): BundleHints {
  const tables = new Set<string>();
  const buckets = new Set<string>();
  const rpcs = new Set<string>();
  const from = new RegExp(String.raw`([\w$.]*)\.from\(\s*${literal(2)}\s*\)`, "g");
  const rpc = new RegExp(String.raw`\.rpc\(\s*${LITERAL}`, "g");
  for (const { body } of assets) {
    for (const m of body.matchAll(from)) {
      const receiver = m[1] ?? "";
      const name = m[3] ?? "";
      if (/(?:^|\.)storage$/.test(receiver)) buckets.add(name);
      else if (
        !/(?:^|\.)(Array|Buffer|Object|Uint8Array|Set|Map|Promise)$/.test(receiver) &&
        /^[A-Za-z_]\w*$/.test(name)
      ) {
        tables.add(name);
      }
    }
    for (const m of body.matchAll(rpc)) {
      const name = m[2] ?? "";
      if (/^[A-Za-z_]\w*$/.test(name)) rpcs.add(name);
    }
  }
  return { tables: [...tables].sort(), buckets: [...buckets].sort(), rpcs: [...rpcs].sort() };
}

export function findTechnologies(html: string, assets: readonly CollectedAsset[]): string[] {
  const tech = new Set<string>();
  const all = assets.map((a) => a.body).join("\n");
  if (
    /<script[^>]+type=["']module["'][^>]+src=["']\/assets\//i.test(html) ||
    /modulepreload/i.test(html)
  )
    tech.add("vite");
  if (/supabase/i.test(all)) tech.add("supabase");
  if (/js\.stripe\.com|\bpk_(?:live|test)_[\w]{10,}/.test(all)) tech.add("stripe");
  if (/firebaseapp\.com|firebaseio\.com/.test(all)) tech.add("firebase");
  if (/clerk\.(?:accounts\.dev|com)/.test(all)) tech.add("clerk");
  return [...tech].sort();
}
