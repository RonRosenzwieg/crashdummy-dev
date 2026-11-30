import type { DummySession } from "@crashdummy/core";
import { provenMarkers, type Marker, type MarkerKind } from "./markers.js";

/**
 * What Dummy A shared on purpose (DESIGN §3.1.2). The accounts file names it by text the shared
 * data contains (`dummyA.shared.dummyB`, `dummyA.shared.anyone`). From Dummy A's own reads the
 * engine then learns the IDs of those records, so related rows (a shared task's attachments) and
 * files (`task-files/<A>/<shared task>/…`) count as shared too.
 *
 * Lab #1, drift 1: without this, a task Dummy A shared with Dummy B was reported as a Totaled leak.
 */
export type Thief = "anonymous" | "dummyB";

export interface Sharing {
  /** Lower-cased marker texts and record IDs Dummy A shared with this thief. In memory only. */
  readonly anonymous: readonly string[];
  readonly dummyB: readonly string[];
  /**
   * Dummy A shares something with Dummy B (or publicly). A share shows who shared it, so Dummy B
   * seeing Dummy A's email is expected then (DESIGN §3.11), e.g. in a contacts list.
   */
  readonly sharesWithB: boolean;
}

/** Short or numeric IDs (`42`) would match unrelated rows; only long string IDs (UUIDs) count. */
const MIN_ID_LENGTH = 8;

export function sharingFor(a: DummySession): Sharing {
  const anyone = (a.identity.shared?.anyone ?? []).map(lower);
  const withB = (a.identity.shared?.dummyB ?? []).map(lower);
  const idsOf = (texts: readonly string[]): string[] => {
    if (texts.length === 0) return [];
    const ids = new Set<string>();
    for (const request of a.requests) {
      for (const row of rowsOf(request.body) ?? []) {
        const text = lower(JSON.stringify(row));
        if (!texts.some((t) => text.includes(t))) continue;
        const id = (row as { id?: unknown }).id;
        if (typeof id === "string" && id.length >= MIN_ID_LENGTH) ids.add(lower(id));
      }
    }
    return [...ids];
  };
  const publicItems = [...anyone, ...idsOf(anyone)];
  return {
    anonymous: publicItems,
    // Anything public is visible to Dummy B as well.
    dummyB: [...publicItems, ...withB, ...idsOf(withB)],
    sharesWithB: anyone.length + withB.length > 0,
  };
}

/** True when Dummy A declared anything as shared. */
export function declaresSharing(a: DummySession): boolean {
  return (a.identity.shared?.dummyB?.length ?? 0) + (a.identity.shared?.anyone?.length ?? 0) > 0;
}

/**
 * The app's sharing feature, when the bundle shows one (`task_shares`, `share_task`). Then data
 * of Dummy A that Dummy B can see may be shared on purpose, and the accounts file should say so.
 */
export function sharingSignal(hints: { tables: readonly string[]; rpcs: readonly string[] }) {
  return [...hints.tables, ...hints.rpcs].find((name) => /shar(?:e|ing)/i.test(name));
}

/** True when `text` (a row, or a storage path) belongs to something shared with `thief`. */
export function isShared(text: string, sharing: Sharing, thief: Thief): boolean {
  const haystack = lower(text);
  return sharing[thief].some((item) => haystack.includes(item));
}

export interface Proof {
  /** Marker kinds found in rows that weren't shared with the thief. */
  kinds: MarkerKind[];
  /** Rows of Dummy A's that the thief may see on purpose. */
  sharedRows: number;
}

/**
 * The markers a thief's response proves, ignoring rows Dummy A shared with that thief. A JSON
 * array or object is judged row by row; anything else as a whole, unless it touches a shared
 * record, in which case only a seeded marker (text from Dummy A's private data) proves a leak.
 */
export function privateProof(
  body: string,
  requestUrl: string,
  markers: readonly Marker[],
  sharing: Sharing,
  thief: Thief,
): Proof {
  const rows = rowsOf(body);
  // Dummy B knowing who shared with it is the share working, not a leak.
  // Only in a contact card (identity fields and nothing else): a profile row that also carries a
  // phone or an address is still a leak, share or not (DESIGN §3.11).
  const judged = (kinds: MarkerKind[], row?: unknown) =>
    thief === "dummyB" && sharing.sharesWithB && isContactCard(row)
      ? kinds.filter((k) => k !== "email")
      : kinds;
  if (rows === undefined) {
    const kinds = provenMarkers(body, requestUrl, markers);
    if (!isShared(body, sharing, thief)) return { kinds, sharedRows: 0 };
    return { kinds: kinds.filter((k) => k === "seeded marker"), sharedRows: 0 };
  }
  const kinds = new Set<MarkerKind>();
  let sharedRows = 0;
  for (const row of rows) {
    const text = JSON.stringify(row);
    const proven = judged(provenMarkers(text, requestUrl, markers), row);
    if (proven.length === 0) continue;
    if (isShared(text, sharing, thief)) {
      sharedRows++;
      continue;
    }
    for (const k of proven) kinds.add(k);
  }
  return { kinds: [...kinds], sharedRows };
}

const IDENTITY_KEYS = new Set(["id", "name", "full_name", "display_name", "email", "avatar_url"]);

/** A row made only of identity fields: what a share shows about who shared it. */
function isContactCard(row: unknown): boolean {
  if (typeof row !== "object" || row === null || Array.isArray(row)) return false;
  const keys = Object.keys(row);
  return keys.length > 0 && keys.every((k) => IDENTITY_KEYS.has(k.toLowerCase()));
}

/** The rows of a JSON response: an array's elements, or a single object. Else `undefined`. */
function rowsOf(body: string): unknown[] | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return undefined;
  }
  if (Array.isArray(parsed)) return parsed as unknown[];
  if (typeof parsed === "object" && parsed !== null) return [parsed];
  return undefined;
}

function lower(s: string): string {
  return s.trim().toLowerCase();
}
