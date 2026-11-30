import type { DummyIdentity } from "@crashdummy/core";

/**
 * A-only markers (DESIGN §3.1.1): values that only Dummy A's data contains. Ownership is decided
 * by finding one of them in a response, never by comparing responses.
 */

export type MarkerKind = "user ID" | "email" | "seeded marker";

export interface Marker {
  kind: MarkerKind;
  /** Lower-cased for matching. In memory only. */
  value: string;
}

/** Shorter values would match by accident (`42` is in every other response). */
const MIN_MARKER_LENGTH = 6;

/**
 * Dummy A's markers, minus any value that can't prove ownership: too short, part of Dummy B's
 * identity, or already public (in the page or the bundle anyone can download).
 */
export function markersFor(
  a: DummyIdentity,
  b: DummyIdentity,
  publicTexts: readonly string[],
): Marker[] {
  const candidates: Marker[] = [
    ...(a.userId === undefined ? [] : [{ kind: "user ID" as const, value: a.userId }]),
    { kind: "email", value: a.email },
    ...a.markers.map((value) => ({ kind: "seeded marker" as const, value })),
  ];
  const bValues = [b.userId, b.email, ...b.markers]
    .filter((v): v is string => v !== undefined)
    .map((v) => v.toLowerCase());
  const publicLower = publicTexts.map((t) => t.toLowerCase());
  const seen = new Set<string>();
  return candidates
    .map((m) => ({ kind: m.kind, value: m.value.trim().toLowerCase() }))
    .filter((m) => {
      if (m.value.length < MIN_MARKER_LENGTH || seen.has(m.value)) return false;
      seen.add(m.value);
      return (
        !bValues.some((v) => v.includes(m.value) || m.value.includes(v)) &&
        !publicLower.some((t) => t.includes(m.value))
      );
    });
}

/**
 * The markers a response proves, as kinds only. A marker that also appears in the request URL is
 * ignored: a server that echoes `id=eq.<A's id>` back in an error message has leaked nothing.
 */
export function provenMarkers(
  body: string,
  requestUrl: string,
  markers: readonly Marker[],
): MarkerKind[] {
  const haystack = body.toLowerCase();
  const echoed = decodeSafely(requestUrl).toLowerCase();
  const kinds = new Set<MarkerKind>();
  for (const m of markers) {
    if (!echoed.includes(m.value) && haystack.includes(m.value)) kinds.add(m.kind);
  }
  return [...kinds];
}

function decodeSafely(url: string): string {
  try {
    return decodeURIComponent(url);
  } catch {
    return url;
  }
}

/** "Dummy A's email and a seeded marker" */
export function describeMarkers(kinds: readonly MarkerKind[]): string {
  const parts = kinds.map((k) => (k === "seeded marker" ? "a seeded marker" : `Dummy A's ${k}`));
  if (parts.length <= 1) return parts[0] ?? "";
  return `${parts.slice(0, -1).join(", ")} and ${parts.at(-1) ?? ""}`;
}
