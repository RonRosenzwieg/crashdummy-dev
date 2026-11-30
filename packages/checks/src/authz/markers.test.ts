import { describe, expect, it } from "vitest";
import { describeMarkers, markersFor, provenMarkers } from "./markers.js";

const A = {
  email: "dummy-a@crashtrack.test",
  userId: "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e",
  markers: ["Dummy A: renew passport"],
};
const B = {
  email: "dummy-b@crashtrack.test",
  userId: "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d",
  markers: [],
};

describe("markersFor", () => {
  it("uses Dummy A's user ID, email and seeded markers, lower-cased", () => {
    expect(markersFor(A, B, [])).toEqual([
      { kind: "user ID", value: A.userId },
      { kind: "email", value: A.email },
      { kind: "seeded marker", value: "dummy a: renew passport" },
    ]);
  });

  it("drops markers too short to be specific", () => {
    expect(
      markersFor({ email: A.email, markers: ["abc", "12345"] }, B, []).map((m) => m.kind),
    ).toEqual(["email"]);
  });

  it("drops a marker that is already public (in the page or the bundle)", () => {
    const kinds = markersFor(A, B, ["<h1>Welcome</h1><p>dummy a: RENEW passport</p>"]).map(
      (m) => m.kind,
    );
    expect(kinds).toEqual(["user ID", "email"]);
  });

  it("drops a marker that overlaps Dummy B's identity, so B's own data never counts", () => {
    const b = { ...B, markers: ["Dummy A: renew passport and more"] };
    expect(markersFor(A, b, []).map((m) => m.kind)).toEqual(["user ID", "email"]);
  });

  it("dedupes repeated markers", () => {
    expect(
      markersFor({ email: A.email, markers: ["Same Marker", "same marker"] }, B, []),
    ).toHaveLength(2);
  });
});

describe("provenMarkers", () => {
  const markers = markersFor(A, B, []);
  const url = "http://127.0.0.1:54321/rest/v1/tasks?select=id,title";

  it("returns the kinds of markers found in a response, case-insensitively", () => {
    expect(provenMarkers('[{"title":"DUMMY A: renew passport"}]', url, markers)).toEqual([
      "seeded marker",
    ]);
  });

  it("ignores a marker the server only echoed back from the request URL", () => {
    const byId = `http://127.0.0.1:54321/rest/v1/profiles?id=eq.${A.userId}`;
    const echo = `{"message":"no rows for id ${A.userId}"}`;
    expect(provenMarkers(echo, byId, markers)).toEqual([]);
    // …but other markers in the same response still prove the leak.
    const row = `[{"id":"${A.userId}","email":"${A.email}"}]`;
    expect(provenMarkers(row, byId, markers)).toEqual(["email"]);
  });

  it("sees through URL encoding when checking for echoes", () => {
    const encoded = `http://x/api/users?email=${encodeURIComponent(A.email)}`;
    expect(provenMarkers(`{"email":"${A.email}"}`, encoded, markers)).toEqual([]);
  });

  it("finds nothing in an unrelated response", () => {
    expect(provenMarkers('[{"title":"Dummy B: buy groceries"}]', url, markers)).toEqual([]);
  });
});

describe("describeMarkers", () => {
  it.each([
    [["email"], "Dummy A's email"],
    [["email", "seeded marker"], "Dummy A's email and a seeded marker"],
    [
      ["user ID", "email", "seeded marker"],
      "Dummy A's user ID, Dummy A's email and a seeded marker",
    ],
  ] as const)("%j → %s", (kinds, text) => {
    expect(describeMarkers(kinds)).toBe(text);
  });
});
