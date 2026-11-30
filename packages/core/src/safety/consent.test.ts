import { describe, expect, it } from "vitest";
import { ScanConfig } from "../schemas/scan-config.js";
import { verifiedFor } from "../testing/index.js";
import { assertConsent, ConsentRequiredError } from "./consent.js";

const ORIGIN = "http://127.0.0.1:4101";
const accounts = {
  dummyA: { email: "dummy-a@crashtrack.test", password: "a" },
  dummyB: { email: "dummy-b@crashtrack.test", password: "b" },
};
const authorization = {
  origin: ORIGIN,
  signedBy: "Owner",
  signedAt: "2026-11-15T09:00:00Z",
  statement: "I own this app and authorize a full crash test.",
};

describe("assertConsent", () => {
  it("lets passive mode through without accounts", () => {
    const config = ScanConfig.parse({ target: ORIGIN, mode: "passive" });
    expect(() => {
      assertConsent(config, verified);
    }).not.toThrow();
  });

  it.each([
    ["without accounts", { authorization }, /Dummy A and Dummy B/],
    ["without an authorization", { accounts }, /signed authorization/],
    [
      "with an authorization for another origin",
      { accounts, authorization: { ...authorization, origin: "https://other.test" } },
      /covers https:\/\/other.test/,
    ],
  ])("refuses full mode %s", (_name, extra, message) => {
    const config = ScanConfig.parse({ target: ORIGIN, mode: "full", ...extra });
    expect(() => {
      assertConsent(config, verified);
    }).toThrow(ConsentRequiredError);
    expect(() => {
      assertConsent(config, verified);
    }).toThrow(message);
  });

  it("allows full mode with both dummies and a matching authorization", () => {
    const config = ScanConfig.parse({
      target: ORIGIN,
      mode: "full",
      accounts,
      authorization: { ...authorization, origin: `${ORIGIN}/` },
    });
    expect(() => {
      assertConsent(config, verified);
    }).not.toThrow();
  });
});

const verified = await verifiedFor(ORIGIN);
