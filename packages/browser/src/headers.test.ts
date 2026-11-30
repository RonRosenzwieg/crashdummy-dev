import { describe, expect, it } from "vitest";
import { PUBLIC_KEY, tokenFor } from "./__tests__/app.js";
import { forwardableHeaders, recordableHeaders, sessionSignal } from "./headers.js";

const NONE = new Set<string>();

describe("sessionSignal", () => {
  it("a bearer JWT with sub is a session, and sub is the user ID", () => {
    expect(sessionSignal({ authorization: `Bearer ${tokenFor("u-1")}` }, NONE)).toEqual({
      headers: { authorization: `Bearer ${tokenFor("u-1")}` },
      userId: "u-1",
    });
  });

  it("a JWT without sub is a public key (Supabase anon), not a session", () => {
    expect(
      sessionSignal({ authorization: `Bearer ${PUBLIC_KEY}`, apikey: PUBLIC_KEY }, NONE),
    ).toBeUndefined();
  });

  it("an opaque bearer token is a session unless it is the public apikey", () => {
    expect(sessionSignal({ Authorization: "Bearer opaque-session-token" }, NONE)).toEqual({
      headers: { authorization: "Bearer opaque-session-token" },
    });
    expect(sessionSignal({ authorization: "Bearer pk", apikey: "pk" }, NONE)).toBeUndefined();
  });

  it("cookies count only when a new one appeared after the form was submitted", () => {
    const before = new Set(["_ga", "theme"]);
    expect(sessionSignal({ cookie: "_ga=1; theme=dark" }, before)).toBeUndefined();
    expect(sessionSignal({ cookie: "_ga=1; sid=abc" }, before)).toEqual({
      headers: { cookie: "_ga=1; sid=abc" },
    });
  });

  it("nothing at all is no session", () => {
    expect(sessionSignal({ accept: "application/json" }, NONE)).toBeUndefined();
  });
});

describe("forwardable / recordable headers", () => {
  const browser = {
    ":authority": "x",
    host: "x",
    "content-length": "12",
    "accept-encoding": "gzip",
    "user-agent": "Chrome",
    referer: "http://x/",
    "sec-fetch-mode": "cors",
    authorization: "Bearer t",
    cookie: "sid=1",
    apikey: "pk",
    accept: "application/json",
    prefer: "count=exact",
  };

  it("drops transport, pseudo and sec- headers before forwarding", () => {
    expect(forwardableHeaders(browser)).toEqual({
      authorization: "Bearer t",
      cookie: "sid=1",
      apikey: "pk",
      accept: "application/json",
      prefer: "count=exact",
    });
  });

  it("recordings also drop the session headers", () => {
    expect(recordableHeaders(browser)).toEqual({
      apikey: "pk",
      accept: "application/json",
      prefer: "count=exact",
    });
  });
});
