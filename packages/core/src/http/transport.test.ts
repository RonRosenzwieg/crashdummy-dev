import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { nodeTransport, transportErrorCode, USER_AGENT } from "./transport.js";

let server: Server;
let base: string;
let lastUserAgent: string | undefined;

beforeAll(async () => {
  server = createServer((req, res) => {
    lastUserAgent = req.headers["user-agent"];
    if (req.url === "/redirect") {
      res.writeHead(302, { location: "https://elsewhere.example.test/" }).end();
    } else if (req.url === "/big") {
      res.writeHead(200).end("x".repeat(10_000));
    } else {
      res.writeHead(200, { "x-test": "1" }).end("hello");
    }
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) =>
    server.close(() => {
      resolve();
    }),
  );
});

const send = (path: string, maxBodyBytes = 1_000_000) =>
  nodeTransport({
    method: "GET",
    url: new URL(path, base),
    headers: {},
    signal: new AbortController().signal,
    maxBodyBytes,
  });

describe("nodeTransport", () => {
  it("returns status, headers and body, and identifies itself", async () => {
    const res = await send("/");
    expect(res).toMatchObject({ status: 200, body: "hello", truncated: false });
    expect(res.headers.get("x-test")).toBe("1");
    expect(lastUserAgent).toBe(USER_AGENT);
  });

  it("never follows redirects on its own", async () => {
    const res = await send("/redirect");
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("https://elsewhere.example.test/");
  });

  it("stops reading at maxBodyBytes", async () => {
    const res = await send("/big", 100);
    expect(res.body).toHaveLength(100);
    expect(res.truncated).toBe(true);
  });
});

describe("transportErrorCode", () => {
  const withCause = (code: string) =>
    Object.assign(new TypeError("fetch failed"), { cause: { code } });
  const named = (name: string) => Object.assign(new Error("x"), { name });
  it.each([
    [named("TimeoutError"), "transport.timeout"],
    [named("AbortError"), "transport.aborted"],
    [withCause("ENOTFOUND"), "transport.dns"],
    [withCause("EAI_AGAIN"), "transport.dns"],
    [withCause("ECONNREFUSED"), "transport.connection"],
    [withCause("ECONNRESET"), "transport.connection"],
    [withCause("ETIMEDOUT"), "transport.timeout"],
    [withCause("UNABLE_TO_VERIFY_LEAF_SIGNATURE"), "transport.tls"],
    [withCause("ERR_TLS_CERT_ALTNAME_INVALID"), "transport.tls"],
    [new Error("anything else, with https://x.test/?q=secret"), "transport.error"],
    ["not even an Error", "transport.error"],
  ])("%s → %s", (err, code) => {
    expect(transportErrorCode(err)).toBe(code);
  });
});
