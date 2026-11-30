// A tiny app for the Action's tests: it publishes the challenge derived from an enrollment secret
// (as an enrolled app does) and answers `/`.
//   node action/test/serve.mjs <port> <enrollment secret> <ok|down>
// "down" answers 503 on `/`, so the crash test is incomplete and the Action must fail.
import { createHmac } from "node:crypto";
import { createServer } from "node:http";

const [port, secret, mode] = process.argv.slice(2);
const origin = `http://127.0.0.1:${port}`;
const token = `cd-verify-${createHmac("sha256", secret).update(origin).digest("hex").slice(0, 32)}`;
createServer((req, res) => {
  if (req.url === "/.well-known/crashdummy.txt") {
    res.writeHead(200, { "content-type": "text/plain" }).end(token);
  } else if (req.url === "/" && mode !== "down") {
    res
      .writeHead(200, { "content-type": "text/html" })
      .end("<!doctype html><title>Action test</title>");
  } else if (req.url === "/") {
    res.writeHead(503).end();
  } else {
    res.writeHead(404).end();
  }
}).listen(Number(port), "127.0.0.1");
