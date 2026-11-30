import { ENGINE_NAME, ENGINE_VERSION } from "../version.js";
import type { HttpMethod } from "../schemas/evidence.js";

export interface TransportRequest {
  method: HttpMethod;
  url: URL;
  headers: Record<string, string>;
  body?: string;
  signal: AbortSignal;
  maxBodyBytes: number;
}

export interface TransportResponse {
  status: number;
  headers: Headers;
  body: string;
  /** True if the body was cut at `maxBodyBytes`. */
  truncated: boolean;
}

/**
 * The single function that touches the network. It never follows redirects: the scoped client
 * does that itself, so every hop goes through the scope guard.
 */
export type Transport = (request: TransportRequest) => Promise<TransportResponse>;

/**
 * A typed outcome code for a failed request, for the audit log (DESIGN §2.2.6). Raw error
 * messages can carry a URL or a server's words, so they never reach a persisted file.
 */
export type TransportErrorCode =
  | "transport.timeout"
  | "transport.aborted"
  | "transport.dns"
  | "transport.connection"
  | "transport.tls"
  | "transport.error";

export function transportErrorCode(err: unknown): TransportErrorCode {
  const name = err instanceof Error ? err.name : "";
  if (name === "TimeoutError") return "transport.timeout";
  if (name === "AbortError") return "transport.aborted";
  const cause: unknown = err instanceof Error ? err.cause : undefined;
  const code =
    typeof cause === "object" && cause !== null && "code" in cause ? String(cause.code) : "";
  if (["ENOTFOUND", "EAI_AGAIN"].includes(code)) return "transport.dns";
  if (
    /^(ECONNREFUSED|ECONNRESET|EPIPE|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|UND_ERR_SOCKET)$/.test(code)
  ) {
    return code === "ETIMEDOUT" ? "transport.timeout" : "transport.connection";
  }
  if (/CERT|SSL|TLS|UNABLE_TO_VERIFY/.test(code)) return "transport.tls";
  return "transport.error";
}

export const USER_AGENT = `${ENGINE_NAME}/${ENGINE_VERSION} (ownership-verified crash test)`;

export const nodeTransport: Transport = async (request) => {
  // The only sanctioned use of fetch in the engine. Everything else goes through ScopedHttp.
  // eslint-disable-next-line no-restricted-globals
  const response = await fetch(request.url, {
    method: request.method,
    headers: { "user-agent": USER_AGENT, ...request.headers },
    body: request.body ?? null,
    redirect: "manual",
    signal: request.signal,
  });
  const { body, truncated } = await readLimited(response, request.maxBodyBytes);
  return { status: response.status, headers: response.headers, body, truncated };
};

async function readLimited(
  response: Response,
  maxBytes: number,
): Promise<{ body: string; truncated: boolean }> {
  if (response.body === null) return { body: "", truncated: false };
  const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.byteLength > maxBytes) {
      chunks.push(value.subarray(0, maxBytes - size));
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    size += value.byteLength;
  }
  return { body: new TextDecoder().decode(Buffer.concat(chunks)), truncated };
}
