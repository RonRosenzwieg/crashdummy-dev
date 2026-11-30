/**
 * PostgREST database function calls (`/rest/v1/rpc/<name>`), shared by the browser bridge and the
 * checks, so both apply the same rule for what may travel in a URL (DESIGN §2.2.2, §2.2.6).
 */

const RPC_PATH = /^\/rest\/v1\/rpc\/[A-Za-z_]\w*$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A plain enum word (`open`, `due_date`): letters, `_` and `-` only, no digits, short. */
const ENUM_WORD = /^[A-Za-z_][A-Za-z_-]{0,31}$/;

export function isRpcPath(pathname: string): boolean {
  return RPC_PATH.test(pathname);
}

/**
 * A value that may travel in a URL, which gateways log: never an email, free text or a secret.
 * Booleans, finite numbers, UUIDs, integer strings and plain enum words only.
 */
export function urlSafeValue(value: unknown): string | undefined {
  if (typeof value === "boolean") return String(value);
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : undefined;
  if (typeof value !== "string") return undefined;
  return UUID.test(value) || /^-?\d{1,15}$/.test(value) || ENUM_WORD.test(value)
    ? value
    : undefined;
}

/**
 * The same function call as a GET (PostgREST takes scalar arguments as query parameters), which
 * it runs in a read-only transaction. Undefined when an argument isn't safe to put in a URL.
 */
export function rpcGetUrl(
  url: string,
  args: Readonly<Record<string, unknown>>,
): string | undefined {
  const target = new URL(url);
  for (const [key, value] of Object.entries(args)) {
    const safe = urlSafeValue(value);
    if (safe === undefined) return undefined;
    target.searchParams.set(key, safe);
  }
  return target.toString();
}
