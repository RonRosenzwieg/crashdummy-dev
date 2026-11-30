export const JWT_PATTERN = /eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/g;

export interface DecodedJwt {
  token: string;
  payload: Record<string, unknown>;
}

/** Decodes a JWT payload without verifying it. Returns undefined if it isn't a JWT. */
export function decodeJwt(token: string): DecodedJwt | undefined {
  const part = token.split(".")[1];
  if (part === undefined) return undefined;
  try {
    const payload: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return undefined;
    return { token, payload: payload as Record<string, unknown> };
  } catch {
    return undefined;
  }
}

export function findJwts(text: string): DecodedJwt[] {
  const seen = new Set<string>();
  const out: DecodedJwt[] = [];
  for (const m of text.matchAll(JWT_PATTERN)) {
    if (seen.has(m[0])) continue;
    seen.add(m[0]);
    const decoded = decodeJwt(m[0]);
    if (decoded) out.push(decoded);
  }
  return out;
}

/** A Supabase JWT: issued by supabase (hosted or the local demo issuer). */
export function isSupabaseJwt(jwt: DecodedJwt): boolean {
  const iss = jwt.payload.iss;
  return (
    typeof iss === "string" &&
    (iss === "supabase" || iss === "supabase-demo" || iss.endsWith(".supabase.co/auth/v1"))
  );
}

export function jwtRole(jwt: DecodedJwt): string | undefined {
  return typeof jwt.payload.role === "string" ? jwt.payload.role : undefined;
}
