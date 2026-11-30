import type { DummySession } from "@crashdummy/core";

const SESSION_HEADERS = new Set(["authorization", "cookie", "proxy-authorization"]);

/** Headers without the ones that carry a session, in any case. */
export function withoutSession(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => !SESSION_HEADERS.has(name.toLowerCase())),
  );
}

/**
 * The session headers a dummy's browser sent to `url`'s origin, for a replay there (PR #34
 * review): never another origin's, so an app-origin cookie can't reach a separate API origin.
 * Undefined when the dummy sent no session to that origin, and when the session carries no
 * origin map at all: without knowing where a credential belongs, none is attached (fail closed).
 */
export function credentialsFor(
  session: DummySession,
  url: string,
): Readonly<Record<string, string>> | undefined {
  return session.authHeadersByOrigin?.[new URL(url).origin];
}
