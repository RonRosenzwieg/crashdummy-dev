import type { StackFingerprint } from "@crashdummy/core";

/**
 * Evidence in the bundle that the app has user roles: a role-check function it calls (`has_role`,
 * `is_admin`) or a roles table it reads (`user_roles`). Returns the name, for the repair prompt.
 *
 * Why it matters (Lab #1): Crash Track's admin page shows every user's avatar. An owner-only read
 * policy would have broken it, so Lovable's agent rightly stopped and asked, which cost a second
 * prompt. When roles are visible, the fix offers "own rows or files, plus admins" up front.
 */
export function roleSignal(hints: StackFingerprint["hints"]): string | undefined {
  return (
    hints.rpcs.find((name) => /^(?:has_(?:any_)?role|is_(?:super_?)?admin)$/i.test(name)) ??
    hints.tables.find((name) => /^(?:user_?roles|roles|admins|user_?permissions)$/i.test(name))
  );
}

/** The admin-only condition to put in a policy, as precise as the signal allows. */
export function adminCondition(signal: string): string {
  if (/^has_(?:any_)?role$/i.test(signal)) return `${signal}(auth.uid(), 'admin')`;
  if (/^is_/i.test(signal)) return `${signal}(auth.uid())`;
  return `the signed-in user has the admin role in ${signal}`;
}
