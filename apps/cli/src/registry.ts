import { browserSignIn } from "@crashdummy/browser";
import { defaultChecks } from "@crashdummy/checks";
import type { Check, Recon, SessionProvider } from "@crashdummy/core";
import { httpRecon } from "@crashdummy/recon";

/**
 * The recon, sign-in and checks the CLI ships with. The browser only launches in full mode,
 * when Dummy A signs in, so passive scans never pay for it (DESIGN §3.9).
 */
export function defaultRegistry(): { checks: Check[]; recon: Recon; signIn: SessionProvider } {
  return { checks: defaultChecks(), recon: httpRecon(), signIn: browserSignIn() };
}
