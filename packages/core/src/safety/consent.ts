import type { ScanConfig } from "../schemas/scan-config.js";
import type { VerifiedTarget } from "./ownership.js";

export class ConsentRequiredError extends Error {
  override readonly name = "ConsentRequiredError";
}

/**
 * `full` mode writes (to test-account rows only) and signs in as Dummy A and Dummy B, so it needs
 * both accounts and the owner's signed authorization for this exact origin (DESIGN §2).
 */
export function assertConsent(config: ScanConfig, verified: VerifiedTarget): void {
  if (config.mode !== "full") return;
  if (config.accounts === undefined) {
    throw new ConsentRequiredError("Full mode needs two test accounts: Dummy A and Dummy B.");
  }
  if (config.authorization === undefined) {
    throw new ConsentRequiredError("Full mode needs the owner's signed authorization.");
  }
  const authorizedOrigin = new URL(config.authorization.origin).origin;
  if (authorizedOrigin !== verified.target.origin) {
    throw new ConsentRequiredError(
      `The authorization covers ${authorizedOrigin}, but the scan targets ${verified.target.origin}.`,
    );
  }
}
