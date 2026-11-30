import type { Check } from "@crashdummy/core";
import {
  corsCheck,
  exposedFilesCheck,
  securityHeadersCheck,
  sourceMapsCheck,
} from "./hygiene/index.js";
import { authzCheck, rpcReadCheck } from "./authz/index.js";
import { secretsCheck } from "./secrets/index.js";

export * from "./secrets/index.js";
export * from "./hygiene/index.js";
export * from "./authz/index.js";

/** Every check the engine ships, in replay order: the worst things an attacker finds first. */
export function defaultChecks(): Check[] {
  return [
    secretsCheck,
    authzCheck,
    rpcReadCheck,
    exposedFilesCheck,
    corsCheck,
    sourceMapsCheck,
    securityHeadersCheck,
  ];
}
