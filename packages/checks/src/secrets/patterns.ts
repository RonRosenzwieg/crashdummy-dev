import type { Confidence, Severity } from "@crashdummy/core";

/** A secret format we recognize in browser JavaScript. */
export interface SecretPattern {
  kind: string;
  label: string;
  pattern: RegExp;
  severity: Severity;
  confidence: Confidence;
  /** Where to rotate it. */
  rotate: string;
}

/**
 * Distinctive formats only; generic high-entropy strings are not reported (too many false
 * positives in minified code). Supabase service_role JWTs are detected by decoding, see check.ts.
 */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    kind: "supabase-secret-key",
    label: "Supabase secret key",
    pattern: /\bsb_secret_[\w-]{16,}/g,
    severity: "totaled",
    confidence: "confirmed",
    rotate: "Supabase dashboard → Project Settings → API Keys",
  },
  {
    kind: "stripe-live-secret",
    label: "Stripe live secret key",
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/g,
    severity: "totaled",
    confidence: "confirmed",
    rotate: "Stripe dashboard → Developers → API keys",
  },
  {
    kind: "stripe-test-secret",
    label: "Stripe test secret key",
    pattern: /\b(?:sk|rk)_test_[A-Za-z0-9]{16,}/g,
    severity: "dent",
    confidence: "confirmed",
    rotate: "Stripe dashboard → Developers → API keys (test mode)",
  },
  {
    kind: "stripe-webhook-secret",
    label: "Stripe webhook signing secret",
    pattern: /\bwhsec_[A-Za-z0-9]{24,}/g,
    severity: "crash",
    confidence: "confirmed",
    rotate: "Stripe dashboard → Developers → Webhooks",
  },
  {
    kind: "anthropic-key",
    label: "Anthropic API key",
    pattern: /\bsk-ant-[\w-]{20,}/g,
    severity: "crash",
    confidence: "confirmed",
    rotate: "Anthropic Console → API keys",
  },
  {
    kind: "openai-key",
    label: "OpenAI API key",
    pattern: /\bsk-(?:proj|svcacct|admin)-[\w-]{20,}/g,
    severity: "crash",
    confidence: "confirmed",
    rotate: "OpenAI platform → API keys",
  },
  {
    kind: "openai-legacy-key",
    label: "OpenAI API key (legacy format)",
    pattern: /\bsk-[A-Za-z0-9]{48}\b/g,
    severity: "crash",
    confidence: "likely",
    rotate: "OpenAI platform → API keys",
  },
  {
    kind: "resend-key",
    label: "Resend API key",
    pattern: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}/g,
    severity: "crash",
    confidence: "confirmed",
    rotate: "Resend dashboard → API Keys",
  },
  {
    kind: "github-token",
    label: "GitHub token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g,
    severity: "crash",
    confidence: "confirmed",
    rotate: "GitHub → Settings → Developer settings → Tokens",
  },
  {
    kind: "aws-access-key",
    label: "AWS access key ID",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: "crash",
    confidence: "likely",
    rotate: "AWS IAM → Users → Security credentials",
  },
];
