export interface SecretRule {
  id: string;
  description: string;
  regex: RegExp;
  /** capture group that holds the secret itself (for entropy + redaction) */
  group?: number;
  /** minimum Shannon entropy (bits/char) required to report */
  minEntropy?: number;
}

export const RULES: SecretRule[] = [
  { id: "aws-access-key", description: "AWS access key ID", regex: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b/ },
  {
    id: "aws-secret-key",
    description: "AWS secret access key",
    regex: /aws.{0,20}?(?:secret|private).{0,20}?['"=:\s]([A-Za-z0-9/+=]{40})\b/i,
    group: 1,
    minEntropy: 4.0,
  },
  { id: "github-token", description: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/ },
  { id: "slack-token", description: "Slack token", regex: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/ },
  { id: "slack-webhook", description: "Slack webhook URL", regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/ },
  { id: "stripe-key", description: "Stripe live key", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/ },
  { id: "google-api-key", description: "Google API key", regex: /\bAIza[0-9A-Za-z_\-]{35}\b/ },
  { id: "openai-key", description: "OpenAI API key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{48}\b/ },
  { id: "npm-token", description: "npm access token", regex: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: "sendgrid-key", description: "SendGrid API key", regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/ },
  { id: "private-key", description: "Private key block", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/ },
  { id: "jwt", description: "JSON Web Token", regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    id: "generic-secret",
    description: "Hard-coded secret assignment",
    regex: /\b(?:password|passwd|secret|api[_-]?key|token|auth)\b\s*[:=]\s*['"]([^'"\s]{12,})['"]/i,
    group: 1,
    minEntropy: 3.3,
  },
];

export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

export function redact(s: string): string {
  if (s.length <= 8) return s;
  return `${s.slice(0, 4)}${"*".repeat(s.length - 8)}${s.slice(-4)}`;
}
