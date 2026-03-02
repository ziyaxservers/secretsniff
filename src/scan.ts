import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep, extname } from "node:path";
import { RULES, shannonEntropy, redact, type SecretRule } from "./patterns.js";

export interface SecretFinding {
  rule: string;
  description: string;
  file: string;
  line: number;
  match: string;
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", ".next"]);
const SKIP_EXT = new Set([".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".lock", ".min.js"]);
const MAX_BYTES = 2_000_000;

function isBinary(path: string): boolean {
  try {
    const buf = readFileSync(path).subarray(0, 4096);
    return buf.includes(0);
  } catch {
    return true;
  }
}

export function scanText(text: string, display: string, rules: SecretRule[] = RULES): SecretFinding[] {
  const out: SecretFinding[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.includes("secretsniff:allow")) return;
    for (const rule of rules) {
      const re = new RegExp(rule.regex.source, rule.regex.flags.includes("g") ? rule.regex.flags : rule.regex.flags + "g");
      let m: RegExpExecArray | null;
      while ((m = re.exec(line)) !== null) {
        const secret = rule.group ? m[rule.group] : m[0];
        if (!secret) continue;
        if (rule.minEntropy && shannonEntropy(secret) < rule.minEntropy) continue;
        out.push({ rule: rule.id, description: rule.description, file: display, line: i + 1, match: redact(secret) });
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    }
  });
  return out;
}

function walk(root: string): string[] {
  const out: string[] = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (!SKIP_EXT.has(extname(e.name))) {
        out.push(full);
      }
    }
  }
  return out;
}

export function scanTree(root: string): SecretFinding[] {
  let files: string[];
  try {
    files = statSync(root).isDirectory() ? walk(root) : [root];
  } catch {
    return [];
  }
  const findings: SecretFinding[] = [];
  for (const f of files) {
    try {
      if (statSync(f).size > MAX_BYTES || isBinary(f)) continue;
      const display = relative(root, f).split(sep).join("/") || f;
      findings.push(...scanText(readFileSync(f, "utf8"), display, RULES));
    } catch {
      /* ignore unreadable */
    }
  }
  return findings;
}

/** Scan only files staged for commit (for use as a pre-commit hook). */
export function scanStaged(cwd = "."): SecretFinding[] {
  let staged: string[];
  try {
    staged = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACM"], {
      cwd,
      encoding: "utf8",
    })
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
  } catch {
    throw new Error("not a git repository (or git not available)");
  }
  const findings: SecretFinding[] = [];
  for (const rel of staged) {
    const full = join(cwd, rel);
    try {
      if (statSync(full).size > MAX_BYTES || isBinary(full)) continue;
      findings.push(...scanText(readFileSync(full, "utf8"), rel, RULES));
    } catch {
      /* file may be deleted/renamed */
    }
  }
  return findings;
}
