#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { scanTree, scanStaged, type SecretFinding } from "./scan.js";

interface Args {
  target: string;
  staged: boolean;
  format: "text" | "json";
  output?: string;
  help: boolean;
}

function parse(argv: string[]): Args {
  const a: Args = { target: ".", staged: false, format: "text", help: false };
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") a.help = true;
    else if (arg === "--staged") a.staged = true;
    else if (arg === "-f" || arg === "--format") a.format = argv[++i] as Args["format"];
    else if (arg === "-o" || arg === "--output") a.output = argv[++i];
    else if (arg.startsWith("-")) {
      console.error(`[!] unknown option ${arg}`);
      process.exit(2);
    } else positional.push(arg);
  }
  if (positional.length) a.target = positional[0];
  return a;
}

function usage() {
  console.log(`secretsniff - git-aware secret scanner

Usage:
  secretsniff [path]        scan a directory or file (default: .)
  secretsniff --staged      scan only files staged for commit (pre-commit hook)

Options:
  -f, --format <fmt>   text (default) or json
  -o, --output <file>  write report to a file
  -h, --help           this help

Install as a pre-commit hook:
  echo 'npx secretsniff --staged' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit

Exit code is 1 when any secret is found.`);
}

function main(): number {
  const args = parse(process.argv.slice(2));
  if (args.help) {
    usage();
    return 0;
  }

  let findings: SecretFinding[];
  try {
    findings = args.staged ? scanStaged(args.target) : scanTree(args.target);
  } catch (e) {
    console.error(`[!] ${(e as Error).message}`);
    return 2;
  }

  let report: string;
  if (args.format === "json") {
    report = JSON.stringify(findings, null, 2);
  } else {
    const lines = findings.map((f) => `${f.file}:${f.line}  [${f.rule}] ${f.description}: ${f.match}`);
    lines.push(`\n${findings.length} secret(s) found`);
    report = lines.join("\n");
  }

  if (args.output) {
    writeFileSync(args.output, report);
    console.error(`[*] report written to ${args.output}`);
  } else {
    console.log(report);
  }
  if (findings.length && args.staged) {
    console.error("\n[!] commit blocked: remove the secrets above or mark with 'secretsniff:allow'");
  }
  return findings.length ? 1 : 0;
}

process.exit(main());
