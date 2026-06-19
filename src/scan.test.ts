import { test } from "node:test";
import assert from "node:assert/strict";

import { scanText } from "./scan.js";
import { RULES, shannonEntropy, redact } from "./patterns.js";

const byId = (id: string) => RULES.find((r) => r.id === id)!;

// --- shannonEntropy / redact ----------------------------------------------

test("shannonEntropy is zero for empty and rises with variety", () => {
  assert.equal(shannonEntropy(""), 0);
  assert.ok(shannonEntropy("aaaaaaaa") < shannonEntropy("ab12Cd9Z"));
});

test("redact keeps first and last four", () => {
  assert.equal(redact("short"), "short");
  const r = redact("ABCD1234567890WXYZ");
  assert.ok(r.startsWith("ABCD") && r.endsWith("WXYZ") && r.includes("*"));
});

// --- individual rules ------------------------------------------------------

const samples: Array<[string, string]> = [
  ["aws-access-key", "AKIAIOSFODNN7EXAMPLE"],
  ["github-token", "ghp_" + "a".repeat(36)],
  ["slack-token", "xoxb-123456789012-abcdefghijkl"],
  ["google-api-key", "AIza" + "A".repeat(35)],
  ["openai-key", "sk-" + "a".repeat(48)],
  ["npm-token", "npm_" + "a".repeat(36)],
  ["sendgrid-key", "SG." + "a".repeat(22) + "." + "b".repeat(43)],
  ["private-key", "-----BEGIN RSA PRIVATE KEY-----"],
];

for (const [id, sample] of samples) {
  test(`rule ${id} matches its sample`, () => {
    assert.ok(byId(id).regex.test(sample), `${id} should match ${sample}`);
  });
}

// --- scanText --------------------------------------------------------------

test("scanText finds and redacts a token", () => {
  const found = scanText(`const t = "ghp_${"a".repeat(36)}";\n`, "a.ts");
  const hit = found.find((f) => f.rule === "github-token")!;
  assert.ok(hit);
  assert.ok(hit.match.includes("*") && !hit.match.includes("a".repeat(36)));
  assert.equal(hit.line, 1);
});

test("scanText honours secretsniff:allow", () => {
  const found = scanText(`const k = "AKIAIOSFODNN7EXAMPLE"; // secretsniff:allow\n`, "a.ts");
  assert.equal(found.length, 0);
});

test("scanText entropy filter drops low-entropy generic secrets", () => {
  const found = scanText(`password = "aaaaaaaaaaaaaaaa"\n`, "a.ts").filter((f) => f.rule === "generic-secret");
  assert.equal(found.length, 0);
});

test("scanText finds multiple matches on one line", () => {
  const two = `AKIAIOSFODNN7EXAMPLE AKIA1234567890ABCDEF`;
  const found = scanText(two, "a.ts").filter((f) => f.rule === "aws-access-key");
  assert.equal(found.length, 2);
});
