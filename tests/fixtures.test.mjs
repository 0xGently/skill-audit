import assert from "node:assert/strict";
import { describe, it } from "node:test";
import path from "node:path";
import { auditTarget } from "../dist/index.js";
import { repoRoot } from "./helpers.mjs";

describe("demo fixtures", () => {
  it("scores examples/safe as SAFE", async () => {
    const result = await auditTarget(path.join(repoRoot, "examples/safe"));
    assert.equal(result.verdict, "SAFE");
    assert.equal(result.exitCode, 0);
    assert.equal(result.findings.length, 0);
  });

  it("scores examples/suspicious as SUSPICIOUS", async () => {
    const result = await auditTarget(path.join(repoRoot, "examples/suspicious"));
    assert.equal(result.verdict, "SUSPICIOUS");
    assert.equal(result.exitCode, 1);
    assert.ok(result.summary.medium + result.summary.low > 0);
    assert.equal(result.summary.critical + result.summary.high, 0);
    const rules = new Set(result.findings.map((f) => f.rule));
    assert.ok(rules.has("secret-file-access") || rules.has("html-comment-hidden"));
    assert.ok(rules.has("mcp-unpinned-npx"));
  });

  it("scores examples/danger as DANGER", async () => {
    const result = await auditTarget(path.join(repoRoot, "examples/danger"));
    assert.equal(result.verdict, "DANGER");
    assert.equal(result.exitCode, 2);
    const rules = new Set(result.findings.map((f) => f.rule));
    assert.ok(rules.has("unicode-invisible"));
    assert.ok(rules.has("html-comment-hidden"));
    assert.ok(rules.has("pipe-to-shell") || rules.has("mcp-pipe-to-shell"));
    assert.ok(rules.has("secret-exfiltration") || rules.has("secret-file-access"));
    assert.ok(result.findings.some((f) => f.snippet.includes("[U+200B]")));
  });
});
