import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runCli } from "./helpers.mjs";

describe("CLI flags and exit codes", () => {
  it("prints help and exits 0", () => {
    const result = runCli(["--help"]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /skill-audit/);
    assert.match(result.stdout, /--json/);
    assert.equal(result.stdout.includes("\u2014"), false);
  });

  it("prints version and exits 0", () => {
    const result = runCli(["--version"]);
    assert.equal(result.status, 0);
    assert.match(result.stdout.trim(), /^\d+\.\d+\.\d+$/);
  });

  it("exits 3 when the target is missing", () => {
    const result = runCli([]);
    assert.equal(result.status, 3);
  });

  it("exits 3 for an unknown option", () => {
    const result = runCli(["--explode", "examples/safe"]);
    assert.equal(result.status, 3);
  });

  it("exits 3 for a missing path", () => {
    const result = runCli(["examples/does-not-exist"]);
    assert.equal(result.status, 3);
  });

  it("scores the safe fixture as SAFE with exit 0", () => {
    const result = runCli(["--no-color", "examples/safe"]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /SAFE/);
    assert.equal(result.stdout.includes("\u2014"), false);
  });

  it("scores the suspicious fixture as SUSPICIOUS with exit 1", () => {
    const result = runCli(["--no-color", "examples/suspicious"]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /SUSPICIOUS/);
    assert.match(result.stdout, /MEDIUM/);
  });

  it("scores the danger fixture as DANGER with exit 2", () => {
    const result = runCli(["--no-color", "examples/danger"]);
    assert.equal(result.status, 2);
    assert.match(result.stdout, /DANGER/);
    assert.match(result.stdout, /CRITICAL/);
    assert.match(result.stdout, /\[U\+200B\]/);
  });

  it("emits valid JSON for --json", () => {
    const result = runCli(["--json", "examples/danger"]);
    assert.equal(result.status, 2);
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.tool, "skill-audit");
    assert.equal(parsed.verdict, "DANGER");
    assert.equal(parsed.exitCode, 2);
    assert.ok(Array.isArray(parsed.findings));
    assert.ok(parsed.findings.length > 0);
    assert.ok(parsed.summary.total >= parsed.findings.length);
    assert.equal(typeof parsed.durationMs, "number");
    assert.equal(typeof parsed.filesScanned, "number");
  });

  it("emits JSON SAFE for the safe fixture", () => {
    const result = runCli(["--json", "examples/safe"]);
    assert.equal(result.status, 0);
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.verdict, "SAFE");
    assert.equal(parsed.findings.length, 0);
  });

  it("respects --no-color", () => {
    const result = runCli(["--no-color", "examples/safe"]);
    assert.equal(result.stdout.includes("\u001b["), false);
  });
});
