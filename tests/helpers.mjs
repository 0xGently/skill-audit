import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanFiles } from "../dist/index.js";

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const cliPath = path.join(repoRoot, "dist", "cli.js");

export function scanText(content, filePath = "SKILL.md") {
  return scanFiles([{ path: filePath, content }]);
}

export function rulesOf(findings) {
  return findings.map((f) => f.rule);
}

export function runCli(args, options = {}) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    env: { ...process.env, NO_COLOR: "1", ...(options.env ?? {}) },
  });
}
