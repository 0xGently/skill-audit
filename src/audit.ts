import { stat } from "node:fs/promises";
import path from "node:path";
import { fetchGitHubFiles, GitHubError, parseGitHubUrl } from "./github.js";
import { scanMcpConfig } from "./mcp.js";
import { scanPackageJson } from "./package-json.js";
import { scanTextFile } from "./rules.js";
import type { AuditOptions, Finding, ScanFile, ScanResult, ScanSummary, Verdict } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { VERSION } from "./version.js";
import { displayPathFor, readScanFile, walkDirectory } from "./walk.js";

export class AuditError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditError";
  }
}

function summarize(findings: Finding[]): ScanSummary {
  const summary: ScanSummary = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const finding of findings) {
    if (finding.severity === "CRITICAL") summary.critical += 1;
    else if (finding.severity === "HIGH") summary.high += 1;
    else if (finding.severity === "MEDIUM") summary.medium += 1;
    else summary.low += 1;
  }
  return summary;
}

export function verdictFor(summary: ScanSummary): { verdict: Verdict; exitCode: 0 | 1 | 2 } {
  if (summary.critical > 0 || summary.high > 0) {
    return { verdict: "DANGER", exitCode: 2 };
  }
  if (summary.medium > 0 || summary.low > 0) {
    return { verdict: "SUSPICIOUS", exitCode: 1 };
  }
  return { verdict: "SAFE", exitCode: 0 };
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const finding of findings) {
    const key = `${finding.rule}|${finding.file}|${finding.line}|${finding.reason}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(finding);
  }
  out.sort((a, b) => {
    const sev = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sev !== 0) return sev;
    const file = a.file.localeCompare(b.file);
    if (file !== 0) return file;
    return a.line - b.line;
  });
  return out;
}

export function scanFiles(files: ScanFile[]): Finding[] {
  const findings: Finding[] = [];
  for (const file of files) {
    findings.push(...scanTextFile(file));
    findings.push(...scanMcpConfig(file));
    findings.push(...scanPackageJson(file));
  }
  return dedupe(findings);
}

async function collectLocal(target: string, cwd: string): Promise<{ display: string; files: ScanFile[] }> {
  const abs = path.resolve(cwd, target);
  let info;
  try {
    info = await stat(abs);
  } catch {
    throw new AuditError(`Target not found: ${target}`);
  }

  if (info.isFile()) {
    const display = displayPathFor(cwd, abs);
    const file = await readScanFile(abs, display);
    if (!file) {
      throw new AuditError(`Target is not a readable text file: ${target}`);
    }
    return { display, files: [file] };
  }

  if (info.isDirectory()) {
    const display = displayPathFor(cwd, abs) || ".";
    const files = await walkDirectory(abs, display === "." ? "" : display);
    if (files.length === 0) {
      throw new AuditError(`No scannable text files found in ${target}`);
    }
    return { display, files };
  }

  throw new AuditError(`Unsupported target: ${target}`);
}

export async function auditTarget(target: string, options: AuditOptions = {}): Promise<ScanResult> {
  const started = Date.now();
  const cwd = options.cwd ?? process.cwd();
  const github = parseGitHubUrl(target);

  let display = target;
  let files: ScanFile[];

  if (github) {
    try {
      files = await fetchGitHubFiles(github, {
        fetchImpl: options.fetchImpl,
        token: options.githubToken ?? process.env.GITHUB_TOKEN,
      });
    } catch (error) {
      if (error instanceof GitHubError) {
        throw new AuditError(error.message);
      }
      throw error;
    }
  } else if (/^https?:\/\//i.test(target)) {
    throw new AuditError("Only GitHub HTTPS URLs are supported.");
  } else {
    const local = await collectLocal(target, cwd);
    display = local.display;
    files = local.files;
  }

  const findings = scanFiles(files);
  const summary = summarize(findings);
  const { verdict, exitCode } = verdictFor(summary);

  return {
    tool: "skill-audit",
    version: VERSION,
    target: display,
    filesScanned: files.length,
    durationMs: Math.max(0, Date.now() - started),
    verdict,
    exitCode,
    summary,
    findings,
  };
}
