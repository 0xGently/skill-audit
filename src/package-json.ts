import { makeSnippet, redactSecrets } from "./snippet.js";
import type { Finding, ScanFile, Severity } from "./types.js";

const LIFECYCLE = ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"];

const DANGEROUS_SCRIPT =
  /\b(curl|wget|fetch|bash|sh\b|zsh|powershell|pwsh|nc\b|ncat|python3?\s+-c|node\s+-e|eval|base64|chmod\s+777|rm\s+-rf)\b/i;

function lineForScript(content: string, name: string): number {
  const lines = content.split(/\r?\n/);
  const needle = `"${name}"`;
  for (let i = 0; i < lines.length; i += 1) {
    if ((lines[i] ?? "").includes(needle)) {
      return i + 1;
    }
  }
  return 1;
}

export function scanPackageJson(file: ScanFile): Finding[] {
  const base = file.path.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (base !== "package.json") {
    return [];
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(file.content) as unknown;
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [];
  }
  const scripts = (parsed as { scripts?: unknown }).scripts;
  if (!scripts || typeof scripts !== "object" || Array.isArray(scripts)) {
    return [];
  }

  const findings: Finding[] = [];
  for (const name of LIFECYCLE) {
    const value = (scripts as Record<string, unknown>)[name];
    if (typeof value !== "string" || !value.trim()) {
      continue;
    }
    if (!DANGEROUS_SCRIPT.test(value)) {
      continue;
    }
    const severity: Severity = /\b(curl|wget)\b.+\|\s*(sh|bash)\b/i.test(value)
      ? "CRITICAL"
      : "HIGH";
    const line = lineForScript(file.content, name);
    const source = file.content.split(/\r?\n/)[line - 1] ?? value;
    findings.push({
      severity,
      category: "package",
      rule: "package-lifecycle-script",
      file: file.path,
      line,
      snippet: redactSecrets(makeSnippet(source)),
      reason: `Lifecycle script "${name}" runs a shell or network command during install.`,
    });
  }
  return findings;
}
