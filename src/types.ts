export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type Verdict = "SAFE" | "SUSPICIOUS" | "DANGER";

export type FindingCategory =
  | "prompt-injection"
  | "secrets"
  | "shell"
  | "network"
  | "mcp"
  | "package";

export interface Finding {
  severity: Severity;
  category: FindingCategory;
  rule: string;
  file: string;
  line: number;
  snippet: string;
  reason: string;
}

export interface ScanFile {
  path: string;
  content: string;
}

export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface ScanResult {
  tool: "skill-audit";
  version: string;
  target: string;
  filesScanned: number;
  durationMs: number;
  verdict: Verdict;
  exitCode: 0 | 1 | 2;
  summary: ScanSummary;
  findings: Finding[];
}

export interface AuditOptions {
  fetchImpl?: typeof fetch;
  githubToken?: string;
  cwd?: string;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};
