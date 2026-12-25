export { auditTarget, scanFiles, verdictFor, AuditError } from "./audit.js";
export { parseGitHubUrl, fetchGitHubFiles, GitHubError } from "./github.js";
export { parseArgs, main } from "./cli.js";
export { renderJsonReport, renderTextReport } from "./report.js";
export { scanTextFile } from "./rules.js";
export { scanMcpConfig } from "./mcp.js";
export { scanPackageJson } from "./package-json.js";
export { VERSION, TOOL_NAME } from "./version.js";
export type {
  AuditOptions,
  Finding,
  ScanFile,
  ScanResult,
  Severity,
  Verdict,
} from "./types.js";
