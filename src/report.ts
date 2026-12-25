import { createPalette, paint, type Palette } from "./ansi.js";
import type { Finding, ScanResult, Severity } from "./types.js";

function severityBadge(palette: Palette, severity: Severity): string {
  const label = severity.padEnd(8, " ");
  if (severity === "CRITICAL") {
    return paint(palette, `${palette.bold}${palette.bgRed}${palette.white}`, ` ${label}`);
  }
  if (severity === "HIGH") {
    return paint(palette, `${palette.bold}${palette.red}`, label);
  }
  if (severity === "MEDIUM") {
    return paint(palette, `${palette.bold}${palette.yellow}`, label);
  }
  return paint(palette, `${palette.bold}${palette.cyan}`, label);
}

function verdictBanner(palette: Palette, result: ScanResult): string[] {
  const { verdict, summary } = result;
  const counts = `${summary.critical} critical   ${summary.high} high   ${summary.medium} medium   ${summary.low} low`;
  const width = 56;
  const bar = "=".repeat(width);
  let title = ` ${verdict} `;
  if (verdict === "SAFE") {
    title = paint(palette, `${palette.bold}${palette.bgGreen}${palette.black}`, `  SAFE  `);
  } else if (verdict === "SUSPICIOUS") {
    title = paint(palette, `${palette.bold}${palette.bgYellow}${palette.black}`, `  SUSPICIOUS  `);
  } else {
    title = paint(palette, `${palette.bold}${palette.bgRed}${palette.white}`, `  DANGER  `);
  }
  return [
    paint(palette, palette.bold, bar),
    ` ${title}`,
    ` ${counts}`,
    paint(palette, palette.bold, bar),
  ];
}

function formatFinding(palette: Palette, finding: Finding): string[] {
  const loc = `${finding.file}:${finding.line}`;
  const category = finding.category.padEnd(18, " ");
  return [
    `${severityBadge(palette, finding.severity)}  ${paint(palette, palette.dim, category)} ${paint(palette, palette.cyan, loc)}`,
    `          ${finding.snippet || "(empty line)"}`,
    `          ${paint(palette, palette.dim, finding.reason)}`,
    "",
  ];
}

export function renderTextReport(result: ScanResult, color: boolean): string {
  const palette = createPalette(color);
  const lines: string[] = [];
  lines.push(
    `${paint(palette, `${palette.bold}${palette.white}`, result.tool)} ${paint(palette, palette.dim, result.version)}`,
  );
  lines.push(`${paint(palette, palette.dim, "target")}     ${result.target}`);
  lines.push(
    `${paint(palette, palette.dim, "files")}      ${result.filesScanned} scanned in ${result.durationMs}ms`,
  );
  lines.push("");

  if (result.findings.length === 0) {
    lines.push(paint(palette, palette.green, "No security findings."));
    lines.push("");
  } else {
    for (const finding of result.findings) {
      lines.push(...formatFinding(palette, finding));
    }
  }

  lines.push(...verdictBanner(palette, result));
  return `${lines.join("\n")}\n`;
}

export function renderJsonReport(result: ScanResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}

export function renderHelp(): string {
  return `skill-audit: defensive scanner for SKILL.md files, skill directories, GitHub repos, and MCP configs

Usage:
  skill-audit [options] <target>

Targets:
  ./SKILL.md                         Scan a single file
  ./my-skill                         Scan a skill directory
  ./mcp.json                         Scan an MCP config
  https://github.com/owner/repo      Fetch and scan a GitHub repository
  https://github.com/owner/repo/tree/main/skills/foo
  https://github.com/owner/repo/blob/main/SKILL.md

Options:
  --json         Print a structured JSON report
  --no-color     Disable ANSI colors
  --help         Show this help
  --version      Show version

Environment:
  GITHUB_TOKEN   Optional token for GitHub API requests
  NO_COLOR       Disable ANSI colors when set

Exit codes:
  0  SAFE
  1  SUSPICIOUS
  2  DANGER
  3  Usage or runtime error

skill-audit never executes target files, install scripts, or MCP servers.
`;
}
