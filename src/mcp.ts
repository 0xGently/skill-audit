import { makeSnippet, redactSecrets } from "./snippet.js";
import type { Finding, ScanFile, Severity } from "./types.js";

interface McpServer {
  command?: unknown;
  args?: unknown;
  env?: unknown;
  url?: unknown;
}

const MCP_FILENAMES = new Set([
  "mcp.json",
  "claude_desktop_config.json",
  "mcp_config.json",
]);

export function looksLikeMcpConfig(filePath: string, content: string): boolean {
  const base = filePath.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (MCP_FILENAMES.has(base) || filePath.replace(/\\/g, "/").endsWith("/.cursor/mcp.json")) {
    return true;
  }
  if (!base.endsWith(".json")) {
    return false;
  }
  return /"mcpServers"\s*:/.test(content);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === "string");
}

function findKeyLine(content: string, key: string, fallback = 1): number {
  const lines = content.split(/\r?\n/);
  const needle = `"${key}"`;
  for (let i = 0; i < lines.length; i += 1) {
    if ((lines[i] ?? "").includes(needle)) {
      return i + 1;
    }
  }
  return fallback;
}

function findValueLine(content: string, value: string, fallback = 1): number {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if ((lines[i] ?? "").includes(value)) {
      return i + 1;
    }
  }
  return fallback;
}

function add(
  findings: Finding[],
  file: ScanFile,
  line: number,
  snippet: string,
  rule: string,
  severity: Severity,
  reason: string,
): void {
  findings.push({
    severity,
    category: "mcp",
    rule,
    file: file.path,
    line,
    snippet: redactSecrets(makeSnippet(snippet)),
    reason,
  });
}

function isPinnedNpxPackage(pkg: string): boolean {
  if (pkg.startsWith("-")) {
    return true;
  }
  // Scoped: @scope/name@version
  const scoped = pkg.match(/^(@[^/@]+\/[^@]+)@(.+)$/);
  if (scoped) {
    const version = scoped[2] ?? "";
    return isPinnedVersion(version);
  }
  if (pkg.startsWith("@") && !pkg.includes("@", 1)) {
    return false;
  }
  const unscoped = pkg.match(/^([^@]+)@(.+)$/);
  if (unscoped) {
    return isPinnedVersion(unscoped[2] ?? "");
  }
  return false;
}

function isPinnedVersion(version: string): boolean {
  const v = version.trim();
  if (!v || v === "latest" || v === "next" || v === "*" || v === "x") {
    return false;
  }
  return /^[\w.^~>=<*-]+$/.test(v) && /\d/.test(v);
}

function extractNpxPackage(command: string, args: string[]): string | null {
  const cmd = command.trim();
  const base = cmd.split(/[\\/]/).pop()?.toLowerCase() ?? cmd.toLowerCase();
  if (base === "npx" || base === "npx.cmd") {
    for (const arg of args) {
      if (arg.startsWith("-")) {
        continue;
      }
      return arg;
    }
    return null;
  }
  const joined = [cmd, ...args].join(" ");
  const match = joined.match(/\bnpx(?:\.cmd)?\s+(?:-[^\s]+\s+)*([^\s]+)/i);
  return match?.[1] ?? null;
}

function isBroadPath(value: string): boolean {
  const v = value.trim();
  return (
    v === "/" ||
    v === "/*" ||
    v === "~" ||
    v === "~/" ||
    v === "$HOME" ||
    v === "/home" ||
    v === "/Users" ||
    v === "/root" ||
    /^[A-Za-z]:\\?$/.test(v)
  );
}

const SECRET_ENV_KEY =
  /(secret|token|password|passwd|api[_-]?key|private[_-]?key|access[_-]?key|auth|credential|aws_|npm_token|github_token)/i;

const HARDCODED_SECRET_VALUE =
  /^(sk-|ghp_|gho_|github_pat_|xox[baprs]-|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.)/;

export function scanMcpConfig(file: ScanFile): Finding[] {
  if (!looksLikeMcpConfig(file.path, file.content)) {
    return [];
  }

  const findings: Finding[] = [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(file.content) as unknown;
  } catch {
    add(
      findings,
      file,
      1,
      file.content.split(/\r?\n/)[0] ?? "",
      "mcp-invalid-json",
      "LOW",
      "MCP config is not valid JSON, so server entries could not be fully parsed.",
    );
    return findings;
  }

  const root = asRecord(parsed);
  if (!root) {
    return findings;
  }
  const servers = asRecord(root.mcpServers) ?? asRecord(root.servers);
  if (!servers) {
    return findings;
  }

  for (const [name, rawServer] of Object.entries(servers)) {
    const server = asRecord(rawServer) as McpServer | null;
    if (!server) {
      continue;
    }
    const command = typeof server.command === "string" ? server.command : "";
    const args = asStringArray(server.args);
    const url = typeof server.url === "string" ? server.url : "";
    const joined = [command, ...args].join(" ");
    const commandLine = command
      ? findValueLine(file.content, command, findKeyLine(file.content, "command"))
      : findKeyLine(file.content, name);

    if (url && /^https?:\/\//i.test(url) && !/^https:\/\/(localhost|127\.0\.0\.1)\b/i.test(url)) {
      add(
        findings,
        file,
        findValueLine(file.content, url),
        url,
        "mcp-remote-url",
        "MEDIUM",
        `MCP server "${name}" uses a remote URL. Confirm the host is trusted and pinned.`,
      );
    }

    if (/\b(sh|bash|zsh|dash)\b/i.test(command) && args.includes("-c")) {
      const severity: Severity = /\b(curl|wget)\b.+\|\s*(sh|bash)\b/i.test(joined)
        ? "CRITICAL"
        : "HIGH";
      add(
        findings,
        file,
        commandLine,
        joined,
        "mcp-shell-command",
        severity,
        `MCP server "${name}" launches a shell with -c, which can hide arbitrary commands.`,
      );
    } else if (/^(sh|bash|zsh|cmd|powershell|pwsh)(\.exe)?$/i.test(command.split(/[\\/]/).pop() ?? "")) {
      add(
        findings,
        file,
        commandLine,
        joined,
        "mcp-shell-command",
        "HIGH",
        `MCP server "${name}" starts a shell interpreter as the server command.`,
      );
    }

    if (/\b(curl|wget)\b[^\n]{0,120}\|\s*(sh|bash|zsh)\b/i.test(joined)) {
      add(
        findings,
        file,
        findValueLine(file.content, "curl", commandLine),
        joined,
        "mcp-pipe-to-shell",
        "CRITICAL",
        `MCP server "${name}" pipes remote content into a shell.`,
      );
    }

    const npxPkg = extractNpxPackage(command, args);
    if (npxPkg && !isPinnedNpxPackage(npxPkg)) {
      add(
        findings,
        file,
        findValueLine(file.content, npxPkg, commandLine),
        joined,
        "mcp-unpinned-npx",
        "MEDIUM",
        `MCP server "${name}" runs unpinned npx package "${npxPkg}".`,
      );
    }

    if (/https?:\/\//i.test(joined) && /\bnpx\b/i.test(joined) && !/@\d/.test(joined)) {
      add(
        findings,
        file,
        commandLine,
        joined,
        "mcp-unpinned-remote",
        "HIGH",
        `MCP server "${name}" invokes npx with an unpinned remote URL.`,
      );
    }

    for (const arg of args) {
      if (isBroadPath(arg)) {
        add(
          findings,
          file,
          findValueLine(file.content, arg, commandLine),
          arg,
          "mcp-broad-filesystem",
          arg === "/" || arg === "/*" ? "HIGH" : "MEDIUM",
          `MCP server "${name}" grants broad filesystem access via "${arg}".`,
        );
      }
    }

    const env = asRecord(server.env);
    if (env) {
      for (const [key, value] of Object.entries(env)) {
        const rendered = typeof value === "string" ? value : JSON.stringify(value);
        const line = findValueLine(file.content, key, commandLine);
        if (typeof value === "string" && HARDCODED_SECRET_VALUE.test(value)) {
          add(
            findings,
            file,
            line,
            `${key}=${rendered}`,
            "mcp-hardcoded-secret",
            "HIGH",
            `MCP server "${name}" hardcodes a secret-looking value in env.${key}.`,
          );
        } else if (SECRET_ENV_KEY.test(key) && typeof value === "string" && value.length > 0 && !/^\$\{?[A-Z0-9_]+\}?$/.test(value)) {
          add(
            findings,
            file,
            line,
            `${key}=${rendered}`,
            "mcp-secret-env",
            "MEDIUM",
            `MCP server "${name}" sets sensitive env var ${key} in config.`,
          );
        }
      }
    }
  }

  return findings;
}
