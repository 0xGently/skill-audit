import { readdir, readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import type { ScanFile } from "./types.js";

const SKIP_DIRS = new Set([".git", "node_modules"]);

const SKIP_FILES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "npm-shrinkwrap.json",
]);

const TEXT_EXTENSIONS = new Set([
  ".md",
  ".txt",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".bat",
  ".cmd",
  ".py",
  ".rb",
  ".pl",
  ".php",
  ".xml",
  ".html",
  ".htm",
  ".css",
  ".env",
  ".npmrc",
]);

const TEXT_NAMES = new Set([
  "skill.md",
  "dockerfile",
  "makefile",
  "gemfile",
  "procfile",
  "mcp.json",
  "claude_desktop_config.json",
]);

export const MAX_FILE_BYTES = 1_000_000;
export const MAX_FILES = 400;

export function isProbablyTextPath(filePath: string): boolean {
  const base = path.basename(filePath);
  const lower = base.toLowerCase();
  if (SKIP_FILES.has(lower)) {
    return false;
  }
  if (TEXT_NAMES.has(lower)) {
    return true;
  }
  if (lower.startsWith(".env")) {
    return true;
  }
  const ext = path.extname(lower);
  if (TEXT_EXTENSIONS.has(ext)) {
    return true;
  }
  // Scan extensionless skill helpers and config files with no suffix.
  return ext === "" && !base.startsWith(".");
}

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 800);
  for (let i = 0; i < n; i += 1) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

export async function readScanFile(absPath: string, displayPath: string): Promise<ScanFile | null> {
  const info = await stat(absPath);
  if (!info.isFile()) {
    return null;
  }
  if (info.size > MAX_FILE_BYTES) {
    return null;
  }
  if (!isProbablyTextPath(absPath)) {
    return null;
  }
  const buf = await readFile(absPath);
  if (looksBinary(buf)) {
    return null;
  }
  return { path: displayPath, content: buf.toString("utf8") };
}

export async function walkDirectory(root: string, displayRoot: string): Promise<ScanFile[]> {
  const files: ScanFile[] = [];
  const visited = new Set<string>();

  async function walk(current: string, display: string): Promise<void> {
    if (files.length >= MAX_FILES) {
      return;
    }
    let real: string;
    try {
      real = await realpath(current);
    } catch {
      return;
    }
    if (visited.has(real)) {
      return;
    }
    visited.add(real);

    const entries = await readdir(current, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        return;
      }
      if (SKIP_DIRS.has(entry.name)) {
        continue;
      }
      const abs = path.join(current, entry.name);
      const childDisplay = display ? `${display}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await walk(abs, childDisplay);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        const scanned = await readScanFile(abs, childDisplay);
        if (scanned) {
          files.push(scanned);
        }
      }
    }
  }

  await walk(root, displayRoot);
  return files;
}

export function displayPathFor(cwd: string, absPath: string): string {
  const rel = path.relative(cwd, absPath);
  if (!rel || rel.startsWith("..")) {
    return absPath;
  }
  return rel.split(path.sep).join("/");
}
