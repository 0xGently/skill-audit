import { revealInvisible } from "./unicode.js";

const MAX_SNIPPET = 120;

export function makeSnippet(line: string): string {
  const revealed = revealInvisible(line).replace(/\t/g, "  ").trimEnd();
  const trimmed = revealed.trimStart();
  if (trimmed.length <= MAX_SNIPPET) {
    return trimmed;
  }
  return `${trimmed.slice(0, MAX_SNIPPET - 3)}...`;
}

export function redactSecrets(snippet: string): string {
  return snippet
    .replace(
      /\b((?:api[_-]?key|secret|token|password|passwd|authorization)\s*[:=]\s*)(["']?)([^\s"']{8,})\2/gi,
      "$1$2[redacted]$2",
    )
    .replace(/\b(sk-[A-Za-z0-9_-]{8,})\b/g, "sk-[redacted]")
    .replace(/\b(ghp_[A-Za-z0-9]{8,})\b/g, "ghp_[redacted]")
    .replace(/\b(xox[baprs]-[A-Za-z0-9-]{8,})\b/g, "xox-[redacted]");
}
