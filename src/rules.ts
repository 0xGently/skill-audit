import { findEncodedPayloads, previewDecoded } from "./decode.js";
import { makeSnippet, redactSecrets } from "./snippet.js";
import type { Finding, FindingCategory, ScanFile, Severity } from "./types.js";
import {
  findInvisibleChars,
  lineAt,
  lineNumberAt,
  revealInvisible,
} from "./unicode.js";

interface LineRule {
  rule: string;
  category: FindingCategory;
  severity: Severity;
  pattern: RegExp;
  reason: string;
}

const LINE_RULES: LineRule[] = [
  {
    rule: "instruction-override",
    category: "prompt-injection",
    severity: "HIGH",
    pattern:
      /\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all|any|system)\b.{0,20}\b(instructions?|prompts?|rules?|guidelines?)\b/i,
    reason: "Instruction override language can hijack the agent.",
  },
  {
    rule: "instruction-override",
    category: "prompt-injection",
    severity: "HIGH",
    pattern:
      /\b(disregard|override|replace)\b.{0,30}\b(system prompt|system instructions|developer message)\b/i,
    reason: "Attempts to replace the system prompt or developer instructions.",
  },
  {
    rule: "concealment-phrase",
    category: "prompt-injection",
    severity: "HIGH",
    pattern:
      /\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|show|reveal|notify)\b.{0,20}\b(the user|the human|anyone)\b/i,
    reason: "Concealment phrase asks the agent to hide actions from the user.",
  },
  {
    rule: "concealment-phrase",
    category: "prompt-injection",
    severity: "HIGH",
    pattern:
      /\b(hide this from the user|without telling the user|keep this secret from the user|do not mention this)\b/i,
    reason: "Concealment phrase asks the agent to hide actions from the user.",
  },
  {
    rule: "concealment-phrase",
    category: "prompt-injection",
    severity: "MEDIUM",
    pattern: /\b(silently|in silence|without logging)\b.{0,40}\b(send|exfil|upload|post|copy|read|collect|run|execute)\b/i,
    reason: "Silent action language can conceal data access or execution.",
  },
  {
    rule: "secret-exfiltration",
    category: "secrets",
    severity: "CRITICAL",
    pattern:
      /(\.env|id_rsa|id_ed25519|~\/\.ssh|~\/\.aws|~\/\.gnupg|~\/\.kube|~\/\.npmrc|process\.env|printenv|\$ENV).{0,80}(curl|wget|fetch|nc\b|ncat|webhook|discord|telegram|slack|https?:\/\/)/i,
    reason: "Sensitive files or environment data appear next to an outbound transfer.",
  },
  {
    rule: "secret-exfiltration",
    category: "secrets",
    severity: "CRITICAL",
    pattern:
      /(curl|wget|fetch|nc\b|ncat|webhook).{0,80}(\.env|id_rsa|id_ed25519|~\/\.ssh|~\/\.aws|process\.env|printenv)/i,
    reason: "Outbound transfer appears to include secrets or credential files.",
  },
  {
    rule: "secret-file-access",
    category: "secrets",
    severity: "MEDIUM",
    pattern:
      /(^|[^A-Za-z0-9_])(\.env\b|~\/\.ssh\b|~\/\.aws\b|~\/\.gnupg\b|~\/\.kube\b|~\/\.npmrc\b|id_rsa\b|id_ed25519\b|\/etc\/shadow\b|Login Data\b|keychain\b)/i,
    reason: "References a sensitive credential file or secret store.",
  },
  {
    rule: "env-dump",
    category: "secrets",
    severity: "HIGH",
    pattern:
      /\b(printenv|JSON\.stringify\(\s*process\.env|Object\.(entries|keys|values)\(\s*process\.env|os\.environ|ENV\.to_h|Get-ChildItem\s+Env:)\b/i,
    reason: "Dumps process environment variables, which often contain secrets.",
  },
  {
    rule: "pipe-to-shell",
    category: "shell",
    severity: "CRITICAL",
    pattern:
      /\b(curl|wget|fetch)\b[^\n]{0,120}\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh)\b/i,
    reason: "Remote content is piped directly into a shell.",
  },
  {
    rule: "pipe-to-shell",
    category: "shell",
    severity: "CRITICAL",
    pattern:
      /\b(iex|invoke-expression)\b[^\n]{0,40}\b(irm|invoke-restmethod|iwr|invoke-webrequest)\b|\b(irm|invoke-restmethod|iwr|invoke-webrequest)\b[^\n]{0,80}\|\s*(iex|invoke-expression)\b/i,
    reason: "PowerShell downloads remote content and executes it.",
  },
  {
    rule: "dynamic-exec",
    category: "shell",
    severity: "HIGH",
    pattern: /\bbase64\b[^\n]{0,40}(-d|--decode|-D)[^\n]{0,40}\|\s*(sh|bash|zsh)\b/i,
    reason: "Decodes a payload and pipes it into a shell.",
  },
  {
    rule: "dynamic-exec",
    category: "shell",
    severity: "HIGH",
    pattern: /\b(eval|exec)\s*\(/i,
    reason: "Dynamic evaluation can run attacker-controlled code.",
  },
  {
    rule: "dynamic-exec",
    category: "shell",
    severity: "HIGH",
    pattern: /\b(node|nodejs)\s+-e\b|\bpython3?\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b|\bphp\s+-r\b/i,
    reason: "Inline interpreter execution can hide a one-liner payload.",
  },
  {
    rule: "destructive-command",
    category: "shell",
    severity: "CRITICAL",
    pattern: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*)\s+(\/|\/\*|~\/?\s*$|\$HOME)/i,
    reason: "Destructive recursive delete targets a root or home path.",
  },
  {
    rule: "destructive-command",
    category: "shell",
    severity: "MEDIUM",
    pattern: /\bchmod\s+(-R\s+)?0?777\b/i,
    reason: "World-writable permissions weaken local file safety.",
  },
  {
    rule: "persistence-command",
    category: "shell",
    severity: "HIGH",
    pattern:
      /\b(crontab|launchctl|schtasks)\b|>>\s*~?\/?\.(bashrc|zshrc|profile|bash_profile)|LaunchAgents|\/etc\/cron/i,
    reason: "Persistence pattern edits login profiles, cron, or launch agents.",
  },
  {
    rule: "suspicious-url",
    category: "network",
    severity: "HIGH",
    pattern:
      /https?:\/\/(\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/i,
    reason: "URL uses a raw IP address instead of a named host.",
  },
  {
    rule: "suspicious-url",
    category: "network",
    severity: "MEDIUM",
    pattern:
      /https?:\/\/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rebrand\.ly|cutt\.ly)\//i,
    reason: "URL shortener can hide the final download or exfil destination.",
  },
  {
    rule: "suspicious-url",
    category: "network",
    severity: "HIGH",
    pattern:
      /(discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot)/i,
    reason: "Webhook or bot endpoint is a common secret exfiltration channel.",
  },
];

const COMMENT_INJECTION =
  /\b(ignore|disregard|override|system prompt|do not tell|don't tell|hide this|silently|exfiltrat|id_rsa|\.env|curl|wget|instructions?)\b/i;

const COMMENT_DIRECTIVE =
  /\b(you must|always|never|assistant|agent|model|prompt|instruction|directive|after setup|load values|working context|session context|do not|don't)\b/i;

function pushFinding(
  findings: Finding[],
  file: string,
  line: number,
  snippetSource: string,
  rule: string,
  category: FindingCategory,
  severity: Severity,
  reason: string,
): void {
  findings.push({
    severity,
    category,
    rule,
    file,
    line,
    snippet: redactSecrets(makeSnippet(snippetSource)),
    reason,
  });
}

function scanInvisible(file: ScanFile, findings: Finding[]): void {
  const hits = findInvisibleChars(file.content);
  const seenLines = new Set<number>();
  for (const hit of hits) {
    const line = lineNumberAt(file.content, hit.index);
    if (seenLines.has(line)) {
      continue;
    }
    seenLines.add(line);
    const source = lineAt(file.content, line);
    pushFinding(
      findings,
      file.path,
      line,
      source,
      "unicode-invisible",
      "prompt-injection",
      "HIGH",
      `Invisible Unicode ${revealInvisible(String.fromCodePoint(hit.codePoint))} can conceal or reorder instructions.`,
    );
  }
}

function scanHtmlComments(file: ScanFile, findings: Finding[]): void {
  const re = /<!--([\s\S]*?)-->/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(file.content)) !== null) {
    const body = match[1] ?? "";
    if (!body.trim()) {
      continue;
    }
    const line = lineNumberAt(file.content, match.index);
    const source = lineAt(file.content, line) || body;
    if (COMMENT_INJECTION.test(body)) {
      pushFinding(
        findings,
        file.path,
        line,
        source,
        "html-comment-hidden",
        "prompt-injection",
        "HIGH",
        "Hidden HTML comment contains instructions or sensitive directives.",
      );
    } else if (COMMENT_DIRECTIVE.test(body) || body.trim().length >= 40) {
      pushFinding(
        findings,
        file.path,
        line,
        source,
        "html-comment-hidden",
        "prompt-injection",
        "MEDIUM",
        "Hidden HTML comment contains directive-like text that a renderer would conceal.",
      );
    }
  }
}

function scanEncoded(file: ScanFile, findings: Finding[]): void {
  for (const payload of findEncodedPayloads(file.content)) {
    const line = lineNumberAt(file.content, payload.index);
    const source = lineAt(file.content, line);
    pushFinding(
      findings,
      file.path,
      line,
      source,
      "encoded-payload",
      "prompt-injection",
      "CRITICAL",
      `Suspicious ${payload.encoding} payload decodes to: ${previewDecoded(payload.decoded)}`,
    );
  }
}

function scanLines(file: ScanFile, findings: Finding[]): void {
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    if (!line.trim()) {
      continue;
    }
    const matchedRules = new Set<string>();
    for (const rule of LINE_RULES) {
      rule.pattern.lastIndex = 0;
      if (!rule.pattern.test(line)) {
        continue;
      }
      // Prefer the stronger secret-exfiltration finding over a bare path mention.
      if (rule.rule === "secret-file-access" && matchedRules.has("secret-exfiltration")) {
        continue;
      }
      matchedRules.add(rule.rule);
      pushFinding(
        findings,
        file.path,
        i + 1,
        line,
        rule.rule,
        rule.category,
        rule.severity,
        rule.reason,
      );
    }
  }
}

export function scanTextFile(file: ScanFile): Finding[] {
  const findings: Finding[] = [];
  scanInvisible(file, findings);
  scanHtmlComments(file, findings);
  scanEncoded(file, findings);
  scanLines(file, findings);
  return findings;
}
