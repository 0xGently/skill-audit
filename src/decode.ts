const DANGEROUS_DECODED =
  /\b(curl|wget|fetch|bash|\/bin\/sh|powershell|pwsh|invoke-expression|iex\b|nc\b|ncat|\/dev\/tcp|chmod\s+777|rm\s+-rf|id_rsa|\.env|process\.env|printenv|base64\s+-d|eval\b|exec\b)/i;

export interface DecodedPayload {
  encoding: "base64" | "hex";
  raw: string;
  decoded: string;
  index: number;
}

function isMostlyPrintable(text: string): boolean {
  if (text.length < 8) {
    return false;
  }
  let printable = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp === 9 || cp === 10 || cp === 13 || (cp >= 32 && cp < 127)) {
      printable += 1;
    }
  }
  return printable / text.length >= 0.85;
}

function tryDecodeBase64(raw: string): string | null {
  const normalized = raw.replace(/-/g, "+").replace(/_/g, "/");
  if (normalized.length < 24 || normalized.length % 4 === 1) {
    return null;
  }
  try {
    const buf = Buffer.from(normalized, "base64");
    if (buf.length < 8) {
      return null;
    }
    const decoded = buf.toString("utf8");
    if (!isMostlyPrintable(decoded)) {
      return null;
    }
    // Reject trivial round-trips that are not real payloads.
    const reencoded = Buffer.from(decoded, "utf8").toString("base64").replace(/=+$/, "");
    const compact = normalized.replace(/=+$/, "");
    if (reencoded.slice(0, 12) !== compact.slice(0, 12) && !decoded.includes(" ")) {
      // Still accept if the decoded text looks like a command.
      if (!DANGEROUS_DECODED.test(decoded)) {
        return null;
      }
    }
    return decoded;
  } catch {
    return null;
  }
}

function tryDecodeHex(raw: string): string | null {
  const hex = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
  if (hex.length < 32 || hex.length % 2 !== 0) {
    return null;
  }
  try {
    const buf = Buffer.from(hex, "hex");
    const decoded = buf.toString("utf8");
    if (!isMostlyPrintable(decoded)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function findEncodedPayloads(text: string): DecodedPayload[] {
  const found: DecodedPayload[] = [];
  const seen = new Set<string>();

  const b64 = /(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})/g;
  let match: RegExpExecArray | null;
  while ((match = b64.exec(text)) !== null) {
    const raw = match[1];
    if (!raw) {
      continue;
    }
    const decoded = tryDecodeBase64(raw);
    if (!decoded || !DANGEROUS_DECODED.test(decoded)) {
      continue;
    }
    const key = `b64:${raw}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    found.push({
      encoding: "base64",
      raw,
      decoded,
      index: match.index + match[0].indexOf(raw),
    });
  }

  const hexRe = /(?:^|[^0-9A-Fa-f])((?:0x)?[0-9A-Fa-f]{32,})/g;
  while ((match = hexRe.exec(text)) !== null) {
    const raw = match[1];
    if (!raw) {
      continue;
    }
    const decoded = tryDecodeHex(raw);
    if (!decoded || !DANGEROUS_DECODED.test(decoded)) {
      continue;
    }
    const key = `hex:${raw}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    found.push({
      encoding: "hex",
      raw,
      decoded,
      index: match.index + match[0].indexOf(raw),
    });
  }

  return found;
}

export function previewDecoded(decoded: string, max = 80): string {
  const compact = decoded.replace(/\s+/g, " ").trim();
  if (compact.length <= max) {
    return compact;
  }
  return `${compact.slice(0, max - 3)}...`;
}
