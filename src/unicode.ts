const INVISIBLE_CODEPOINTS = new Set<number>([
  0x00ad, // soft hyphen
  0x034f, // combining grapheme joiner
  0x061c, // arabic letter mark
  0x115f,
  0x1160,
  0x17b4,
  0x17b5,
  0x180e, // mongolian vowel separator
  0x200b, // zero width space
  0x200c, // zero width non-joiner
  0x200d, // zero width joiner
  0x200e, // left-to-right mark
  0x200f, // right-to-left mark
  0x202a, // left-to-right embedding
  0x202b, // right-to-left embedding
  0x202c, // pop directional formatting
  0x202d, // left-to-right override
  0x202e, // right-to-left override
  0x2060, // word joiner
  0x2061,
  0x2062,
  0x2063,
  0x2064,
  0x2066, // left-to-right isolate
  0x2067, // right-to-left isolate
  0x2068, // first strong isolate
  0x2069, // pop directional isolate
  0x206a,
  0x206b,
  0x206c,
  0x206d,
  0x206e,
  0x206f,
  0xfeff, // BOM / zero width no-break space
  0xffa0,
]);

export function isInvisibleCodePoint(cp: number): boolean {
  if (INVISIBLE_CODEPOINTS.has(cp)) {
    return true;
  }
  // Unicode tag characters used for invisible ASCII smuggling.
  if (cp >= 0xe0000 && cp <= 0xe007f) {
    return true;
  }
  // Variation selectors supplement, sometimes used for steganography.
  if (cp >= 0xe0100 && cp <= 0xe01ef) {
    return true;
  }
  return false;
}

export function formatCodePoint(cp: number): string {
  const hex = cp.toString(16).toUpperCase();
  return `[U+${hex.padStart(4, "0")}]`;
}

export function revealInvisible(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isInvisibleCodePoint(cp)) {
      out += formatCodePoint(cp);
    } else {
      out += ch;
    }
  }
  return out;
}

export interface InvisibleHit {
  index: number;
  codePoint: number;
}

export function findInvisibleChars(text: string): InvisibleHit[] {
  const hits: InvisibleHit[] = [];
  let index = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isInvisibleCodePoint(cp)) {
      hits.push({ index, codePoint: cp });
    }
    index += ch.length;
  }
  return hits;
}

export function lineNumberAt(text: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, text.length);
  for (let i = 0; i < limit; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

export function lineAt(text: string, line: number): string {
  const lines = text.split(/\r?\n/);
  return lines[line - 1] ?? "";
}
