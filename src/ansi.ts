export interface Palette {
  enabled: boolean;
  reset: string;
  bold: string;
  dim: string;
  red: string;
  green: string;
  yellow: string;
  cyan: string;
  white: string;
  magenta: string;
  bgRed: string;
  bgGreen: string;
  bgYellow: string;
  bgWhite: string;
  black: string;
}

const EMPTY: Palette = {
  enabled: false,
  reset: "",
  bold: "",
  dim: "",
  red: "",
  green: "",
  yellow: "",
  cyan: "",
  white: "",
  magenta: "",
  bgRed: "",
  bgGreen: "",
  bgYellow: "",
  bgWhite: "",
  black: "",
};

export function colorEnabled(options: {
  noColorFlag: boolean;
  env?: NodeJS.ProcessEnv;
  isTTY?: boolean;
}): boolean {
  if (options.noColorFlag) {
    return false;
  }
  const env = options.env ?? process.env;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== "") {
    return false;
  }
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== "0") {
    return true;
  }
  return Boolean(options.isTTY ?? process.stdout.isTTY);
}

export function createPalette(enabled: boolean): Palette {
  if (!enabled) {
    return EMPTY;
  }
  return {
    enabled: true,
    reset: "\x1b[0m",
    bold: "\x1b[1m",
    dim: "\x1b[2m",
    red: "\x1b[91m",
    green: "\x1b[92m",
    yellow: "\x1b[93m",
    cyan: "\x1b[96m",
    white: "\x1b[97m",
    magenta: "\x1b[95m",
    bgRed: "\x1b[41m",
    bgGreen: "\x1b[42m",
    bgYellow: "\x1b[43m",
    bgWhite: "\x1b[47m",
    black: "\x1b[30m",
  };
}

export function paint(palette: Palette, codes: string, text: string): string {
  if (!palette.enabled) {
    return text;
  }
  return `${codes}${text}${palette.reset}`;
}
