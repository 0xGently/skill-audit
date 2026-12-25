#!/usr/bin/env node
import { colorEnabled } from "./ansi.js";
import { AuditError, auditTarget } from "./audit.js";
import { renderHelp, renderJsonReport, renderTextReport } from "./report.js";
import { VERSION } from "./version.js";

interface CliArgs {
  json: boolean;
  noColor: boolean;
  help: boolean;
  version: boolean;
  target?: string;
  error?: string;
}

export function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    json: false,
    noColor: false,
    help: false,
    version: false,
  };
  const positionals: string[] = [];

  for (const arg of argv) {
    if (arg === "--json") {
      args.json = true;
    } else if (arg === "--no-color") {
      args.noColor = true;
    } else if (arg === "--help" || arg === "-h") {
      args.help = true;
    } else if (arg === "--version" || arg === "-v") {
      args.version = true;
    } else if (arg === "--") {
      continue;
    } else if (arg.startsWith("-")) {
      args.error = `Unknown option: ${arg}`;
      return args;
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length > 1) {
    args.error = "Provide exactly one target path or GitHub URL.";
    return args;
  }
  args.target = positionals[0];
  return args;
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const args = parseArgs(argv);

  if (args.error) {
    process.stderr.write(`${args.error}\n`);
    return 3;
  }
  if (args.help) {
    process.stdout.write(renderHelp());
    return 0;
  }
  if (args.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (!args.target) {
    process.stderr.write("Missing target. Run skill-audit --help for usage.\n");
    return 3;
  }

  try {
    const result = await auditTarget(args.target);
    if (args.json) {
      process.stdout.write(renderJsonReport(result));
    } else {
      const color = colorEnabled({
        noColorFlag: args.noColor,
        isTTY: process.stdout.isTTY,
      });
      process.stdout.write(renderTextReport(result, color));
    }
    return result.exitCode;
  } catch (error) {
    const message = error instanceof AuditError || error instanceof Error ? error.message : String(error);
    if (args.json) {
      process.stdout.write(`${JSON.stringify({ error: message, exitCode: 3 }, null, 2)}\n`);
    } else {
      process.stderr.write(`skill-audit: ${message}\n`);
    }
    return 3;
  }
}

const isDirectRun = (() => {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  return entry.endsWith("cli.js") || entry.endsWith("cli.ts") || entry.endsWith("skill-audit");
})();

if (isDirectRun) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`skill-audit: ${message}\n`);
      process.exitCode = 3;
    },
  );
}
