#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { runScan } from "./scan.js";
import { runEnv, generateExample } from "./env.js";
import { runAicheck } from "./aicheck.js";
import { colors as C, severityTag, type Finding, type Severity } from "./util.js";

const VERSION = "0.1.0";
const BANNER = `
 __     _____ ____  _____ ____ _   _   _    ____  ____
 \\ \\   / /_ _| __ )| ____/ ___| | | | / \\  |  _ \\|  _ \\
  \\ \\ / / | ||  _ \\|  _|| |  _| | | |/ _ \\ | |_) | | | |
   \\ V /  | || |_) | |__| |_| | |_| / ___ \\|  _ <| |_| |
    \\_/  |___|____/|_____\\____|\\___/_/   \\_\\_| \\_\\____/
`;

interface Args {
  command: string;
  dir: string;
  json: boolean;
  quiet: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = { command: "all", dir: process.cwd(), json: false, quiet: false };
  const positional: string[] = [];
  for (const a of argv) {
    if (a === "--json") args.json = true;
    else if (a === "--quiet" || a === "-q") args.quiet = true;
    else if (a === "--help" || a === "-h") args.command = "help";
    else if (a === "--version" || a === "-v") args.command = "version";
    else positional.push(a);
  }
  if (args.command === "all" && positional.length) {
    const first = positional[0];
    if (first === "env" && positional[1] === "example") {
      // `vibeguard env example [dir]` — generate .env.example
      args.command = "example";
      if (positional[2]) args.dir = path.resolve(positional[2]);
    } else if (["scan", "env", "aicheck", "all"].includes(first)) {
      args.command = first;
      if (positional[1]) args.dir = path.resolve(positional[1]);
    } else if (first === "example") {
      args.command = "example";
      if (positional[1]) args.dir = path.resolve(positional[1]);
    } else {
      // treat as directory
      args.dir = path.resolve(first);
    }
  }
  return args;
}

const HELP = `
${C.bold("vibeguard")} ${C.gray("v" + VERSION)} — your AI wrote the code. vibeguard checks it.

${C.bold("Usage")}
  vibeguard [command] [directory] [options]

${C.bold("Commands")}
  scan          ship-guard: secrets, dangerous defaults, config leaks     (default: runs everything)
  env           .env hygiene: missing vars vs .env.example, gitignore gaps
  env example   generate .env.example from .env with secrets redacted
  aicheck       AI-code smells: hallucinated imports, empty catches, copy-paste blocks

${C.bold("Options")}
  --json        machine-readable output (exit code still reflects findings)
  --quiet       findings only, no banner/summary
  -h, --help    show help
  -v, --version show version

${C.bold("Examples")}
  npx vibeguard                 # full pre-ship check on current directory
  npx vibeguard scan ./my-app   # ship-guard a specific project
  npx vibeguard env example     # regenerate .env.example from .env
  vibeguard aicheck --json      # CI-friendly JSON output
`;

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function score(findings: Finding[]): { max: Severity | null; emoji: string; verdict: string } {
  const has = (s: Severity) => findings.some((f) => f.severity === s);
  if (has("critical")) return { max: "critical", emoji: "🚨", verdict: "DO NOT SHIP — fix the criticals first" };
  if (has("high")) return { max: "high", emoji: "🔥", verdict: "Not ready — high-severity issues found" };
  if (has("medium")) return { max: "medium", emoji: "⚠️ ", verdict: "Shippable, but tighten these up" };
  if (findings.length) return { max: "low", emoji: "✅", verdict: "Mostly clean — only minor noise" };
  return { max: null, emoji: "🛡️ ", verdict: "Clean. Ship it, vibe coder." };
}

function printFindings(findings: Finding[], quiet: boolean): void {
  if (!quiet) {
    console.log(C.cyan(BANNER));
  }
  if (findings.length === 0) {
    console.log(C.green("\n  ✔ No issues found. Ship it, vibe coder. 🛡️\n"));
    return;
  }
  const sorted = [...findings].sort(
    (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.file.localeCompare(b.file)
  );
  console.log("");
  let lastSeverity: string | null = null;
  for (const f of sorted) {
    if (f.severity !== lastSeverity) {
      console.log(C.bold(`\n  ${severityTag(f.severity)}`));
      lastSeverity = f.severity;
    }
    const loc = `${f.file}${f.line ? ":" + f.line : ""}`;
    console.log(`  ${loc}`);
    console.log(`    ${C.gray("[" + f.rule + "]")} ${f.message}`);
    if (f.snippet) console.log(`    ${C.gray("└─ " + f.snippet)}`);
  }
}

function summary(findings: Finding[]): void {
  const counts = ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length] as const).filter(([, n]) => n > 0);
  const s = score(findings);
  console.log("\n  " + C.gray("─".repeat(58)));
  console.log(
    "  " +
      counts.map(([sev, n]) => `${severityTag(sev).trim()} ${C.bold(String(n))}`).join(C.gray("  ·  ")) +
      `   ${C.gray("total")} ${C.bold(String(findings.length))}`
  );
  console.log(`  ${s.emoji} ${C.bold(s.verdict)}`);
  if (s.max === "critical" || s.max === "high") {
    console.log(C.gray("  run `vibeguard scan` after fixing, then push with confidence"));
  }
  console.log("");
}

function toExitCode(findings: Finding[]): number {
  if (findings.some((f) => f.severity === "critical")) return 2;
  if (findings.some((f) => f.severity === "high")) return 1;
  return 0;
}

function main(): void {
  const args = parseArgs(process.argv.slice(2));

  if (args.command === "help") {
    console.log(HELP);
    process.exit(0);
  }
  if (args.command === "version") {
    console.log(VERSION);
    process.exit(0);
  }

  if (args.command === "example") {
    console.log(generateExample(args.dir));
    process.exit(0);
  }

  if (!fs.existsSync(args.dir) || !fs.statSync(args.dir).isDirectory()) {
    console.error(C.red(`vibeguard: "${args.dir}" is not a directory — pass a project path, e.g. vibeguard scan ./my-app`));
    process.exit(3);
  }

  let findings: Finding[] = [];
  try {
    if (args.command === "scan") findings = runScan(args.dir);
    else if (args.command === "env") findings = runEnv(args.dir);
    else if (args.command === "aicheck") findings = runAicheck(args.dir);
    else {
      findings = [...runScan(args.dir), ...runEnv(args.dir), ...runAicheck(args.dir)];
    }
  } catch (err) {
    console.error(C.red("vibeguard: failed to scan — " + (err as Error).message));
    process.exit(3);
  }

  if (args.json) {
    const s = score(findings);
    console.log(
      JSON.stringify(
        {
          tool: "vibeguard",
          version: VERSION,
          dir: args.dir,
          verdict: s.verdict,
          exitCode: toExitCode(findings),
          counts: Object.fromEntries(ORDER.map((sev) => [sev, findings.filter((f) => f.severity === sev).length])),
          findings,
        },
        null,
        2
      )
    );
  } else {
    printFindings(findings, args.quiet);
    summary(findings);
  }

  process.exit(toExitCode(findings));
}

main();
