import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  command: string; // scan | env | aicheck
  rule: string;
  severity: Severity;
  file: string; // relative path
  line?: number;
  message: string;
  snippet?: string;
}

const C = {
  red: (s: string) => `\x1b[31m${s}\x1b[0m`,
  yellow: (s: string) => `\x1b[33m${s}\x1b[0m`,
  green: (s: string) => `\x1b[32m${s}\x1b[0m`,
  cyan: (s: string) => `\x1b[36m${s}\x1b[0m`,
  gray: (s: string) => `\x1b[90m${s}\x1b[0m`,
  bold: (s: string) => `\x1b[1m${s}\x1b[0m`,
};

export const colors = C;

export function severityTag(s: Severity): string {
  switch (s) {
    case "critical":
      return C.red("CRITICAL");
    case "high":
      return C.red("HIGH    ");
    case "medium":
      return C.yellow("MEDIUM  ");
    case "low":
      return C.yellow("LOW     ");
    default:
      return C.gray("INFO    ");
  }
}

/** Directories we never descend into. */
const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", "coverage",
  ".next", ".nuxt", ".cache", "vendor", "__pycache__", ".venv", "venv",
]);

const TEXT_EXT = new Set([
  ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
  ".py", ".rb", ".go", ".rs", ".php", ".java", ".json", ".yml", ".yaml",
  ".html", ".css", ".sh", ".env", ".md", ".txt", ".toml", ".ini",
]);

export interface WalkOptions {
  /** extra filenames to include even without a TEXT_EXT match */
  includeNames?: Set<string>;
  maxFileBytes?: number;
}

export function walk(dir: string, opts: WalkOptions = {}): string[] {
  const max = opts.maxFileBytes ?? 1_500_000;
  const out: string[] = [];
  const queue = [dir];
  while (queue.length) {
    const cur = queue.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) queue.push(full);
        continue;
      }
      if (!e.isFile()) continue;
      const ext = path.extname(e.name).toLowerCase();
      const wanted =
        TEXT_EXT.has(ext) ||
        e.name.startsWith(".env") ||
        (opts.includeNames?.has(e.name) ?? false);
      if (!wanted) continue;
      try {
        if (fs.statSync(full).size > max) continue;
      } catch {
        continue;
      }
      out.push(full);
    }
  }
  return out;
}

export function readLines(file: string): string[] {
  try {
    return fs.readFileSync(file, "utf8").split(/\r?\n/);
  } catch {
    return [];
  }
}

/** Parse .env content into ordered [key, value] pairs (no dedupe, preserves order). */
export function parseEnv(content: string): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let val = m[2];
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    pairs.push([m[1], val]);
  }
  return pairs;
}

export function looksLikeSecret(key: string, value: string): boolean {
  if (!value || value.length < 8) return false;
  if (/^(true|false|yes|no|1|0|dev|development|test|production|local)$/i.test(value)) return false;
  if (/placeholder|changeme|change_me|your[_-]?key|xxx|example|dummy|sample|test[_-]?key/i.test(value)) return false;
  const keyRe = /(secret|token|key|password|passwd|pwd|credential|auth|private|api)/i;
  const highEntropy = value.length >= 20 && /(?=.*[a-z])(?=.*[A-Z0-9_-])/.test(value);
  return keyRe.test(key) || highEntropy;
}
