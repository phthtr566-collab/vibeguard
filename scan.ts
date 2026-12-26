import fs from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "./util.js";
import { readLines, walk, looksLikeSecret, parseEnv } from "./util.js";

// --- secret patterns -------------------------------------------------------
const SECRET_PATTERNS: Array<{ rule: string; re: RegExp; msg: string }> = [
  { rule: "aws-key", re: /AKIA[0-9A-Z]{16}/, msg: "AWS access key ID" },
  { rule: "aws-secret", re: /aws.{0,20}['"][A-Za-z0-9/+=]{40}['"]/i, msg: "possible AWS secret key" },
  { rule: "github-token", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, msg: "GitHub token" },
  { rule: "openai-key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/, msg: "OpenAI-style API key" },
  { rule: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, msg: "Anthropic API key" },
  { rule: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/, msg: "Slack token" },
  { rule: "google-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/, msg: "Google API key" },
  { rule: "stripe-key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b/, msg: "Stripe secret key" },
  { rule: "twilio-key", re: /\bAC[a-f0-9]{32}\b/, msg: "Twilio account SID" },
  { rule: "private-key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, msg: "embedded private key" },
  { rule: "jwt-secret", re: /(jwt[_-]?secret|secret[_-]?jwt)\s*[:=]\s*['"][^'"]{8,}['"]/i, msg: "hardcoded JWT secret" },
  { rule: "db-url", re: /(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|amqp):\/\/[^\s'"]*:[^\s'"]*@/, msg: "database URL with embedded credentials" },
];

// --- dangerous default patterns -------------------------------------------
interface LineRule {
  rule: string;
  severity: Severity;
  msg: string;
  test: (line: string, file: string) => boolean;
}

const CODE_EXT = /\.(js|jsx|ts|tsx|mjs|cjs)$/;
const SENSITIVE_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|py|rb|go|php|json|yml|yaml|vue|svelte|html)$/;

const LINE_RULES: LineRule[] = [
  {
    rule: "cors-wildcard",
    severity: "high",
    msg: 'CORS `origin: "*"` (or `origin: true`) — any website can read your API responses from a victim\'s browser',
    test: (l, f) => CODE_EXT.test(f) && /origin\s*:\s*("|'|`)\*(?!\*)|origin\s*:\s*(true|["'`]\*["'`])\s*[,}]/i.test(l),
  },
  {
    rule: "debug-true",
    severity: "medium",
    msg: "`debug: true` — debug mode leaking stack traces / internals in shipped code",
    test: (l, f) => /\bdebug\s*:\s*true\b/.test(l) && !/\.test\.|\.spec\.|(^|\/)tests?\//.test(f),
  },
  {
    rule: "eval",
    severity: "high",
    msg: "eval() usage — any input reaching here is instant RCE",
    test: (l, f) => CODE_EXT.test(f) && /(?<![.\w])eval\s*\(/.test(l),
  },
  {
    rule: "exec-injection",
    severity: "high",
    msg: "child_process exec with template-literal interpolation — command injection",
    test: (l) => /exec(?:Sync)?\s*\(\s*`[^`]*\$\{/.test(l),
  },
  {
    rule: "sql-injection",
    severity: "high",
    msg: "SQL query built with string interpolation — SQL injection",
    test: (l) => /(query|execute)\s*\(\s*(`[^`]*\$\{|f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)\s)/i.test(l),
  },
  {
    rule: "dangerously-set-html",
    severity: "medium",
    msg: "dangerouslySetInnerHTML — XSS sink, sanitize anything user-controlled",
    test: (l) => /dangerouslySetInnerHTML/.test(l),
  },
  {
    rule: "disable-ssl",
    severity: "medium",
    msg: "TLS verification disabled — MITM exposure",
    test: (l) => /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0/.test(l),
  },
  {
    rule: "hardcoded-password",
    severity: "high",
    msg: "hardcoded password/secret in source (not read from env)",
    test: (l, f) =>
      !f.includes(".env") &&
      /(password|passwd|api_secret|secret_key|client_secret)\s*[:=]\s*["'][^"']{8,}["']|["'](password|secret)["']\s*:\s*["'][^"']{8,}["']/i.test(l) &&
      !/process\.env|os\.environ|import\.meta\.env/i.test(l) &&
      !/placeholder|example|dummy|changeme|xxxx|\$\{/i.test(l),
  },
];

export function runScan(root: string): Finding[] {
  const findings: Finding[] = [];
  const files = walk(root);

  // 1) .env files present / committed
  const gitignore = readGitignore(root);
  for (const file of files) {
    const relPath = path.relative(root, file);
    const base = path.basename(file);
    // .env.example/.sample/.template are MEANT to be committed — never flag
    if (base === ".env.example" || base === ".env.sample" || base === ".env.template") continue;
    if (base.startsWith(".env")) {
      const ignored = gitignore.some((pat) => matchIgnore(pat, relPath) || matchIgnore(pat, path.basename(file)));
      const hasRealValues = parseEnv(safeRead(file)).some(([k, v]) => looksLikeSecret(k, v));
      findings.push({
        command: "scan",
        rule: "env-committed",
        severity: ignored ? "info" : hasRealValues ? "critical" : "medium",
        file: relPath,
        message: ignored
          ? ".env file present (gitignored — ok; verify it was never committed historically)"
          : `.env file NOT in .gitignore${hasRealValues ? " and contains secret-looking values" : ""} — 'git add .' will commit it`,
      });
    }
  }

  // 2) line-based scans
  for (const file of files) {
    const relPath = path.relative(root, file);
    if (!SENSITIVE_EXT.test(file)) continue;
    const lines = readLines(file);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim() || line.trim().startsWith("//") || line.trim().startsWith("#")) continue;

      for (const sp of SECRET_PATTERNS) {
        if (!sp.re.test(line)) continue;
        if (/process\.env|os\.environ|import\.meta\.env|your[_-]?api[_-]?key|<[^>]+>/.test(line)) continue;
        add(sp.rule, "critical", sp.msg, relPath, i, line);
      }

      for (const lr of LINE_RULES) {
        try {
          if (lr.test(line, relPath)) add(lr.rule, lr.severity, lr.msg, relPath, i, line);
        } catch {
          /* regex edge, ignore */
        }
      }
    }
  }

  // 3) .gitignore hygiene
  if (!fs.existsSync(path.join(root, ".gitignore"))) {
    findings.push({
      command: "scan",
      rule: "no-gitignore",
      severity: "medium",
      file: ".gitignore",
      message: "No .gitignore at project root — secrets and node_modules can be committed",
    });
  } else if (!gitignore.some((p) => p.includes(".env"))) {
    findings.push({
      command: "scan",
      rule: "gitignore-no-env",
      severity: "medium",
      file: ".gitignore",
      message: ".gitignore exists but does not cover .env files",
    });
  }

  return findings;

  function add(rule: string, severity: Severity, msg: string, file: string, idx: number, line: string) {
    findings.push({
      command: "scan",
      rule,
      severity,
      file,
      line: idx + 1,
      message: msg,
      snippet: line.trim().length > 110 ? line.trim().slice(0, 107) + "..." : line.trim(),
    });
  }
}

function safeRead(f: string): string {
  try {
    return fs.readFileSync(f, "utf8");
  } catch {
    return "";
  }
}

function readGitignore(root: string): string[] {
  return safeRead(path.join(root, ".gitignore"))
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
}

/** Small .gitignore-style matcher (enough for typical patterns). */
function matchIgnore(pattern: string, relPath: string): boolean {
  const pat = pattern.replace(/\/+$/, "");
  if (pat === relPath) return true;
  if (!pat.includes("/")) return relPath.split("/").pop() === pat;
  const rx = new RegExp(
    "^" +
      pat
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*\*/g, "::GLOBSTAR::")
        .replace(/\*/g, "[^/]*")
        .replace(/::GLOBSTAR::/g, ".*") +
      "(/.*)?$"
  );
  return rx.test(relPath);
}
