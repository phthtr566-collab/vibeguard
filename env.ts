import fs from "node:fs";
import path from "node:path";
import type { Finding } from "./util.js";
import { readLines, walk, looksLikeSecret, parseEnv } from "./util.js";

const SECRET_KEY_RE = /(secret|token|key|password|passwd|pwd|credential|private|api)/i;

/**
 * vibeguard env — .env hygiene:
 *  - compares .env against .env.example (missing / extra vars, both directions)
 *  - flags secret-looking values in files that risk being committed
 *  - `vibeguard env example` regenerates .env.example from .env (values stripped)
 */
export function runEnv(root: string): Finding[] {
  const findings: Finding[] = [];

  const envFiles = walk(root).filter((f) => path.basename(f).startsWith(".env"));
  const envPath = path.join(root, ".env");
  const examplePath = path.join(root, ".env.example");

  // collect example vars (also accept .env.sample / .env.template)
  const altExample = [".env.example", ".env.sample", ".env.template"]
    .map((n) => path.join(root, n))
    .find((p) => fs.existsSync(p));

  if (fs.existsSync(envPath)) {
    const envVars = parseEnv(fs.readFileSync(envPath, "utf8"));
    const envKeys = new Set(envVars.map(([k]) => k));

    if (altExample) {
      const exampleVars = parseEnv(fs.readFileSync(altExample, "utf8"));
      const exampleKeys = new Set(exampleVars.map(([k]) => k));

      for (const k of envKeys) {
        if (!exampleKeys.has(k)) {
          findings.push({
            command: "env",
            rule: "env-missing-in-example",
            severity: SECRET_KEY_RE.test(k) ? "medium" : "low",
            file: path.relative(root, altExample),
            message: `"${k}" exists in .env but is missing from ${path.basename(altExample)} — fresh clone / teammate setup will break`,
          });
        }
      }
      for (const k of exampleKeys) {
        if (!envKeys.has(k)) {
          findings.push({
            command: "env",
            rule: "env-missing-local",
            severity: "medium",
            file: ".env",
            message: `"${k}" is declared in ${path.basename(altExample)} but missing from your .env — app may crash at runtime`,
          });
        }
      }
      // empty required values
      for (const [k, v] of envVars) {
        if (!v && exampleKeys.has(k)) {
          findings.push({
            command: "env",
            rule: "env-empty-value",
            severity: "medium",
            file: ".env",
            message: `"${k}" is empty in .env but declared in ${path.basename(altExample)}`,
          });
        }
      }
    } else {
      findings.push({
        command: "env",
        rule: "no-env-example",
        severity: "low",
        file: ".env.example",
        message: "No .env.example found — teammates and CI can't know which vars the app needs. Run: vibeguard env example",
      });
    }

    // secret-looking values that shouldn't leak
    for (const [k, v] of envVars) {
      if (looksLikeSecret(k, v)) {
        findings.push({
          command: "env",
          rule: "env-secret-value",
          severity: "info",
          file: ".env",
          message: `"${k}" holds a secret-looking value — make sure .env is gitignored and never paste this file into chats/AI prompts`,
        });
        break; // one representative finding, don't list every secret
      }
    }
  }

  // .env.* variants (except example/sample/template) that are not gitignored
  const gitignore = readGitignore(root);
  for (const f of envFiles) {
    const rel = path.relative(root, f);
    const base = path.basename(f);
    if (base === ".env.example" || base === ".env.sample" || base === ".env.template") continue;
    const ignored = gitignore.some((pat) => pat.includes(".env") && matchIgnore(pat, rel));
    if (!ignored) {
      findings.push({
        command: "env",
        rule: "env-not-ignored",
        severity: "high",
        file: rel,
        message: `"${base}" is not covered by .gitignore — one 'git add .' away from leaking credentials`,
      });
    }
  }

  return findings;

  function readGitignore(rootDir: string): string[] {
    try {
      return fs
        .readFileSync(path.join(rootDir, ".gitignore"), "utf8")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#"));
    } catch {
      return [];
    }
  }

  function matchIgnore(pattern: string, relPath: string): boolean {
    const pat = pattern.replace(/\/+$/, "");
    if (pat === relPath) return true;
    if (!pat.includes("/")) return relPath.split("/").pop() === pat;
    const rx = new RegExp(
      "^" +
        pat
          .replace(/[.+^${}()|[\]\\]/g, "\\$&")
          .replace(/\*\*/g, "::G::")
          .replace(/\*/g, "[^/]*")
          .replace(/::G::/g, ".*") +
        "(/.*)?$"
    );
    return rx.test(relPath);
  }
}

/** `vibeguard env example` — generate .env.example from .env with values redacted. */
export function generateExample(root: string): string {
  const envPath = path.join(root, ".env");
  if (!fs.existsSync(envPath)) {
    return "No .env found in this directory — nothing to generate from.";
  }
  const lines = readLines(envPath);
  const out: string[] = [
    "# Generated by vibeguard — values redacted. Fill in per-environment.",
    "# Never put real secrets in this file; it is meant to be committed.",
    "",
  ];
  let changed = 0;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (m) {
      const isSecret = SECRET_KEY_RE.test(m[1]) || looksLikeSecret(m[1], m[2]);
      out.push(`${m[1]}=${isSecret ? '"REPLACE_ME"' : m[2] || '"REPLACE_ME"'}`);
      changed++;
    }
  }
  const examplePath = path.join(root, ".env.example");
  if (changed === 0) {
    return "No variables found in .env — .env.example not written.";
  }
  fs.writeFileSync(examplePath, out.join("\n") + "\n");
  return `Wrote ${examplePath} with ${changed} variable${changed === 1 ? "" : "s"} (secret values redacted as REPLACE_ME).`;
}
