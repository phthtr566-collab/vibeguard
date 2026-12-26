import fs from "node:fs";
import path from "node:path";
import { builtinModules } from "node:module";
import type { Finding } from "./util.js";
import { readLines, walk } from "./util.js";

const CODE_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte)$/;

const BUILTINS = new Set([...builtinModules, ...builtinModules.map((m) => m.split("/")[0])]);

// Common packages that ship as dependencies of frameworks but are often
// hallucinated as direct imports; still flagged if not in package.json.
const CONSOLE_THRESHOLD = 5;
const DUP_BLOCK = 6;

interface PkgDeps {
  deps: Set<string>;
  hasPkg: boolean;
  scopedOwn?: string;
}

function readDeps(root: string): PkgDeps {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
    const deps = new Set<string>([
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
      ...Object.keys(pkg.optionalDependencies ?? {}),
    ]);
    return { deps, hasPkg: true, scopedOwn: pkg.name };
  } catch {
    return { deps: new Set(), hasPkg: false };
  }
}

function moduleRoot(spec: string): string {
  if (spec.startsWith("@")) {
    const parts = spec.split("/");
    return parts.length >= 2 ? parts.slice(0, 2).join("/") : spec;
  }
  return spec.split("/")[0];
}

export function runAicheck(root: string): Finding[] {
  const findings: Finding[] = [];
  const { deps, hasPkg } = readDeps(root);
  const files = walk(root).filter((f) => CODE_EXT.test(f));

  for (const file of files) {
    const rel = path.relative(root, file);
    const lines = readLines(file);

    let consoleCount = 0;
    let inBlockComment = false;

    // duplicate consecutive-line block detection (exact copies)
    const seen = new Map<string, number>();
    for (let i = 0; i + DUP_BLOCK <= lines.length; i++) {
      const block = lines.slice(i, i + DUP_BLOCK).join("\n").trim();
      if (!block || block.split("\n").every((l) => !l.trim())) continue;
      const prev = seen.get(block);
      if (prev !== undefined && prev + DUP_BLOCK <= i) {
        findings.push({
          command: "aicheck",
          rule: "copy-pasted-block",
          severity: "low",
          file: rel,
          line: i + 1,
          message: `${DUP_BLOCK}+ identical lines already appear at line ${prev + 1} — classic AI copy-paste; extract and reuse`,
        });
        seen.set(block, i); // reset so we don't spam per sliding window
      } else if (prev === undefined) {
        seen.set(block, i);
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const line = raw.trim();

      // track block comments to reduce false positives
      if (inBlockComment) {
        if (line.includes("*/")) inBlockComment = false;
        continue;
      }
      if (line.startsWith("/*")) {
        inBlockComment = !line.includes("*/");
        continue;
      }
      if (!line || line.startsWith("//")) {
        // still allow TODO detection on comment lines
        if (/^\s*(\/\/|#|\/\*)?\s*(TODO|FIXME|HACK|XXX)\b/.test(raw) || /come back later|temporary fix|for now(,| we)/i.test(line)) {
          findings.push({
            command: "aicheck",
            rule: "todo-comment",
            severity: "info",
            file: rel,
            line: i + 1,
            message: `unfinished-work marker: ${line.slice(0, 90)}`,
          });
        }
        continue;
      }

      // console.log spam (count every occurrence on the line)
      consoleCount += line.match(/\bconsole\.(?:log|debug|info)\s*\(/g)?.length ?? 0;

      // empty / swallow catch blocks (single-line and multiline)
      const opensMultiline = /catch\s*(?:\([^)]*\))?\s*\{\s*$/.test(line);
      if (opensMultiline) {
        // peek at the first non-empty line(s) inside the block
        let j = i + 1;
        while (j < lines.length && !lines[j].trim()) j++;
        const first = (lines[j] ?? "").trim();
        if (first.startsWith("}")) {
          findings.push({
            command: "aicheck",
            rule: "empty-catch",
            severity: "medium",
            file: rel,
            line: i + 1,
            message: "empty catch block — errors vanish silently; log it or rethrow",
            snippet: line.slice(0, 110),
          });
        } else if (/^return\s+(null|undefined|false|\[\]|\{\})\b/.test(first)) {
          findings.push({
            command: "aicheck",
            rule: "swallowed-error",
            severity: "low",
            file: rel,
            line: i + 1,
            message: "catch swallows the error and returns a fake value — bugs hide downstream",
            snippet: line.slice(0, 110),
          });
        }
      }
      const emptyCatch = line.match(/catch\s*(?:\([^)]*\))?\s*\{\s*\}/);
      if (emptyCatch) {
        findings.push({
          command: "aicheck",
          rule: "empty-catch",
          severity: "medium",
          file: rel,
          line: i + 1,
          message: "empty catch block — errors vanish silently; log it or rethrow",
          snippet: line.slice(0, 110),
        });
      } else if (/catch\s*(?:\([^)]*\))?\s*\{\s*(return\s+(null|undefined|false|\[\]|\{\})|\/\/\s*ignore|\/\*\s*ignore\s*\*\/)\s*\}/.test(line)) {
        findings.push({
          command: "aicheck",
          rule: "swallowed-error",
          severity: "low",
          file: rel,
          line: i + 1,
          message: "catch swallows the error and returns a fake value — bugs hide downstream",
          snippet: line.slice(0, 110),
        });
      }

      // hallucinated imports
      if (hasPkg) {
        const imp = line.match(/(?:^|\bimport\s+[\s\S]*?from\s+|\bimport\s+|\brequire\s*\(\s*|import\s*\(\s*)["']([^"']+)["']/);
        const mod = imp?.[1];
        if (mod && !mod.startsWith(".") && !mod.startsWith("/") && !mod.startsWith("node:") && !mod.startsWith("~") && !mod.startsWith("#")) {
          const base = moduleRoot(mod);
          if (!BUILTINS.has(base) && !deps.has(base) && !deps.has(mod)) {
            findings.push({
              command: "aicheck",
              rule: "hallucinated-import",
              severity: "high",
              file: rel,
              line: i + 1,
              message: `"${base}" is imported but not in package.json — either a hallucinated package or an undeclared dependency (supply-chain risk: npm may resolve a typosquatted name)`,
              snippet: line.slice(0, 110),
            });
          }
        }
      }
    }

    if (consoleCount > CONSOLE_THRESHOLD) {
      findings.push({
        command: "aicheck",
        rule: "console-spam",
        severity: "low",
        file: rel,
        message: `${consoleCount} console.log/debug calls in one file — AI scaffolding leftovers; use a logger and strip debug output before ship`,
      });
    }
  }

  return findings;
}
