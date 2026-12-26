# 📖 vibeguard — The Manual

> **Your AI wrote the code. vibeguard checks it.**

vibeguard is a zero-dependency CLI that guards vibecoded apps before you ship. This manual covers everything: every command, every rule, every exit code, and how to interpret results.

---

## Table of Contents

1. [Installation](#1-installation)
2. [Quick Start](#2-quick-start)
3. [Command: `scan` (ship-guard)](#3-command-scan-ship-guard)
4. [Command: `env` (config manager)](#4-command-env-config-manager)
5. [Command: `aicheck` (AI-code smells)](#5-command-aicheck-ai-code-smells)
6. [Options & Flags](#6-options--flags)
7. [Exit Codes (CI integration)](#7-exit-codes-ci-integration)
8. [Understanding Severity](#8-understanding-severity)
9. [How to Fix What It Finds](#9-how-to-fix-what-it-finds)
10. [Recipes](#10-recipes)
11. [What vibeguard Does NOT Do](#11-what-vibeguard-does-not-do)
12. [FAQ](#12-faq)

---

## 1. Installation

**Zero install, zero dependencies. Run it directly:**

```bash
npx vibeguardjs
```

**Or install globally:**

```bash
npm install -g vibeguard
vibeguard
```

**Requirements:** Node.js ≥ 18. That's it — no dependencies, nothing to audit.

---

## 2. Quick Start

```bash
cd my-vibecoded-app
npx vibeguardjs
```

vibeguard runs **all three scans** on the current directory and prints findings grouped by severity, ending with a verdict:

```
🛡️  Clean. Ship it, vibe coder.
⚠️  Shippable, but tighten these up
🔥  Not ready — high-severity issues found
🚨  DO NOT SHIP — fix the criticals first
```

Run a single command on a specific project:

```bash
npx vibeguardjs scan ./my-app
npx vibeguardjs env ./my-app
npx vibeguardjs aicheck ./my-app
```

---

## 3. Command: `scan` (ship-guard)

The pre-deploy checklist. Catches the stuff that turns a fun weekend build into a 2 AM incident.

### 3.1 Secret detection

Scans every source file for hardcoded credentials:

| Rule | What it detects |
|---|---|
| `aws-key` / `aws-secret` | AWS access key IDs (`AKIA...`) and secret keys |
| `github-token` | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) |
| `openai-key` / `anthropic-key` | `sk-proj-...` and `sk-ant-...` API keys |
| `slack-token` | Slack tokens (`xoxb-`, `xoxp-`, ...) |
| `google-key` | Google API keys (`AIza...`) |
| `stripe-key` | Stripe secret keys (`sk_live_...`) |
| `private-key` | Embedded PEM private keys |
| `jwt-secret` | Hardcoded JWT signing secrets |
| `db-url` | Database URLs with embedded passwords (`postgres://user:pass@...`) |
| `hardcoded-password` | Passwords/secrets in source, not read from env |

### 3.2 Dangerous defaults

| Rule | Severity | Why it matters |
|---|---|---|
| `cors-wildcard` | HIGH | `origin: "*"` or `origin: true` lets any website read your API from a victim's browser |
| `eval` | HIGH | Any input reaching `eval()` is instant RCE |
| `exec-injection` | HIGH | `` exec(`cmd ${userInput}`) `` — command injection |
| `sql-injection` | HIGH | SQL built by string concatenation/interpolation |
| `debug-true` | MEDIUM | Debug mode leaks stack traces and internals |
| `dangerouslySetInnerHTML` | MEDIUM | XSS sink in React |
| `disable-ssl` | MEDIUM | TLS verification turned off — MITM exposure |

### 3.3 Repo hygiene

| Rule | Severity |
|---|---|
| `.env` present and **not** gitignored with secret-looking values | CRITICAL |
| `.env` present, not gitignored, no secrets yet | MEDIUM |
| No `.gitignore` / `.gitignore` doesn't cover `.env` | MEDIUM |

> **Note:** `.env.example` / `.env.sample` / `.env.template` are never flagged — they're *meant* to be committed.

---

## 4. Command: `env` (config manager)

Keeps your environment configuration consistent and leak-free.

### What it checks

1. **`env-missing-in-example`** — a var exists in `.env` but not in `.env.example` → fresh clones / teammates / CI will crash. Secret vars are flagged MEDIUM, the rest LOW.
2. **`env-missing-local`** — declared in `.env.example` but missing from your `.env` → runtime crash waiting to happen (MEDIUM).
3. **`env-empty-value`** — declared in both but empty in `.env` (MEDIUM).
4. **`env-not-ignored`** — any `.env*` file (except the example ones) not covered by `.gitignore` (HIGH).
5. **`no-env-example`** — no `.env.example` exists at all (LOW).
6. **`env-secret-value`** — one INFO reminder that your `.env` holds real secrets: never paste it into chats or AI prompts.

### Generate `.env.example`

```bash
vibeguard env example            # current directory
vibeguard env example ./my-app   # specific project
```

- Creates `.env.example` from your `.env`
- Secret-looking values are redacted as `"REPLACE_ME"`
- Non-secret values (like `PORT=3000`) are copied as-is
- Safe to commit

---

## 5. Command: `aicheck` (AI-code smells)

Catches the fingerprints AI-generated code leaves behind.

| Rule | Severity | What it means |
|---|---|---|
| `hallucinated-import` | HIGH | Imported package isn't in `package.json`. Either the AI invented it (and `npm install` will fail — or worse, resolve a **typosquatted** package) or it's an undeclared dependency. Built-ins and `node:`/relative/scoped-self imports are excluded. |
| `empty-catch` | MEDIUM | `catch {}` — errors vanish silently |
| `swallowed-error` | LOW | `catch (e) { return null; }` — bugs hide downstream |
| `copy-pasted-block` | LOW | 6+ identical consecutive lines appearing twice — classic AI duplication; extract and reuse |
| `console-spam` | LOW | More than 5 `console.log/debug/info` calls in one file — scaffolding leftovers |
| `todo-comment` | INFO | `TODO` / `FIXME` / `HACK` / "come back later" / "for now" markers |

Works on `.js .jsx .ts .tsx .mjs .cjs .vue .svelte`.

---

## 6. Options & Flags

```
vibeguard [command] [directory] [options]
```

| Flag | Effect |
|---|---|
| `--json` | Machine-readable JSON (tool, version, verdict, counts, findings). Exit code unchanged. |
| `--quiet`, `-q` | Findings only — no banner, no summary. |
| `-h`, `--help` | Help. |
| `-v`, `--version` | Version. |

If the first argument isn't a command, it's treated as a directory: `vibeguard ./my-app` runs everything on `my-app`.

---

## 7. Exit Codes (CI integration)

| Code | Meaning |
|---|---|
| `0` | Clean, or only low/info findings |
| `1` | High-severity findings |
| `2` | Critical findings — do not ship |
| `3` | vibeguard itself failed (bad path, scan error) |

### GitHub Actions

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with: { node-version: 22 }
  - run: npx vibeguardjs --json
```

### Pre-push hook (optional discipline)

```bash
echo 'npx vibeguardjs --quiet' > .git/hooks/pre-push && chmod +x .git/hooks/pre-push
```

---

## 8. Understanding Severity

- **CRITICAL** — a secret or credential is one `git add .` away from being public, or already sitting in source. Fix before *anything* else.
- **HIGH** — exploitable class (injection, CORS, hallucinated deps) or a leak vector. Fix before shipping.
- **MEDIUM** — real risk or broken developer experience; fix soon.
- **LOW / INFO** — hygiene and smell; fix when convenient.

**Golden rule for leaked secrets:** deleting the file is not enough. If a secret touched git history, or was pasted into any chat/AI tool, **rotate it**. Assume it's compromised.

---

## 9. How to Fix What It Finds

| Finding | Fix |
|---|---|
| Secret in source | Move to `.env`, load with `process.env`, **rotate the key**, purge from git history (`git filter-repo` / BFG) |
| `.env` not gitignored | Add `.env` and `.env.*` to `.gitignore` (keep `!.env.example`) |
| CORS wildcard | Set `origin` to an explicit allowlist; only add `credentials: true` if you truly need cookies cross-origin |
| `eval` / `exec` interpolation | Use `child_process.execFile` with an args array; never interpolate input into commands |
| SQL interpolation | Use parameterized queries / prepared statements |
| `debug: true` | Gate it: `debug: process.env.NODE_ENV === "development"` |
| Hallucinated import | Check if the package exists on npm. If the AI invented it, find the real package. If real but undeclared, `npm install <pkg>` |
| Empty catch | Log the error at minimum: `catch (e) { logger.error(e); throw e; }` |
| Missing `.env.example` | Run `vibeguard env example` |
| Copy-pasted block | Extract into one function, import it everywhere |

---

## 10. Recipes

**Before every push:**
```bash
npx vibeguardjs
```

**Onboarding a teammate (check their setup):**
```bash
npx vibeguardjs env
```

**AI wrote a big feature — smell check only:**
```bash
npx vibeguardjs aicheck src/
```

**Wire into CI and read results programmatically:**
```bash
npx vibeguardjs --json | jq '.counts'
```

**Generate the env template right after first setup:**
```bash
npx vibeguardjs env example
```

---

## 11. What vibeguard Does NOT Do

- **No network calls.** Ever. All scanning is local and read-only.
- **Not a full SAST scanner.** It's a targeted pre-ship checklist, not Semgrep.
- **No auto-fix** (except `env example`). It tells you *what* and *why*; you decide the change.
- **Doesn't read git history.** A clean scan doesn't mean a secret wasn't committed last week. Use `git log -p` or trufflehog for that.
- **Won't catch runtime-only issues** — race conditions, logic bugs, auth flaws need actual testing.

---

## 12. FAQ

**Q: Does vibeguard send my code anywhere?**
No. Zero network calls, zero dependencies, read-only scanning.

**Q: I got flagged for a secret but it's just a test value.**
False positives are possible. If the literal matches a known key format (e.g. `sk-...`), treat it seriously — test keys on real services still bill real money.

**Q: Can I scan a non-JS project?**
Partially. `scan` and `env` work on any project (Python, Go, etc. — secrets and env hygiene are language-agnostic). `aicheck` is JS/TS-focused.

**Q: Why is `origin: true` in CORS flagged? It's "reflect the origin".**
Because reflecting *any* origin with `credentials: true` is equivalent to `*` with credentials — any site gets authenticated access. Without credentials it's lower risk but still worth an allowlist.

**Q: Found a bug or vulnerability in vibeguard itself?**
Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) — not a public issue. Confirmed reports are eligible for a CVE via GitHub's CNA program.

---

*vibeguard v0.1.0 — MIT License*
