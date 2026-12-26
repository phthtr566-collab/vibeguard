# 🔒 vibeguard

> **Your AI wrote the code. vibeguard checks it.**

A zero-dependency CLI that guards vibecoded apps before you ship. One command scans for leaked API keys, dangerous defaults, broken env configs, and classic AI-generated code smells.

**📖 [Read the full manual →](MANUAL.md)**

```bash
npx vibeguardjs
```

## Why

Vibe coders ship fast. Sometimes too fast — with `.env` committed, `debug: true` left on, CORS wide open, and imports for npm packages that don't even exist. **vibeguard** is the 5-second pre-push check.

## Commands

| Command | What it catches |
|---|---|
| `vibeguard` (or `vibeguard scan`) | **Ship-guard** — hardcoded secrets (AWS, OpenAI, Stripe, Slack, GitHub, private keys, DB URLs), `debug: true`, wildcard CORS, `eval()`, command/SQL injection sinks, TLS verification disabled, `.env` files at commit risk, missing `.gitignore` |
| `vibeguard env` | **Env manager** — vars missing from `.env.example`, vars missing from `.env`, empty required values, `.env*` files not gitignored |
| `vibeguard env example` | Generate `.env.example` from `.env` with secret values redacted as `REPLACE_ME` |
| `vibeguard aicheck` | **AI-code smells** — hallucinated imports (packages not in `package.json` — typosquat risk!), empty `catch` blocks, swallowed errors, copy-pasted duplicate blocks, `console.log` spam, unfinished TODO markers |

## Options

```
--json      machine-readable output (CI-friendly, exit code still reflects findings)
--quiet     findings only, no banner
-h, --help  help
-v, --version
```

## Exit codes (CI-friendly)

| Code | Meaning |
|---|---|
| `0` | Clean or only low/info findings |
| `1` | High-severity findings |
| `2` | Critical findings — do not ship |

```yaml
# GitHub Actions example
- run: npx vibeguardjs --json
```

## Interpreting results

- 🛡️ **Clean** — ship it.
- ⚠️ **Medium/low** — shippable, tighten up when you can.
- 🚨 **Critical/high** — fix before pushing. Secrets that touched git history must be **rotated**, not just deleted.

## Philosophy

1. **Zero dependencies** — nothing to audit, nothing to infect you.
2. **Read-only by default** — the only thing that writes a file is `env example`, and only when you ask.
3. **Fast fail** — exit codes work out of the box in CI.

## Found a vulnerability in vibeguard?

Please use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) instead of a public issue. Confirmed reports are eligible for a CVE via GitHub's CNA program.

## License

MIT
