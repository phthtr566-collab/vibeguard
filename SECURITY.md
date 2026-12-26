**# Security Policy 🔒

vibeguard is a security tool — holding it to a high standard is the whole point. Thank you for reporting responsibly.

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ Active development |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security reports.**

Use GitHub's **Private Vulnerability Reporting**:

1. Go to [github.com/phthtr566-collab/vibeguard/security](https://github.com/phthtr566-collab/vibeguard/security)
2. Click **"Report a vulnerability"**
3. Describe the issue, impact, and reproduction steps

This keeps the report private until a fix ships. Confirmed vulnerabilities are **eligible for a CVE ID via GitHub's CNA program** — we will request one for valid findings.

### What's in scope

- The `vibeguard` CLI itself (this repository, published as `vibeguardjs` on npm)
- Secret/credential leakage through the tool's own behavior (e.g. findings printed to logs in unintended places)
- Command injection or path traversal in the scanner
- The npm publish pipeline (provenance, integrity)
- Scanner bypasses that make a dangerous pattern undetectable **when the rule documents that it should catch it**

### What's out of scope

- "vibeguard doesn't detect X" — that's a feature request, not a vulnerability (open a regular issue)
- Reports about websites/projects that were *scanned by* vibeguard — we don't own those
- Social engineering, brute force, or DoS of the npm/GitHub infrastructure itself
- Findings requiring physical access to the machine running vibeguard

## Response Timeline

| Step | Target |
|---|---|
| Acknowledgment | 48 hours |
| Triage (confirm / decline) | 7 days |
| Fix for confirmed issues | 30 days (or coordinated disclosure date) |
| Public disclosure | After fix ships, reporter credited |

## Safe Harbor

Good-faith research and reporting following this policy is welcomed. We will not pursue legal action against reporters who act responsibly, avoid privacy violations and service degradation, and give us a reasonable chance to fix issues before public disclosure.

## Credit

Reporters of confirmed vulnerabilities get credited in the release notes (opt-in).
