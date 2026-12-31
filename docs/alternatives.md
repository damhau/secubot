# Alternatives and complements

secubot does one specific job: on a schedule, it acts on the findings of **deterministic
scanners you already trust**, with a verified fix or an issue, inside your own CI and under
your own controls. Several products overlap with parts of that. Most of them are
complements rather than replacements. These notes were checked in December 2026; check
the linked pages for current scope and pricing.

## Summary

| Tool | Finds issues | Fixes | Runs | Good fit when |
|---|---|---|---|---|
| **secubot** | scanners (trivy, govulncheck, gosec, bandit, pip-audit, semgrep), optionally Claude Security | draft PR after build/test/rescan; otherwise an issue | your GitHub Actions, daily | you want scanner backlogs worked down automatically, with every control in your repository |
| **Claude Security** (managed, Enterprise plan) | Claude, multi-agent, hosted | yes | hosted, monitors connected repositories | you're on Enterprise and want vulnerabilities *beyond* what rule-based scanners see, without running CI for it |
| **Claude Security plugin** | Claude, multi-agent, in a session | patch files you apply yourself | developer's Claude Code session, on demand | periodic deep reviews of a repository or a branch diff by an engineer |
| `/security-review`, Code Review, security-guidance plugin | Claude | in-session / review comments | while writing code, on PRs | catching new issues before merge |
| **claude-code-action** | whatever you prompt | whatever you prompt | your GitHub Actions | building your own Claude workflows on the official action |
| **OpenHands Vulnerability Fixer** | Trivy, or uploaded scanner reports | PRs | self-hosted or OpenHands Cloud | you want an open-source, model-agnostic agent |
| **GitHub**: CodeQL, AI Scan, Copilot and agentic autofix | CodeQL, a model (AI Scan, preview) | suggestions / draft PR (agentic) | GitHub | your repositories are public, or you pay for GitHub Code Security |
| **Dependabot / Renovate** | advisories in manifests | version bump PRs | GitHub / self-hosted | simple dependency upgrades (secubot defers to them) |

## Claude Security

- **Managed product** (Enterprise plan). A hosted service that monitors connected
  repositories and scans them with Claude, including Claude Mythos.
  - It *discovers* vulnerabilities by reasoning about the code. secubot's triage can
    only confirm or dismiss what a scanner reported, unless you enable the plugin below.
  - Choose it if you're on Enterprise and the gap you care about is logic and authorisation
    bugs that scanners don't express as rules.
  - It doesn't replace your scanners. Anthropic's own documentation places it alongside
    static analysis and dependency scanning.
- **Claude Security plugin** (`/plugin install claude-security@claude-plugins-official`).
  - It runs a multi-agent scan *inside a developer's Claude Code session*: architecture
    map, threat model, hunting, independent verification.
  - It writes a report (Markdown, JSONL and **SARIF**) and, on request, reviewed patch
    files. Patches are **never applied automatically**.
  - It is built for on-demand, interactive use, and scans are nondeterministic by design.
  - secubot can run its codebase scan for you every few days
    (`scanners.claude_security`, off by default). Its findings then go through triage,
    fix and publish like a scanner's, and its SARIF goes to Code Scanning. See
    [architecture](architecture.md#claude-security).
  - Run it yourself for what secubot doesn't do with it: scanning a branch or a pull
    request's changes, and its own verified patch files.
- **`/security-review`, Code Review and the security-guidance plugin** cover the moments
  before merge: one pass over a branch, multi-agent PR review on Team and Enterprise plans,
  and in-session guidance while Claude writes code. secubot covers the debt that is already
  on the default branch, so use both.

## claude-code-action

[`anthropics/claude-code-action`](https://github.com/anthropics/claude-code-action) is the
official GitHub Action for running Claude Code in workflows. secubot doesn't use it. It
drives Claude Code through the Claude Agent SDK instead, because it needs:

- an in-process **PreToolUse gate** (path and command policy, decisions logged and counted)
- **structured output** checked against a JSON schema at every stage
- a **multi-turn session** for the fix loop, so verification failures are fed back into the
  same context
- the per-session **cost and turn data** for the PR footer and the fleet report
- fine control of the hardening flags (`--restricted`, no setting sources, strict MCP, env
  scrub)

If you build on the action instead:

- **Use v1.0.74 or later.** Earlier versions read `.mcp.json` and `.claude/` from the
  checked-out PR head and enabled the project's MCP servers, which allowed code execution
  and secret theft from a malicious PR (CVE-2026-47751). The fix restores those files from
  the base branch.
- Pin it by full SHA. The current release at the time of writing is v1.0.266 at
  `18bb01f132748aac392d2992354fa598d28ada76`.
- Keep the same structure: no `pull_request_target`, no write tokens in the job that runs
  the model, an explicit tools allowlist, and egress limits.

## OpenHands Vulnerability Fixer

[OpenHands Vulnerability Fixer](https://github.com/OpenHands/vulnerability-fixer) is an
open-source (MIT) application released in March 2026. It runs Trivy on a repository, or
takes reports uploaded from other scanners, has an OpenHands agent fix the findings, and
opens pull requests for a human to review and merge. Scheduled scans are possible through
OpenHands Automations.

- **Choose it** if you need model choice beyond Claude or already run OpenHands.
- **Check before adopting:**
  - Where the agent runs and which token it holds while it runs.
  - Whether repository content can reconfigure the agent.
  - Whether fixes are verified by a rescan and your tests before a PR is opened.
  - Whether PRs are drafts.

  Measure it against the controls in [security.md](security.md).

## GitHub Code Security

- **Copilot Autofix** suggests fixes for **CodeQL** code scanning alerts. Security campaigns
  can group up to 1,000 alerts for fix suggestions.
- **Agentic autofix**:
  - Assign a default-branch alert, or up to 25 together, to Copilot. It plans a fix and opens
    a **draft PR**.
  - It accepts alerts of other tools too, but validates by **re-running CodeQL**. It can't
    confirm that another tool's finding, or one from a custom query, is gone.
  - It uses AI credits and Actions minutes.
- **AI Scan** (public preview) has a model read a repository, on demand or every week. A scan
  stops after 30 minutes or 150,000 AI credits; one credit costs $0.01.
- **Dependabot alerts** can be assigned to a coding agent (Copilot, Claude or Codex). That
  needs a Code Security licence, on public repositories too, and a Copilot plan.

What it costs depends on the repository:

| Repository | CodeQL, autofix, AI Scan |
|---|---|
| Public, personal account or organisation | free of licence costs; autofix and AI Scan use AI credits |
| Private, organisation on GitHub Team or Enterprise | Code Security: $30 a month for each active committer. GitHub Team: $4 a month for each user |
| Private, personal account | not available |

**Choose it** if your repositories are public or already licensed, and code findings matter
more to you than dependency findings. It needs no pipeline of your own.

secubot fits better if:

- your repositories are private and in a personal account
- your findings come from other scanners, mainly dependency and Go reachability findings
  (govulncheck), semgrep, gosec and bandit
- you want every fix checked with your own build, your tests and the scanner that found it
- you want the triage step, with an adversarial second opinion and suppressions that expire

The two can run side by side. secubot uploads under `secubot/<tool>` categories, so its
alerts don't collide with CodeQL's.

## Building it yourself vs. secubot

A shorter version of this pipeline is a single job: scanner, then claude-code-action with
a "fix it" prompt, then create a PR. The parts that take the most work to get right are
what secubot provides:

- deterministic dedup and fingerprints that stay stable across line shifts
- state with no database: branches, PRs and issues on GitHub, plus a state branch
- the triage decision table
- the verification loop
- patch validation that runs twice
- job-level permission separation
- output sanitisation

## Sources

- [Claude Security plugin (Claude Code docs)](https://code.claude.com/docs/en/claude-security)
- [Claude Security product](https://claude.com/product/claude-security)
- [claude-code-action security advisory, CVE-2026-47751](https://releasealert.dev/cve/CVE-2026-47751)
- [OpenHands Vulnerability Fixer announcement](https://www.openhands.dev/blog/20260303-vulnerability-fixer), [docs](https://docs.openhands.dev/openhands/usage/use-cases/vulnerability-remediation)
- [Copilot Autofix for code scanning (GitHub Docs)](https://docs.github.com/en/code-security/concepts/code-scanning/autofix-for-code-scanning)
- [AI Scan for repositories (GitHub Docs)](https://docs.github.com/en/code-security/concepts/code-scanning/ai-scan-for-repositories)
- [GitHub Advanced Security billing (GitHub Docs)](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security), [prices](https://github.com/security/plans)
- [Assigning Dependabot alerts to agents (GitHub changelog, 2026-04-07)](https://github.blog/changelog/2026-04-07-dependabot-alerts-are-now-assignable-to-ai-agents-for-remediation)
- [Agentic autofix GA (GitHub changelog, 2026-10-15)](https://github.blog/changelog/2026-10-15-agentic-autofix-for-code-scanning-alerts-general-availability)
- [Security campaigns GA (GitHub changelog, 2025-04-08)](https://github.blog/changelog/2025-04-08-security-campaigns-are-now-generally-available-to-help-address-security-debt-at-scale)
