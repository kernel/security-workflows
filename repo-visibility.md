# Repository Visibility

**Policy Owner:** Security Engineering
**Effective Date:** December 2026

## This repository is public on purpose

The Kernel organization is on GitHub Enterprise, so internal visibility is
supported, and this repository looks like a candidate for it. We decided
against changing it: GitHub hard-blocks public repositories from calling
reusable workflows stored in internal or private repositories, and seven public
repositories call this repository's workflows and actions via `uses:`.

| Repository | Calls |
|---|---|
| [kernel/cli](https://github.com/kernel/cli) | `semgrep.yml`, `vuln-remediation.yml`, `breakglass-merge.yml`, `.github/actions/llm-credentials` |
| [kernel/hypeman](https://github.com/kernel/hypeman) | `semgrep.yml`, `vuln-remediation.yml`, `pr-risk.yml`, `breakglass-merge.yml` |
| [kernel/hypeman-cli](https://github.com/kernel/hypeman-cli) | `semgrep.yml`, `vuln-remediation.yml` |
| [kernel/hypeman-ts](https://github.com/kernel/hypeman-ts) | `semgrep.yml`, `vuln-remediation.yml` |
| [kernel/kernel-images](https://github.com/kernel/kernel-images) | `semgrep.yml`, `vuln-remediation.yml`, `breakglass-merge.yml` |
| [kernel/kernel-mcp-server](https://github.com/kernel/kernel-mcp-server) | `semgrep.yml`, `vuln-remediation.yml`, `breakglass-merge.yml` |
| [kernel/kernel-python-sdk](https://github.com/kernel/kernel-python-sdk) | `semgrep.yml`, `vuln-remediation.yml` |

Making this repository internal would break their CI overnight: every Semgrep,
vulnerability-remediation and PR-risk run in those repositories would fail,
because the caller is a public repository and GitHub refuses the
`uses: kernel/security-workflows/...` reference regardless of any grants.

## What a visibility change would take

This repository stays public until both of these hold:

1. Every caller above is internal or private, and
2. The workflows and actions they use are re-pointed or duplicated somewhere the
   internal callers can reach.

Any change to this repository's visibility is a coordinated one: it touches the
CI of every caller listed above, so treat a visibility flip like a breaking API
change and migrate the callers first.