# Enrolled repositories

Which repositories run the shared security workflows from this repo, and how
to enroll a new one. The criteria and the control mapping are in the
[README](../README.md#enrollment);
[vulnerability-management.md](../vulnerability-management.md) is the policy.
This file is the inventory.

A repo enrolls when it processes, stores, or transmits customer data, or can
materially affect production. Demos, templates, benchmarks, and experiments
stay out. Adding or removing a repo needs the security owner's review — a
removal drops PR scanning and weekly dependency scanning, so it is never
incidental.

A weekly audit flags new repos that qualify but are not yet listed here; when
it does, this list is what it is checked against.

## What enrolled repos get

- **Semgrep** on every pull request to the default branch:
  `.github/workflows/semgrep.yml` in the repo, calling
  `kernel/security-workflows/.github/workflows/semgrep.yml@main`.
- **Weekly Socket.dev dependency scan** with automated fix PRs
  (`.github/workflows/vuln-remediation.yml`, plus a `socket.yml` at the repo
  root), for repos with dependency manifests (`go.mod`, `package.json`,
  `pyproject.toml`, ...). Manifest-free repos (docs, formulas) get Semgrep
  only.
- **Trivy container scanning** for repos that build production images, via
  their own build pipelines.

## Enrolled

### Core platform

- `kernel/kernel` — core API platform: sessions, deployments, billing, auth
- `kernel/hypeman` — hypervisor runtime for customer browser-session VMs
- `kernel/kernel-images` — base browser images under every customer session
- `kernel/kernel-images-private` — private images baked into customer sessions
- `kernel/kernel-browser` — custom Chromium fork inside every customer session
- `kernel/kernel-mcp-server` — hosted MCP server returning browser session data
- `kernel/managed-auth-hosted-ui` — hosted UI handling customer login credentials
- `kernel/managed-auth-agent` — plans and executes customer login flows in production *(enrollment PR pending)*
- `kernel/runtimes` — executes customer-deployed application code in production
- `kernel/website` — kernel.sh: authentication, account management, dashboard
- `kernel/infra` — infrastructure-as-code for production
- `kernel/conductor` — syncs account and customer data across external platforms
- `kernel/botcheck` — bot-detection service storing visitor records *(enrollment PR pending)*
- `kernel/xwebmcp` — WebMCP tools loaded into customer browser sessions *(enrollment PR pending)*
- `kernel/provery` — internal agent that mutates production SaaS settings *(enrollment PR pending)*
- `kernel/conductor-pylon` — Pylon support tooling acting on customer tickets *(enrollment PR pending)*

### Services and hosting

- `kernel/quickbox` — builds and hosts customer-deployed apps at public URLs *(enrollment PR pending)*
- `kernel/just-html` — justhtml.sh, customer-facing document host with API keys *(enrollment PR pending)*
- `kernel/hypeship` — internal agent orchestrator running coding-agent VMs *(enrollment PR pending)*
- `kernel/kernel-workflows` — reusable CI workflows called from Kernel repositories *(enrollment PR pending)*

### SDKs, CLIs, and distribution channels

- `kernel/cli` — authenticates with customer API keys
- `kernel/kernel-go-sdk`, `kernel/kernel-python-sdk`, `kernel/kernel-node-sdk` — public SDKs
- `kernel/hypeman-go`, `kernel/hypeman-ts`, `kernel/hypeman-python` — public Hypeman SDKs (python *(enrollment PR pending)*)
- `kernel/hypeman-cli` — CLI for the Hypeman API
- `kernel/terraform-provider-kernel` — public Terraform provider *(enrollment PR pending)*
- `kernel/managed-auth-react` — public `@onkernel/managed-auth-react` npm package *(enrollment PR pending)*
- `kernel/leaseweb-cli` — public CLI for the Leaseweb API *(enrollment PR pending)*
- `kernel/skills` — agent skills distributed with the CLI and SDKs *(enrollment PR pending)*
- `kernel/homebrew-tap` — homebrew distribution channel for the kernel CLI *(enrollment PR pending)*
- `kernel/cursor-plugin` — public Cursor plugin for driving Kernel browsers *(enrollment PR pending)*
- `kernel/bb-ide-plugin` — public bb IDE plugin for Kernel browser access *(enrollment PR pending)*

### Staging twins

Each `*-staging` repo tracks its production twin and enrolls with the same
configuration:

- `kernel/kernel-go-sdk-staging`, `kernel/kernel-python-sdk-staging`,
  `kernel/kernel-node-sdk-staging`, `kernel/hypeman-go-staging`,
  `kernel/hypeman-ts-staging`, `kernel/hypeman-python-staging` *(python staging PR pending)*

### Internal tooling and content

- `kernel/internal` — internal documentation across eng, sales, operations *(enrollment PR pending)*
- `kernel/docs` — kernel.sh public docs *(enrollment PR pending)*
- `kernel/support` — support material and artifacts *(enrollment PR pending)*
- `kernel/solutions` — solutions engineering work, confidential customer content *(enrollment PR pending)*
- `kernel/revenue`, `kernel/golden-metrics` — financial reporting on customer data *(enrollment PRs pending)*
- `kernel/clerk-slack-bot` — internal bot posting user-growth data *(enrollment PR pending)*
- `kernel/guardsman` — detects suspicious behavior in production VM guests *(enrollment PR pending)*
- `kernel/squidtap` — squid proxy config for production egress paths *(enrollment PR pending)*
- `kernel/hypeman-actions-runner` — self-hosted Actions runner images *(enrollment PR pending)*
- `kernel/secrets-rotation` — continuous secrets rotation experiment touching production credentials *(enrollment PR pending)*
- `kernel/risk-registry` — security risk assessment registry *(enrollment PR pending)*

### Metrics exporters (production-adjacent)

- `kernel/nvidia-license-server-exporter`, `kernel/vendor-metrics-exporter`,
  `kernel/byteful-exporter` — already in the weekly Trivy scan list *(enrollment PRs pending)*

## Enrolling a new repo

In order:

1. **Add the repo to the list above**, with the reason it touches customer
   data or production. PR here.
2. **Drop in the Semgrep caller workflow:** copy
   `.github/workflows/semgrep.yml` from the closest existing consumer in the
   list above and set:
   - `extra-configs` by language: `p/golang`, `p/python`,
     `p/javascript --config p/typescript`, `--config p/react` for React
     frontends, `--config p/trailofbits` where deeper review is wanted;
   - `codebase-description`, one line, for the triage agent.
3. **If the repo has dependency manifests**, also add
   `.github/workflows/vuln-remediation.yml` (caller) and a `socket.yml` at
   the repo root (`version: 2`, plus `projectIgnorePaths` for test fixtures
   where needed).
4. **Confirm the org-level secrets and variables** are available:
   `SOCKET_API_TOKEN`, `ADMIN_APP_ID`, `ADMIN_APP_PRIVATE_KEY`, and the
   `PI_PREFERRED_MODEL` variable with its federation IDs. Callers use
   `secrets: inherit`, so a repo-level override is the only way to break this.
5. **After merge, make `scan / scan` a required status check** on the default
   branch (Settings → Rules → Rulesets), so merges without a Semgrep pass are
   blocked.
6. **Run once to confirm the whole path works** on the new repo: merge a PR
   (Semgrep) and dispatch the Vulnerability Remediation workflow once.

Repos enrolled here usually also belong in the change-management scope
(`kernel/infra` `docs/in-scope-repos.md`): the two lists cover different
controls but the same class of repo.