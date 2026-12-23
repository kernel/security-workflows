# security-workflows

Reusable GitHub Actions workflows for vulnerability scanning and remediation across the Kernel org.

This repository is public on purpose — public repos cannot call reusable workflows from
internal or private repositories. See [repo-visibility.md](repo-visibility.md) before
changing its visibility.

## Workflows

### `breakglass-merge.yml`

An org member can comment `/breakglass <reason>` to merge an emergency PR without
approval. The reason must contain at least 10 characters and is recorded on the PR.

Uses GitHub's async merge API. For stacked PRs, only the **lowest open PR** is allowed;
work upward with a separate comment on each PR. Waits up to five minutes for completion.
Unconfirmed requests may finish later; check the PR before retrying.

[Setup and App configuration](https://github.com/kernel/infra/blob/main/docs/breakglass.md).

### `vuln-remediation.yml`

Weekly Socket.dev scan + automated dependency remediation. 3-stage pipeline:

1. **scan**: Socket CLI scans dependencies, uploads `socket-report.json`
2. **triage**: Agent classifies alerts as fix/defer/dismiss, uploads `triage-result.json`
3. **fix**: Agent applies dependency bumps, builds, tests, uploads `fix-result.json`
4. **pr**: Shell creates/updates evergreen PR from JSON artifacts

```yaml
# In your repo's .github/workflows/vuln-remediation.yml
name: Vulnerability Remediation
on:
  schedule:
    - cron: '0 3 * * 3'
  workflow_dispatch:
permissions:
  contents: write
  pull-requests: write
  id-token: write  # the fallback agent's model credentials
jobs:
  remediate:
    uses: kernel/security-workflows/.github/workflows/vuln-remediation.yml@main
    with:
      go-version-file: 'go.mod'  # omit if no Go
      setup-bun: true            # omit if no Node/Bun
    secrets: inherit
```

### `semgrep.yml`

Semgrep SAST on pull requests with agent-powered triage.

```yaml
# In your repo's .github/workflows/semgrep.yml
name: Semgrep
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
  pull-requests: write
  id-token: write  # the triage agent's model credentials
jobs:
  scan:
    uses: kernel/security-workflows/.github/workflows/semgrep.yml@main
    with:
      extra-configs: '--config p/golang --config p/javascript'
      codebase-description: 'Go API with Temporal workflows and HTTP handlers'
    secrets: inherit
```

### `pr-risk.yml`

Risk check for small PRs. When a PR is opened or marked ready, and on every push, it leaves
one comment saying whether the PR would be auto-approved and why. By default it never
approves. With `approve: true`, it also approves the head commit when the model rates the PR
zero or low risk with at least medium confidence and no deny, and dismisses its own approval of
an earlier commit when a later push no longer qualifies. The approval counts toward required
reviews only if the app behind `ADMIN_APP_ID` has write access to the repository.

These PRs are skipped with no comment: drafts, fork PRs, PRs whose author lacks write
access to the repo (including bots), PRs over 50 changed lines, and PRs that touch a
deny-listed path. The defaults live in `scripts/pr_risk.py`, and callers can add more
through `deny-paths`. A model run through pi classifies everything else and can deny a PR on its
own judgment. The comment stores its verdict in a hidden `pr-risk:v1` JSON marker for later analysis.

For `kernel/infra` PRs to `main`, a billing flag can qualify when the only change adds an exact
match for one verified staging test org to an existing Boolean flag with a disabled fallback.
The workflow compares the full staging config at the merge base and PR head and verifies that
all other config is unchanged. Repository admins maintain the whitespace-separated org IDs in
the `PR_RISK_STAGING_TEST_ORG_IDS` Actions variable after verifying they are staging test orgs.
With no verified match, the billing deny applies.

```yaml
# In your repo's .github/workflows/pr-risk.yml
name: PR Risk
on:
  pull_request:
    types: [opened, ready_for_review, synchronize]
permissions:
  contents: read
  pull-requests: read
  id-token: write
jobs:
  classify:
    uses: kernel/security-workflows/.github/workflows/pr-risk.yml@main
    with:
      approve: false  # true to approve PRs rated zero or low risk
      deny-paths: |
        packages/db/**
    secrets:
      ADMIN_APP_ID: ${{ secrets.ADMIN_APP_ID }}
      ADMIN_APP_PRIVATE_KEY: ${{ secrets.ADMIN_APP_PRIVATE_KEY }}
```

The model defaults to the `PI_PREFERRED_MODEL` variable and can be overridden with the `model`
input. It must be an `anthropic/` or `openai/` model. There is no API key to pass: the
[`llm-credentials`](#llm-credentials-action) action exchanges the job's GitHub OIDC token for
short-lived provider credentials, which is why the caller grants `id-token: write`.

### `sandboxed-agent.yml`

Runs Pi with `--approve` against the caller's repository inside a
[Docker Sandbox](https://docs.docker.com/ai/sandboxes/): a microVM with its own kernel, filesystem
and Docker daemon, on the GitHub-hosted runner. The agent has sudo and Docker inside the sandbox,
and no credentials. The sandbox proxy adds them to outbound requests:

- **GitHub:** kernel-internal installation tokens, limited to the caller's repository and
  `app-permissions`. They are minted on the runner from a key file the sandbox can't reach.
- **The model:** OpenAI or OpenRouter credentials from workload identity federation.

The agent pushes branches and opens pull requests through the proxy, and reads check runs
through a read-only relay. With `merge: true` it ends by writing `ready:<pr>`, and the workflow
merges only after Cursor Bugbot and every other check pass on that pull request's head commit.

```yaml
jobs:
  update:
    permissions:
      actions: read
      checks: read
      contents: read
      pull-requests: read
      statuses: read
      id-token: write
    uses: kernel/security-workflows/.github/workflows/sandboxed-agent.yml@main
    with:
      prompt-file: .github/workflows/my-agent-prompt.md   # ${OUTCOME_FILE} is substituted
      app-permissions: '{"contents":"write","pull_requests":"write"}'
      merge: true
      evergreen-branch: automation/my-agent
      setup: |                                             # optional, runs in the sandbox
        curl -LsSf https://astral.sh/uv/install.sh | sudo env UV_INSTALL_DIR=/usr/local/bin sh
    secrets:
      ADMIN_APP_ID: ${{ secrets.ADMIN_APP_ID }}
      ADMIN_APP_PRIVATE_KEY: ${{ secrets.ADMIN_APP_PRIVATE_KEY }}
      DOCKER_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}   # sbx needs a signed-in Docker account
      DOCKER_PAT: ${{ secrets.DOCKERHUB_TOKEN }}
      AGENT_SECRETS: |                                     # optional NAME=value lines
        CURSOR_API_KEY=${{ secrets.CURSOR_API_KEY }}
```

The prompt tells the agent to write `no-updates`, `ready:<pr>` (with `merge: true`) or
`merged:<pr>` to `${OUTCOME_FILE}`. Anthropic models aren't supported yet: their federation
hands the agent an identity token to exchange itself, which the proxy can't do for it.

## Actions

### `actions-lock-check.yml`

Fails a pull request when a workflow can run an action that wasn't reviewed. Every
step-level `uses:` must be an exact release tag (`actions/checkout@v4.4.0`), or a full
commit SHA when the commit has no release tag, and `.github/workflows/actions.lock` must pin
it. Same-repository actions use `$/.github/actions/<name>`. The job also runs
`gh actions-lock --verify-local`. Reusable workflow calls (`jobs.<id>.uses`) aren't covered by the
lockfile and aren't checked.

To fix a failure, run `gh actions-lock`, then check that no SHA pin of an untagged commit
was rewritten to a branch such as `@main`.

```yaml
# In your repo's .github/workflows/actions-lock-check.yml
name: Actions lock check
on:
  pull_request:
permissions:
  contents: read
jobs:
  check:
    uses: kernel/security-workflows/.github/workflows/actions-lock-check.yml@main
    # with:
    #   allow-sha-pins: true  # only for workflows a code generator owns
```

### `llm-credentials` action

Gives pi short-lived Anthropic, OpenAI or OpenRouter credentials through workload identity federation, so a
job needs no stored API key. It refreshes them every 30 seconds in the background, so long agent
runs keep working past the five-minute life of a GitHub OIDC token. Run it again with `stop: true`
once the model is done: that stops the refresh, deletes the credentials, and prints the refresh
log, which is where a mid-run refresh failure shows up.

```yaml
permissions:
  contents: read
  id-token: write
steps:
  - uses: kernel/security-workflows/.github/actions/llm-credentials@<commit-sha>  # no release tags; lock it in actions.lock
    with:
      model: ${{ vars.PI_PREFERRED_MODEL }}
      anthropic-federation-rule-id: ${{ vars.ANTHROPIC_FEDERATION_RULE_ID }}
      anthropic-organization-id: ${{ vars.ANTHROPIC_ORGANIZATION_ID }}
      anthropic-service-account-id: ${{ vars.ANTHROPIC_SERVICE_ACCOUNT_ID }}
      openai-identity-provider-id: ${{ vars.OPENAI_IDENTITY_PROVIDER_ID }}
      openai-service-account-id: ${{ vars.OPENAI_SERVICE_ACCOUNT_ID }}
      openai-audience: ${{ vars.OPENAI_WIF_AUDIENCE }}
  - env:
      PI_PREFERRED_MODEL: ${{ vars.PI_PREFERRED_MODEL }}
    run: pi --print --model "$PI_PREFERRED_MODEL" ...  # no ANTHROPIC_API_KEY or OPENAI_API_KEY
  - if: always()
    uses: kernel/security-workflows/.github/actions/llm-credentials@<commit-sha>
    with:
      stop: true
```

The federation IDs come from the org variables listed under [Required variables](#required-variables).
An action can't read `vars` itself, so the caller passes them; only the model's provider's IDs are
used.
Don't also set `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` in the pi step: a key takes precedence over
federation. For OpenAI the action sets only the `openai` entry of pi's `auth.json`.

A job whose own scripts call OpenRouter, with a pi model elsewhere, also passes
`openrouter-federation-policy-id: ${{ vars.OPENROUTER_FEDERATION_POLICY_ID }}`. Later steps then
get `OPENROUTER_ACCESS_TOKEN_FILE`, which holds an OpenRouter access token (15 minutes at most)
that the background loop keeps fresh. Read it before each request rather than once at startup.

## Enrollment

Enroll repositories that process, store, transmit, or can materially affect production customer data or production operations. Examples include application services, data pipelines, infrastructure-as-code, deployment tooling, internal admin tools, and customer-facing dashboards. The per-repo enrollment checklist lives in [docs/enrolled-repos.md](docs/enrolled-repos.md); the inventory of enrolled repositories lives in [kernel/internal `eng/security-enrolled-repos.md`](https://github.com/kernel/internal/blob/main/eng/security-enrolled-repos.md), since most entries are private repos.

Enrollment supports these controls:

1. **Testing**: pull requests run Kernel's shared Semgrep SAST workflow before merge.
2. **Change review**: merges to `main` require human approval through the organization branch/ruleset protection policy.
3. **Protected production changes**: repositories require branch protection before changes can land on the production branch.
4. **Audit evidence**: enrolled repositories are visible in Vanta for auditor-facing evidence of security testing and change-management controls.

When enrolling a repository:

1. Add the repository to Vanta so it can provide auditor-facing evidence for the relevant security controls.
2. Add Kernel security testing with the shared Semgrep workflow above. Example: [kernel/conductor#23](https://github.com/kernel/conductor/pull/23).
3. Confirm merges to `main` require a human approval. This is handled by the [Kernel organization rulesets](https://github.com/organizations/kernel/settings/rules).
4. Add a repo-level required status check for Semgrep. Require the `scan / scan` check to pass before merging so every pull request has a minimal security test gate. Repo rulesets are visible under Settings > Rules > Rulesets; example: [kernel/conductor Main Branch ruleset](https://github.com/kernel/conductor/rules/17187392).

## Per-repo config

Each consumer repo should have a `socket.yml` at the root (Socket's native config):

```yaml
version: 2
projectIgnorePaths:
  - "test/"
  - "scripts/"
```

## Required secrets

Consumer repos need these secrets (set at org or repo level):

- `ADMIN_APP_ID` + `ADMIN_APP_PRIVATE_KEY` — GitHub App for write access (the vuln-remediation and breakglass callers)
- `SOCKET_API_TOKEN` — Socket.dev API token

## Required variables

Consumer repos need these variables (set at org or repo level):

- `PI_PREFERRED_MODEL` — model for the Pi agents in `semgrep.yml`, `vuln-remediation.yml`,
  `container-remediation.yml` and `pr-risk.yml`. They get model credentials from the
  `llm-credentials` action rather than API keys, so callers grant `id-token: write`.
- `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID`,
  `OPENAI_IDENTITY_PROVIDER_ID`, `OPENAI_SERVICE_ACCOUNT_ID`, `OPENAI_WIF_AUDIENCE` — workload
  identity federation for the `llm-credentials` action, set at the org level
