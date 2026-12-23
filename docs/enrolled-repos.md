# Enrolling a repository

Which repositories run the shared security workflows from this repo, and how
to enroll a new one. The criteria and the control mapping are in the
[README](../README.md#enrollment);
[vulnerability-management.md](../vulnerability-management.md) is the policy.

The **inventory of enrolled repositories lives in
[kernel/internal `eng/security-enrolled-repos.md`](https://github.com/kernel/internal/blob/main/eng/security-enrolled-repos.md)**,
because most of the entries are private repos. A repo enrolls when it
processes, stores, or transmits customer data, or can materially affect
production; demos, templates, benchmarks, and experiments stay out. Adding
or removing a repo needs the security owner's review — a removal drops PR
scanning and weekly dependency scanning, so it is never incidental.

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

## Enrolling a new repo

In order:

1. **Add the repo to the inventory** in
   [kernel/internal `eng/security-enrolled-repos.md`](https://github.com/kernel/internal/blob/main/eng/security-enrolled-repos.md),
   with the reason it touches customer data or production. PR there.
2. **Drop in the Semgrep caller workflow:** copy
   `.github/workflows/semgrep.yml` from the closest existing consumer and
   set:
   - `permissions`: `contents: read`, `pull-requests: write`,
     `id-token: write` — without `id-token`, the triage job cannot exchange
     its OIDC token for model credentials;
   - `extra-configs` by language: `p/golang`, `p/python`,
     `p/javascript --config p/typescript`, `--config p/react` for React
     frontends, `--config p/trailofbits` where deeper review is wanted;
   - `codebase-description`, one line, for the triage agent.
3. **If the repo has dependency manifests**, also add
   `.github/workflows/vuln-remediation.yml` (caller) and a `socket.yml` at
   the repo root (`version: 2`, plus `projectIgnorePaths` for test fixtures
   where needed).
4. **Confirm the org-level secrets and variables** are available to the
   repo: `SOCKET_API_TOKEN`, the `ADMIN_APP_CLIENT_ID` variable, the
   workload federation policy on the admin GitHub App for this repo's
   `vuln-remediation.yml` (branch `main`, events `schedule` and
   `workflow_dispatch`), and the `PI_PREFERRED_MODEL` variable with its
   federation IDs (see the README's [Required
   variables](../README.md#required-variables)). The callers use
   `secrets: inherit`, which resolves against the secrets' repository
   access — an org secret scoped to selected repositories does not reach
   the new repo until it is added to that scope.
5. **Merge, then run once to confirm the whole path works** on the new repo:
   merge a PR (Semgrep), and dispatch the Vulnerability Remediation workflow
   once.
6. **After a PR has run it, make `scan / scan` a required status check** on
   the default branch (Settings > Rules > Rulesets). A required check only
   becomes selectable after it has reported on the default branch once,
   which is why this step comes after step 5 — merges without a Semgrep pass
   are blocked from then on.
7. **Add the repo to Vanta**, so the auditor-facing evidence for the
   security-testing and change-management controls covers it: if the Vanta
   GitHub App installation is not all-repositories, add the repo to the
   installation (org owner: GitHub > Organization settings > GitHub Apps >
   Vanta > edit repository access), then confirm the repo's PRs show under
   Monitoring > Code changes. The enrollment steps for the
   change-management scope (org approval ruleset, breakglass) are in
   kernel/infra `docs/in-scope-repos.md`; the two lists cover different
   controls but mostly the same repos, so a repo enrolled here usually
   belongs there too.
