# Deploy ActionReady Security

ActionReady Security is GitHub App **5962466**. Its scheduler runs in
`buurosaaqi-dev/ActionReady` on the default branch, every six hours at
minute 23 UTC. GitHub hosts the runner. The App uses polling, so a webhook
endpoint and a server are unnecessary.

## Register and install

1. Open the [ActionReady Security App settings](https://github.com/settings/apps/actionready-security)
   as the App owner. Verify the name and App ID. Use repository permissions
   **Contents: read**, **Checks: read and write**, and **Metadata: read**.
   GitHub grants Metadata read automatically. The scanner requests just
   Contents and Checks permissions when minting an installation token.
   In dry runs it requests only Contents read. Disable webhook delivery if
   no other integration uses it.
2. [Install ActionReady Security](https://github.com/apps/actionready-security/installations/new)
   on the target account. Choose **Only select repositories** and authorize
   the repositories you intend to scan. Include `buurosaaqi-dev/ActionReady`
   for the default manual smoke test. An organization may require an owner
   to approve the installation or accept updated permissions.
3. In the scheduler repository, create the GitHub Actions environment
   **`actionready-github-app`**. Configure its deployment branches to allow
   only `main`. Keep the branch's existing review and protection rules.
   Required environment reviewers will also gate scheduled runs if configured.
4. Generate a private key in the App settings. Store the complete PEM as the
   environment secret **`ACTIONREADY_APP_PRIVATE_KEY`** in the scheduler
   repository. The workflow sets the secret only for the scan step. Keep the
   downloaded PEM out of working trees, logs, GitHub issues, and chat. If
   using GitHub CLI, provide the PEM on standard input from a file outside
   the checkout instead of passing it as an argument.

   ```sh
   gh secret set ACTIONREADY_APP_PRIVATE_KEY \
     --repo buurosaaqi-dev/ActionReady --env actionready-github-app < /secure/path/app.pem
   ```

## Verify and enable

Complete these checks after merging the workflow to `main`.

1. Open **Actions → ActionReady GitHub App → Run workflow** on `main`.
   Keep `dry_run` selected and `all_installations` clear. Expect one scanned
   repository, zero Checks and zero errors. This authenticates as the App
   and reads the real installation, repository, commit, tree and blob APIs.
2. Run it again with `dry_run` clear. On the scanned commit, verify
   **ActionReady / Workflow Readiness** under Checks and confirm the owner
   is ActionReady Security. Repeat on the same unchanged commit and verify
   the existing Check is updated. Manual runs target the scheduler
   repository unless `all_installations` is selected.
3. Create the repository Actions **variable** `ACTIONREADY_APP_ENABLED`
   with the value `true` to enable scheduled publishing. Verify the first
   scheduled run and its Checks. Remove the variable or set it to `false` to
   pause scheduled runs. GitHub may delay scheduled jobs and may disable
   schedules in inactive public repositories.

For a targeted read-only test from a trusted workstation, install a
reviewed checkout with `python -m pip install '.[github-app]'`. The runner
uses a direct TLS connection to `api.github.com`. Inject the private PEM
using your secret manager and run the command below.

```sh
python -I -m actionready.github_app --dry-run --repository OWNER/REPO
```

You can also restrict a CLI run with `--installation-id ID`. Selectors only
filter the inventory returned for the App. The CLI's default mode publishes
Checks, so include `--dry-run` during read-only verification. The Python
suite uses mocked GitHub requests and an ephemeral test key. The Actions
smoke steps exercise a real App installation and require the configured PEM.

## What each run covers

- Each active installation uses its own short-lived token. The runner refreshes
  tokens before expiry or after a single unauthorized response, keeps them in
  memory, and attempts revocation after each installation. For key rotation,
  add a new App key, replace the environment secret, verify a dry run, then
  revoke the old key in the App settings.
- Each run discovers installation repositories and scans the default branch at a
  fixed commit SHA. Archived, disabled and empty repositories are skipped.
  GitHub provides the Git trees and verified-size regular blobs under
  `.github/workflows`, including `actions.lock` when present. Workflows,
  referenced actions and repository code are never run. No scanned repository
  is checked out or modified.
- The Check reports scanner rule IDs, file paths, fixed messages and
  remediation. It omits raw YAML and arbitrary workflow keys. Complete scans
  conclude success for informational findings, neutral for warnings or no
  workflows, and failure for errors. Incomplete scans conclude neutral and
  fail the scheduler job so a maintainer can investigate. The scheduler also
  fails when discovery, API access or publication fails. Findings are
  advisory and this setup does not make the Check a branch protection rule.
- The runner handles requests serially. Bounds include 2,000 API attempts,
  a 12-minute API deadline inside a 15-minute job, 20 pages per discovery
  list, 10 pages per Check lookup, and 2 MiB per API response. Snapshot
  bounds are 1,000 workflow files, 1 MiB per file and 32 MiB aggregate.
  Limit and rate-limit errors appear in the scheduler logs. If a deployment
  regularly exceeds the per-run budget, use installation-scoped CLI runs
  while reviewing the deployment size.
- Run logs contain counts, numeric GitHub IDs for failed items and sanitized
  error messages. Workflow content and credentials stay out of logs and
  artifacts. Checks appear in the repository that owns the scanned commit.

GitHub references for
[App JWTs](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app),
[installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app),
[Checks](https://docs.github.com/en/rest/checks/runs), and
[scheduled workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).
