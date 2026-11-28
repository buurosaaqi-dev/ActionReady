# Install ActionReady Security

[Install ActionReady](https://github.com/apps/actionready-security/installations/new)

ActionReady Security is GitHub App **5962466**. It uses the ActionReady scanner to
review workflows on the default branch and attach an advisory Check to the
exact commit it scanned.

## Install on a repository

1. Open the installation link. Choose an account you administer and **Only
   select repositories**. Review the selected repositories and the permission
   prompt. An organization owner may need to approve the installation.
2. After the scheduler is enabled, the first scan happens on the next successful
   six-hour run. Scheduled jobs start around 00:23, 06:23, 12:23 and 18:23 UTC
   and may be delayed by GitHub. New grants are discovered on the next run.
3. Open the scanned default-branch commit and select **Checks → ActionReady /
   Workflow Readiness**. Confirm the Check publisher is **ActionReady Security**.
   Use the file, rule ID and remediation guidance to review findings.
4. To revoke access, open [Installed GitHub Apps](https://github.com/settings/installations),
   choose **Configure** for ActionReady Security, and remove the repository
   from the selection. Suspend or uninstall the App to revoke the whole
   installation. Historical Checks remain on their commits.

### Permissions

| Permission | Why it is requested |
| --- | --- |
| Contents read | Resolve the default branch and read its workflow and supported lock files using Git objects. |
| Metadata read | List authorized repositories and read their default branches. GitHub grants this permission automatically. |
| Checks read and write | Find, create or update this App's advisory Check on the scanned SHA. |

The registered App also advertised **Actions read** and **Pull requests read**
when audited on November 28, 2026. The runner does not request or use those
grants. The App owner should remove them before enabling the pilot. GitHub may
ask installation owners to approve updated permissions.

### Privacy and limits

The runner reads the inventory for each active installation, the authorized
repository metadata, Git tree entries needed to find `.github/workflows`,
workflow YAML and a supported `actions.lock`. Raw workflow bytes are staged
briefly in the runner's private temporary directory. They are removed on normal
completion and the GitHub-hosted runner is ephemeral. No workflow code,
referenced actions, scripts or dependencies are executed.

Checks are visible to readers of the scanned repository and contain file paths,
severity, rule IDs, fixed messages and guidance. Logs contain aggregate counts,
numeric IDs for failures and sanitized error categories. Raw YAML, arbitrary
job keys, secrets and tokens are excluded from logs, artifacts and Checks.
There is no separate reporting server, telemetry or webhook receiver.

Observed configurations such as explicit `write-all` are distinct from
potential policy and security impact. The scanner does not infer effective
permissions, inherited policies, transitive dependencies or runtime behavior.
An incomplete scan concludes neutral and raises a scheduler error. Complete
scans conclude success for informational findings, neutral for warnings or no
workflows, and failure for errors. Checks are advisory.

### Troubleshooting

- **No Check.** Confirm that the App installation includes the repository and
  inspect the default-branch commit that existed at scan time. Verify the
  [scheduler's latest run](https://github.com/buurosaaqi-dev/ActionReady/actions/workflows/github-app.yml).
  Archived, disabled and empty repositories are skipped.
- **Access was changed.** Confirm the App is active and selected for that
  repository. A revoked grant or disabled installation can cause an API error
  during a run. Reapprove an intentional grant before retrying.
- **Incomplete.** Review the reason and run the CLI on a stable trusted
  checkout if appropriate. Malformed YAML, symlinks, oversized files and
  unsupported Git input can result in incomplete analysis.
- **Bug or feature request.** Use the [issue templates](https://github.com/buurosaaqi-dev/ActionReady/issues/new/choose).
  Use synthetic examples and omit private workflow data. For security concerns,
  follow the [security policy](../SECURITY.md).

For a safe demonstration, install the CLI in a virtual environment and run
`actionready examples/demo --visibility public --fail-on none`. The fixture
contains intentional warnings and should stay out of active workflow directories.

## Deploy the existing App

These steps are for the owner of `buurosaaqi-dev/ActionReady`.

1. In [App settings](https://github.com/settings/apps/actionready-security),
   verify App ID **5962466**, enable public installations for the intended pilot,
   and keep only **Contents read**, **Metadata read**, and **Checks read and write**.
   Webhook delivery is unnecessary for the scheduled runner. Confirm the
   installation grants access to `buurosaaqi-dev/ActionReady`.
2. Open [repository environments](https://github.com/buurosaaqi-dev/ActionReady/settings/environments)
   and create **`actionready-github-app`**. Under **Deployment branches and tags**
   choose **Selected branches and tags**, then add one **Branch** rule named
   **`main`**. Use a branch rule to avoid admitting a tag named main. Required
   environment reviewers, if configured, will also gate scheduled runs.
3. In that environment, choose **Add environment secret** and save the complete
   existing private PEM as **`ACTIONREADY_APP_PRIVATE_KEY`**. Keep the PEM out
   of the checkout and all messaging. A trusted workstation can feed the PEM
   directly to GitHub CLI from a local file outside the repository.

   ```sh
   gh secret set ACTIONREADY_APP_PRIVATE_KEY \
     --repo buurosaaqi-dev/ActionReady --env actionready-github-app < /secure/path/app.pem
   ```
4. Leave the repository Actions variable `ACTIONREADY_APP_ENABLED` unset or
   `false`. Verify the environment branch rule and secret name in Settings.
   Live App tests are required before turning on scheduled publishing.

### Live deployment verification

1. After merge, record the current SHA of `main` and existing ActionReady
   Checks for the commit. Open **Actions → ActionReady GitHub App → Run
   workflow** on `main`. Keep `dry_run` selected, `all_installations` clear
   and both ID inputs empty. Expect **scanned 1, checks 0, incomplete 0,
   errors 0**. Confirm the number and IDs of Checks are unchanged.
2. Run the same workflow on the same SHA with `dry_run` clear. Expect one
   written Check. Verify its exact commit association, publisher App ID
   `5962466` and name **ActionReady / Workflow Readiness**. Record the Check ID.
   Repeat on the same unchanged SHA and confirm the same Check ID is updated
   with no additional matching Check. If the default branch advances, repeat
   the baseline and both publishing runs against the new commit.
3. Set the repository Actions variable `ACTIONREADY_APP_ENABLED` to `true`
   under **Settings → Secrets and variables → Actions → Variables** only
   after the three runs succeed. Verify the first run whose event is
   `schedule` and record its URL. Pause scheduled runs by setting the
   variable to `false`; resume with `true` after the next dry run passes.
   Manual runs remain available while schedules are paused.

Use this read-only command to inspect Check identity and state. Run it
before and after each smoke test, with the same recorded commit SHA.

```sh
gh api --paginate --method GET \
  "repos/buurosaaqi-dev/ActionReady/commits/$COMMIT_SHA/check-runs" \
  -f check_name='ActionReady / Workflow Readiness' -F app_id=5962466 \
  -f filter=all --jq '.check_runs[] | {id,head_sha,status,conclusion,completed_at,app:.app.slug}'
```

Manual runs target ActionReady by default. Enter `repository_id` to scan one
installed repository, `installation_id` for an installation, or both for
their intersection. Set `all_installations` with both IDs empty to scan all
active installations. IDs can be verified in the respective GitHub
repository API or installation settings URL. The scanner cannot use a
selector to access a repository outside the installation inventory.

A trusted workstation can install `python -m pip install '.[github-app]'`
and inject the App PEM through a secret manager before using the direct
TLS CLI. Dry runs limit installation tokens to Contents read.

```sh
python -I -m actionready.github_app --dry-run --repository OWNER/REPO
```

The Python test suite mocks GitHub and signs JWTs with temporary RSA keys.
Follow the live smoke steps to verify actual App credentials and Check
publishing. See [operations](operations.md) for monitoring, rotation and recovery.
