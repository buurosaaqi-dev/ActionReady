# Operate ActionReady Security

The protected `main` workflow in `buurosaaqi-dev/ActionReady` runs the App on
GitHub-hosted runners. Follow the [deployment and smoke test instructions](github-app.md#deploy-the-existing-app)
before enabling the schedule. Keep the App key in the deployment environment.

## Monitoring

- Enable GitHub Actions failure notifications for maintainers. Review failed
  and cancelled runs in the [ActionReady GitHub App workflow](https://github.com/buurosaaqi-dev/ActionReady/actions/workflows/github-app.yml).
  A failure can indicate an incomplete scan or an operational error.
- When publishing is enabled, check for a successful scheduled run in the
  last 12 hours. Review the event type, commit, and summary counts. Compare
  the installation and scanned repository counts with the expected inventory.
  An unchanged completed Check counts separately from a written Check.
- GitHub may delay or drop schedules under load, disable scheduled workflows
  after public-repository inactivity, and replace queued runs when another
  run enters the same concurrency group. Check workflow and repository
  settings and confirm a targeted manual dry run before resuming.
- Trigger an authorized, targeted dry run after a credential rotation,
  installation change or persistent error. Keep any troubleshooting
  discussion to sanitized HTTP status codes, run URLs and synthetic fixtures.

```sh
gh run list --repo buurosaaqi-dev/ActionReady --workflow github-app.yml \
  --event schedule --limit 6 --json url,createdAt,status,conclusion
```

## Capacity

Requests are serial and GitHub rate limits are respected. Requests that can be
safely retried use bounded backoff. A Check creation with an uncertain result
is reconciled by looking up the matching Check on the next run. The scanner
avoids rewriting identical completed Checks on scheduled runs.

Each job has 15 minutes and the API has a 12-minute deadline and a 2,000-attempt
budget. Discovery is bounded to 20 pages per list and Check lookup to 10 pages,
with up to 100 items per page. Responses are capped at 2 MiB. Each snapshot is
limited to 1,000 workflow files, 1 MiB per file and 32 MiB aggregate. Suspended
installations and archived, disabled or empty repositories are skipped.
A hard limit can leave later repositories unscanned. Use the repository or
installation selector to cover missed repositories. Review scan duration and
coverage before increasing the number of pilot installations. Consider
partitioning installations only if regular runs approach the budget.

## Dependency updates and container advisories

Review Dependabot updates and CodeQL alerts with each release. Review the
scheduler lock in `.github/requirements-actionready-app.txt` when dependency
updates are available. Regenerate hashes from the official Linux x86_64
CPython 3.13 wheels and verify the hash-pinned install in the security gate.
Review pinned actions and preserve runner compatibility and job permissions.

The Docker build pins the official Debian 13 slim Python base and applies
available Debian updates. It removes build-only package managers from the
runtime. Trivy inventories all severities and the gate rejects fixable high
and critical findings. Review the `container-vulnerability-inventory` artifact
for each release, including high-severity records without a fixed version.
The November 28, 2026 comparison image had 53 high findings across Debian
packages including util-linux, SQLite, OpenSSL and ncurses, with no Debian
fixed versions reported by that scan. Check Debian's tracker when fixes become
available. Preserve the non-root user, read-only repository mount and
`--network none` when scanning with Docker. The App scheduler does not use
the Docker image.

## Rotate or revoke credentials

1. Set `ACTIONREADY_APP_ENABLED=false` and wait for any active scan to finish.
2. For routine rotation, generate a second key in the existing App, replace
   the `ACTIONREADY_APP_PRIVATE_KEY` environment secret and run the targeted
   dry run. Revoke the old key after the verification succeeds.
3. For a suspected compromise, revoke the affected key immediately and
   review installations and recent Check writes. Suspend affected
   installations if necessary. Treat emitted tokens as compromised until
   revoked or expired. Installation tokens ordinarily expire within an hour.
4. Verify the replacement via dry run and publishing smoke tests before
   resuming the schedule. Use the installation settings to remove grants a
   repository no longer needs. The App skips suspended installations and
   continues other installations on per-installation authentication errors.

## Incident response

Pause the schedule and cancel an active run if needed to stop further writes.
Record the run URL, affected SHA, timestamps and sanitized evidence. Revoke
suspect credentials through App settings. Compare actual Check writes with
the authorized installation inventory and use private vulnerability reporting
for sensitive details. Open a remediation PR and run CI before resuming.
Publish corrected guidance if a faulty Check could have affected users.

## Backup, recovery and rollback

Keep a private record of the App ID, intended permissions and repository grants,
environment branch policy, secret name, scheduler variable state, and current
reviewed commit and release artifact hashes. Maintain a recoverable PEM only
in the owner's approved secret store or generate a new key if it is lost.
Never copy a key into a repository export, release artifact or log.

Set `ACTIONREADY_APP_ENABLED=false` before reverting a deployment. Disable
the workflow if manual runs also need to stop. Revert the affected commit by
PR through the existing branch protections. Restore the environment and
permissions from the private configuration record if necessary and repeat all
smoke tests. Keep earlier tags and release assets. If the distribution is
affected, direct users to a reviewed version such as v0.2.1, yank the affected
PyPI version if published, and publish a corrective version after review.
Historic Checks on scanned commits remain visible.
