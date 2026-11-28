<p align="center"><img src="assets/banner.svg" alt="ActionReady — Secure workflows. Confident releases." width="820"></p>

<p align="center">
<a href="https://github.com/buurosaaqi-dev/ActionReady/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/buurosaaqi-dev/ActionReady/actions/workflows/tests.yml/badge.svg"></a>
<img alt="License Apache 2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue">
<img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue">
<img alt="Offline" src="https://img.shields.io/badge/scanning-offline-teal">
</p>

# ActionReady

[![Install ActionReady](https://img.shields.io/badge/Install%20ActionReady-GitHub%20App-238636?style=for-the-badge)](https://github.com/apps/actionready-security/installations/new)

[Quick start](#install-and-run) · [GitHub App guide](docs/github-app.md) · [Integrations](docs/integrations.md) · [Security](SECURITY.md)

**Static security and migration readiness checks for GitHub Actions.** Run the CLI offline or install the GitHub App to receive advisory Checks after the scheduled service is enabled.

ActionReady helps maintainers inventory workflows affected by event-policy changes, review broad token permissions, and plan dependency-lockfile adoption. It complements GitHub Policy Insights, actionlint, zizmor and the official `gh actions-lock` extension; it does not replace them.

## Why now?

GitHub announced default blocking of `pull_request_target` in affected public repositories from December 2, 2026, unless an applicable policy allows it. GitHub also announced general availability of workflow dependency lockfiles on October 28, 2026.

- [GitHub event policy announcement](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/)
- [Securely using pull_request_target](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)
- [Lockfile announcement](https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/)
- [Official lockfile extension](https://github.com/github/gh-actions-lock)

## Install and run

Requires Python 3.10+ and PyYAML. Installation may require internet; scanning is offline. From the extracted source directory:

```sh
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install .
actionready /path/to/repository --visibility public
```

If the repository's applicable event policy has been confirmed by an administrator, specify `--event-policy allow` or `--event-policy block`. Otherwise leave it unknown. No GitHub credentials are required or accessed.

```sh
actionready . --visibility public --format json > readiness.json
actionready . --visibility public --fail-on warning
actionready examples/demo --visibility public
```

The synthetic example deliberately contains warnings; never deploy it as a workflow.

## Reports and integrations

```sh
actionready . --format html --fail-on none > readiness.html
actionready . --format sarif --fail-on none > actionready.sarif
```

Open the HTML report locally for an accessible summary and remediation guidance. SARIF 2.1.0 output is file-level; hosted code scanning ingestion must be configured and tested separately. Docker and pre-commit support are documented in [the integration guide](docs/integrations.md).

When installing ActionReady Security, choose **Only select repositories** and authorize the repositories you want scanned. Once scheduled publishing is enabled, the first Check appears after the next successful run. GitHub can delay scheduled jobs. Open the scanned default-branch commit and select **Checks → ActionReady / Workflow Readiness**. See the [GitHub App installation, permissions and privacy guide](docs/github-app.md).

## Editor and publishing

The local VS Code viewer imports JSON without executing commands. See the [VS Code viewer](editors/vscode), [project website](https://actionready.nexusapk.me) and [distribution status](docs/publishing.md).

## Checks

| Rule | Meaning |
| --- | --- |
| AR000 | Scan incomplete: unsupported or invalid workflow input |
| AR101 | Potential public-repository event-policy impact |
| AR102 | Privileged trigger explicitly checks out a pull-request ref or head repository |
| AR201 | No explicit workflow-level token permissions |
| AR202 | Workflow/job specifies write-all |
| AR301 | Remote dependency reference is not a full SHA and no structurally valid direct lock entry applies |
| AR302 | No regular actions.lock file found for workflow with remote step actions |
| AR303 | Direct action has a structurally valid lock entry; remote verification still required |
| AR304 | Lockfile schema or recorded dependency entries cannot be verified |
| AR305 | Workflow is not onboarded to a recognized lockfile |

Exit codes: 0 = no finding at the chosen threshold; 1 = threshold met; 2 = input/scan error or incomplete scan. Default threshold: error. `--fail-on none` does not suppress incomplete-scan errors.

## GitHub Actions integration

The repository ships a composite action (`action.yml`) and its own CI workflow. To run the CLI in another repository, install from a reviewed commit in a normal, least-privileged CI workflow. After publishing and reviewing the repository, a consuming maintainer can reference the composite action using its actual full commit SHA. The consuming workflow must already check out its own code and provide Python. Do not run this on privileged triggers with untrusted checked-out code.

## Migration playbook

1. Scan the local checkout; review every AR101 warning with the repository administrator.
2. Check GitHub Policy Insights for actual blocked runs and applicable policy. Static analysis cannot see inherited policy settings.
3. Move builds/tests that execute untrusted PR code to an unprivileged `pull_request` workflow. Review secrets, permissions, caching and deployment behavior before changing triggers. Do not blindly change event names.
4. Keep a privileged metadata-only workflow only if necessary and reviewed. If needed, the administrator can explicitly allow the specific workflow under an applicable event policy.
5. Review action references. For supported repositories, use GitHub's official `gh actions-lock` extension to generate the lockfile and `gh actions-lock --verify` to check it. This official operation may require authentication and network access; ActionReady does not invoke it.
6. Test the revised workflows with synthetic PRs and verify actual policy behavior before enforcement.

## Limitations

ActionReady checks direct workflow YAML files and recognized lockfile entries. Expression evaluation, transitive or local actions, effective token scopes and inherited GitHub policies are outside the analysis. The CLI runs offline and the App reads workflow files through GitHub's API. Both reject unsupported input such as aliases, duplicate keys, symlinks, oversized files and excessive nesting. Use a trusted Python environment and a stable local checkout. Findings are advisory.

## Development

```sh
python -m pip install '.[github-app]'
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed Apache-2.0. Independent project; not affiliated with GitHub or OpenAI.
