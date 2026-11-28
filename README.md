# ActionReady

**A read-only, offline GitHub Actions policy readiness and migration audit.**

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

## Checks

| Rule | Meaning |
| --- | --- |
| AR000 | Scan incomplete: unsupported or invalid workflow input |
| AR101 | Potential public-repository event-policy impact |
| AR102 | Privileged trigger explicitly checks out a pull-request ref |
| AR201 | No explicit workflow-level token permissions |
| AR202 | Workflow/job specifies write-all |
| AR301 | Remote dependency reference is not a full SHA, with no detected applicable lockfile context |
| AR302 | No regular actions.lock file found for workflow with remote step actions |
| AR303 | Lockfile exists; non-SHA action reference needs official verification |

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

This is an initial release, not a complete security scanner or a guarantee that CI will run. It checks direct workflow YAML files only; it does not evaluate expressions, inspect transitive/local actions, validate lockfile content or coverage, resolve dependency commits, infer effective token permissions, inspect live repository policies, or apply fixes. A missing finding is not proof of safety. YAML aliases, duplicate keys, symlinked workflow files/directories, oversized files and excessive nesting are intentionally rejected rather than silently analyzed. It never executes scanned workflows or contacts the network. Use only a trusted Python environment; avoid scanning concurrently modified untrusted directories.

## Development

```sh
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed Apache-2.0. Independent project; not affiliated with GitHub or OpenAI.
