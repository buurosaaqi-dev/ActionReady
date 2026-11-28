# Changelog

## 0.3.0

- Add ActionReady Security GitHub App authentication, authorized repository discovery, and opt-in scheduled scanning through GitHub Actions.
- Publish advisory workflow readiness Checks on the analyzed default-branch commit. Dry runs and targeted scans support deployment verification.
- Verify Git blob contents and installation token permissions. Revoke tokens when possible and enforce bounded retries, pagination and resource use.
- Flag privileged checkout of a pull request's head repository and report malformed event lists as incomplete.
- Add installation, privacy, operations, rollback and pilot documentation. Package the CLI and VS Code viewer through reviewed release automation.

## 0.2.1 (security hardening)
- Isolate composite-action Python execution from checkout module imports.
- Bound total scan bytes and findings; reject invalid Unicode inputs.
- Add security regressions, deterministic synthetic mutation testing, dependency and container advisory checks, and working-tree secret scanning.

## 0.2.0
- Separate bounded YAML parser, report models and lockfile checks.
- Inspect documented direct lockfile entries and report unsupported structure.
- Add SARIF and static HTML reporting.
- Add Docker recipe, pre-commit hook and cross-platform CI.
- Add project branding and integration documentation.
- Update packaging metadata.

## 0.1.0
- Local workflow inventory, event-policy and permission checks.
- Direct dependency reference checks and lockfile presence hints.
- Text/JSON output, composite action and synthetic tests.
