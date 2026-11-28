# Changelog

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
