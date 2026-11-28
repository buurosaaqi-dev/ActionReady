# Integrations

## GitHub App

ActionReady Security discovers repositories that opted in through a GitHub App installation. A scheduled workflow in the ActionReady repository analyzes workflow files through the GitHub API and publishes advisory Checks. Follow the [installation and deployment guide](github-app.md).

## GitHub Actions

The composite action supports existing visibility, event-policy and fail-on inputs. Use a reviewed full commit SHA for external references; replace the placeholder below with the actual published commit. A consuming workflow should use least-privilege permissions and a trusted Python runtime.

```yaml
permissions:
  contents: read
# Inside a job after checkout and Python setup:
steps:
  - uses: buurosaaqi-dev/ActionReady@REPLACE_WITH_REVIEWED_FULL_SHA
    with:
      visibility: public
      fail-on: warning
```

## SARIF

```sh
actionready . --format sarif --fail-on none > actionready.sarif
```

The exporter emits file-level locations and SARIF 2.1.0 data. GitHub code scanning upload requires code scanning access, an appropriate token permission and a reviewed upload workflow. Upload is not enabled by default. Validate ingestion in your own repository before relying on it.

## Local HTML dashboard

```sh
actionready . --format html --fail-on none > readiness.html
```

Open the file locally. No server, JavaScript, external assets or telemetry. Reports can contain private file paths; do not publish without review.

## Docker

```sh
docker build -t actionready .
docker run --rm --network none --read-only -v "$PWD:/repo:ro" actionready . --format json
```

The build needs network access. Runtime uses a non-root user and a read-only repository mount. Use a reviewed base-image digest for reproducible production builds.

## Pre-commit

This repo includes a hook manifest. In a consuming repository, install pre-commit and use the repository URL with a reviewed commit SHA as `rev`, hook ID `actionready`. A local installation is also supported:

```yaml
repos:
  - repo: local
    hooks:
      - id: actionready
        name: ActionReady
        entry: actionready . --fail-on warning
        language: system
        pass_filenames: false
        files: ^\.github/workflows/
```

## Other CI systems

After checkout and Python installation, invoke the CLI with the desired threshold. Your CI provider can archive the JSON and SARIF reports. The VS Code viewer consumes JSON. See [distribution status](publishing.md) for published artifacts and account requirements.
