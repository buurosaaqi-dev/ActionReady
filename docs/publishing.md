# Publish ActionReady

## Distribution status

| Channel | Status |
| --- | --- |
| GitHub Releases | v0.2.1 includes the wheel, source archive and VSIX. v0.3.0 is the prepared App integration release. [Releases](https://github.com/buurosaaqi-dev/ActionReady/releases) |
| GitHub App | Install through the registered App. Checks require the scheduled service to be verified and enabled. [Installation](https://github.com/apps/actionready-security/installations/new) |
| GitHub Marketplace | The composite GitHub Action can be used by reviewed commit SHA. A Marketplace listing requires the owner to complete the publishing form and accept the agreement. |
| PyPI | The trusted publishing workflow verifies the exact GitHub release files and their recorded SHA-256 digests. The owner must confirm the project name and register the trusted publisher. |
| VS Code | A VSIX is available from GitHub Releases and can be installed using **Extensions → Install from VSIX**. Marketplace publishing requires control of the publisher account. |
| Docker | Build the pinned, non-root image from a reviewed release or commit. [Docker usage](integrations.md#docker) |
| GitHub Pages | Deployed from `main` and `/docs` with HTTPS. [Website](https://actionready.nexusapk.me) |
| Hosted SARIF | ActionReady uploads SARIF on `main` in this repository. Other repositories must configure access to GitHub code scanning before uploading. |

## GitHub release

Use a new minor version for the added App functionality and preserve the
existing CLI and report schema. For v0.3.0, check that the release notes in
`CHANGELOG.md` reflect the tested commit. After the App and scheduler smoke
tests pass and scheduled publishing is enabled, dispatch **Tests** on
`main` with `publish_release` selected. The workflow builds the wheel,
source archive and VSIX, runs the test matrix and security gate, and
publishes only a new version. It records SHA-256 checksums in `SHA256SUMS`
and refuses to reuse a tag targeting a different commit. Verify the release
tag points to the tested commit and download and check all three assets.

```sh
gh release download v0.3.0 --repo buurosaaqi-dev/ActionReady --dir actionready-v0.3.0
cd actionready-v0.3.0
sha256sum --check SHA256SUMS
python -m twine check *.whl *.tar.gz
```

## Publish downstream

- **PyPI.** Confirm the `actionready` name is available or owned by you.
  Configure a PyPI Trusted Publisher with owner `buurosaaqi-dev`, repository
  `ActionReady`, workflow `publish-pypi.yml` and environment `pypi`. In the
  repository, configure this environment to allow `main` only. Dispatch
  **Publish to PyPI** from `main` with the GitHub release tag. Verify the
  PyPI release and compare the downloaded files with the GitHub digests.
- **GitHub Marketplace.** Use **Publish this Action to the GitHub
  Marketplace** from the reviewed release. Confirm the action name, categories
  and developer agreement. Verify the public listing before announcing it.
- **VS Code Marketplace.** Verify ownership of publisher `buurosaaqi-dev`.
  Install and review the packaged VSIX, then upload that VSIX through the
  publisher portal. Verify the published extension identifier and version.
- **Docker distribution.** Build from the release tag, scan the image and
  run the offline demo using the documented read-only mount. If distributing
  through a registry, publish only with an authorized owner account and
  record the image digest for users.

See [rollback and recovery](operations.md#backup-recovery-and-rollback).
