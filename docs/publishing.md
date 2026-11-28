# Maintainer publishing checklist

- GitHub release: v0.2.0, only after CI passes; review generated assets.
- GitHub Marketplace: edit the release and select Publish this Action to the GitHub Marketplace, accept the developer agreement if required, and choose appropriate categories.
- PyPI: verify that the project name actionready is available or owned by you. Register a pending Trusted Publisher with owner buurosaaqi-dev, repository ActionReady, workflow publish-pypi.yml and environment pypi. Configure the GitHub environment with main-only deployments and reviewer protection if available. Run Publish to PyPI manually only after the release tag exists.
- Pages: Settings > Pages > Deploy from a branch > main > /docs > Save. Check the live site after deployment.
- VS Code: install and review the VSIX from a trusted release, test in VS Code, then register your publisher and upload through the official Marketplace. No publisher account is assumed.
- Code scanning: inspect the ActionReady Code Scanning workflow and Security > Code scanning. Do not claim hosted ingestion until processing succeeds.
- Community: invite willing users to try the scanner, keep bug reports synthetic, and use feedback to improve false positives. Do not manufacture downloads or stars.
