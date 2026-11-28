# Security policy

ActionReady is alpha software. Report vulnerabilities through GitHub private vulnerability reporting if enabled; otherwise request a private contact channel without posting exploit details or credentials publicly. Use a minimal synthetic reproduction.

The CLI scanner is read-only and offline. The App uses the same scanner on snapshots read from GitHub, with a separate token for each installation. See the [trust boundaries](docs/architecture.md#trust-boundaries) and [incident response instructions](docs/operations.md#incident-response).

Prefer a reviewed release at v0.2.1 or later. CI runs dependency advisory checks, bounded synthetic input testing, built-image vulnerability scanning and working-tree secret scanning. The container inventory includes unfixed findings. For deployment, retain the latest security-gate artifact and review the [container advisory procedure](docs/operations.md#dependency-updates-and-container-advisories).
