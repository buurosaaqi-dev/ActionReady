# Security policy

ActionReady is alpha software. Report vulnerabilities through GitHub private vulnerability reporting if enabled; otherwise request a private contact channel without posting exploit details or credentials publicly. Use a minimal synthetic reproduction.

The scanner is read-only and offline by design, but package installation and container builds can need network access. Avoid concurrent modification of scanned directories. Never treat a missing finding as proof of safety. See [trust boundaries and limitations](docs/architecture.md#trust-boundaries).
