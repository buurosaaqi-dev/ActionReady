# Architecture

```mermaid
flowchart TD
    A[Local checkout] --> B[Bounded safe YAML parser]
    B --> C[Scanner and policy checks]
    D[Lockfile structure] --> C
    C --> E[Finding and Report models]
    E --> F[CLI text and JSON]
    E --> G[SARIF 2.1.0]
    E --> H[Static HTML]
```

- `parser.py`: safe YAML loader with duplicate key, alias, size and depth limits.
- `models.py`: report and finding data contract.
- `lockfile.py`: offline structural checks for the documented v0.0.3 schema and direct references.
- `scanner.py`: workflow inventory and rule evaluation; no execution of input code.
- `reports.py`: SARIF and escaped inert HTML.
- `cli.py`: input validation, output selection and exit thresholds.
- `github_api.py`: bounded GitHub.com REST requests, App JWTs and installation credentials.
- `github_app.py`: installation discovery, workflow snapshot staging and GitHub Checks. It passes a private temporary directory with regular workflow and lock files to the same scanner. See the [GitHub App deployment guide](github-app.md).

## Trust boundaries

Inputs can be adversarial. The scanner accepts regular non-symlink workflow files in a stable checkout, rejects unsupported YAML constructs, and never evaluates workflow expressions, executes commands or fetches remote repositories. The HTML exporter escapes report fields and uses a restrictive content security policy. CI should run without secrets on untrusted contributions; dependency installation is separate from the offline scan.

Known gaps: no protection against concurrent filesystem mutations, no complete expression/data-flow analysis, no remote identity verification, no source-line mapping, and no transitive lockfile resolution. An advisory or missing finding is not a security verdict. See [official lockfile concepts](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles).

## Additional hardening

Composite action Python invocations use isolated mode and a runner temporary working directory to avoid accidental import of modules from the scanned checkout. The scanner caps aggregate workflow bytes at 32 MiB, findings at 10,000 and reported logical locations at 1,024 characters; reaching a scan budget marks the report incomplete. Invalid Unicode scalar values or filenames are rejected. The scanner still assumes a stable filesystem and a trusted interpreter and installed dependencies.
