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

## Trust boundaries

Inputs can be adversarial. The scanner accepts regular non-symlink workflow files in a stable checkout, rejects unsupported YAML constructs, and never evaluates workflow expressions, executes commands or fetches remote repositories. The HTML exporter escapes report fields and uses a restrictive content security policy. CI should run without secrets on untrusted contributions; dependency installation is separate from the offline scan.

Known gaps: no protection against concurrent filesystem mutations, no complete expression/data-flow analysis, no remote identity verification, no source-line mapping, and no transitive lockfile resolution. An advisory or missing finding is not a security verdict. See [official lockfile concepts](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles).
