# Contributing

Open an issue describing a real workflow readiness problem, including a minimal synthetic reproduction, the relevant official policy documentation, and expected behavior. Never include secrets, private workflow content, or live customer data.

For a change: create a branch, add a focused regression test, run `python -m unittest discover -s tests -v`, update documentation, and submit a pull request. Prefer conservative, explainable checks and distinguish local evidence from assumptions about hosted policies. Never add automatic workflow execution or policy changes to the scanner.
