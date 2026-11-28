# Opt-in ActionReady pilot

Recruit up to five independent maintainers after the live App deployment
smoke tests. Use one explicitly selected repository per participant and leave
branch protections unchanged. Start with the local synthetic demo to show
what a finding looks like. Ask permission before discussing a real repository.

Share this invitation through an existing opt-in community channel. Wait
for maintainers to volunteer before initiating individual contact.

> ActionReady reviews GitHub Actions workflows and posts an advisory Check.
> We are looking for five independent maintainers to try it with one repository
> they administer. The scanner reads workflow files and never runs them.
> If you are interested, follow the installation guide, then tell us whether
> setup worked and whether the Check helped you decide what to review.

## Candidates for voluntary participation

Read-only review of public default-branch workflow snapshots on November 28,
2026. Source code was retrieved as Git data. No workflows were executed.
These are audit prompts for willing maintainers and do not establish a
vulnerability or effective GitHub policy.

| Project | Snapshot and possible review |
| --- | --- |
| pre-commit | Review explicit token permissions and direct mutable references in CI. [Snapshot](https://github.com/pre-commit/pre-commit/tree/ba5c4209a6d561b0dff5db24620778d2133d068e/.github/workflows) |
| pre-commit-hooks | Check the workflow's needed token scopes and whether its two mutable references are intentional. [Snapshot](https://github.com/pre-commit/pre-commit-hooks/tree/cc3b3aa750dede728c7b218135ccb7d4fe36a59f/.github/workflows) |
| PyPA build | Compare lockfile format and direct references against the official extension before interpreting unpinned-reference hints. This also tests ActionReady's supported lockfile schema. [Snapshot](https://github.com/pypa/build/tree/9544029cc5e343bd81f53c6f7b1d835280134474/.github/workflows) |
| HTTPX | Review workflow-level permissions and whether direct references should be pinned. [Snapshot](https://github.com/encode/httpx/tree/e347fb5e93b91f7cf63a575f595f33db8d90fe20/.github/workflows) |
| Click | The scanner found lockfile adoption hints. Ask whether those hints add value in a project already pinning direct references. [Snapshot](https://github.com/pallets/click/tree/08b803cf32ceb2ae6a772c62d5da42757a897d44/.github/workflows) |
| Twine | Optional alternate for evaluating lockfile adoption guidance with pinned release workflows. [Snapshot](https://github.com/pypa/twine/tree/ecad921d4a44091bf01d5b9ec8833d51bfdf58eb/.github/workflows) |

## Feedback and evidence

Participants can use the [pilot feedback form](https://github.com/buurosaaqi-dev/ActionReady/issues/new?template=pilot_feedback.yml)
or an agreed private channel. Ask whether they saw their first Check, whether
permissions and cadence were clear, whether a finding was actionable, and
whether they revoked access successfully. Collect elapsed time buckets if
participants choose to share them. Keep public metrics aggregate, minimize
retained data and omit repository names and personal identifiers from the
summary. Count only consenting self-reported installations or evidence
participants voluntarily share. GitHub stars and traffic are separate from
verified installations.

No pilot participants or adoption metrics have been verified yet. These
public source reviews are preparation for the pilot.
