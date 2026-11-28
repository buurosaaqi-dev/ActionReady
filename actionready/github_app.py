"""Run the ActionReady scanner on snapshots from GitHub App installations."""

import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.parse import quote, urlencode

from .github_api import (
    APIError, AppAuth, GitHubAPI, GitHubError, Installation, InstallationUnavailable, InvalidResponse, RunLimit,
    as_list, as_object, positive_id,
)
from .models import Finding, Report
from .parser import MAX_BYTES
from .scanner import MAX_TOTAL_BYTES, MAX_WORKFLOWS, SHA, scan

APP_ID = 5962466
CHECK_NAME = "ActionReady / Workflow Readiness"
CHECK_ID = "actionready-workflow-readiness-v1"
REPO_NAME = re.compile(r"[a-zA-Z0-9-]{1,39}/[a-zA-Z0-9_.-]{1,100}")
RESERVED_NAME = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])")
FILE_MODES = {"100644", "100755"}
LEVEL_ORDER = {"error": 0, "warning": 1, "info": 2}
FINDING_CONTEXT = {
    "AR000": "Analysis incomplete",
    "AR101": "Potential policy impact",
    "AR102": "Potential security risk",
    "AR303": "Direct lock entry observed",
    "AR304": "Lockfile review required",
}


class SnapshotError(GitHubError):
    """The selected commit cannot be staged safely for analysis."""


def repo_name(value):
    if (not isinstance(value, str) or not REPO_NAME.fullmatch(value)
            or value.split("/")[1] in (".", "..")):
        raise GitHubError("Invalid GitHub repository name.")
    return value


def sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise SnapshotError("Invalid Git object identifier.")
    return value.lower()


def head_commit(installation, repo, branch):
    if not isinstance(branch, str) or not branch or len(branch) > 1024:
        raise GitHubError("Invalid default branch.")
    try:
        encoded_branch = quote(branch, safe="")
    except UnicodeError:
        raise GitHubError("Invalid default branch.") from None
    try:
        ref, _ = installation.get(f"{repo}/git/ref/heads/{encoded_branch}")
    except APIError as exc:
        if exc.status == 409:  # GitHub returns Conflict for an empty Git repository.
            return None
        raise
    ref = as_object(ref)
    target = as_object(ref.get("object"))
    if ref.get("ref") != f"refs/heads/{branch}" or target.get("type") != "commit":
        raise GitHubError("GitHub did not resolve the exact default branch.")
    return sha(target.get("sha"))


def tree_entries(installation, repo, oid):
    data, _ = installation.get(f"{repo}/git/trees/{oid}")
    tree = as_object(data)
    if sha(tree.get("sha")) != oid or tree.get("truncated") is not False:
        raise SnapshotError("GitHub returned an incomplete Git tree.")
    return [as_object(entry) for entry in as_list(tree.get("tree"))]


def find_directory(installation, repo, oid, dirname):
    matches = [entry for entry in tree_entries(installation, repo, oid) if entry.get("path") == dirname]
    if not matches:
        return None
    entry = matches[0]
    if len(matches) != 1 or entry.get("type") != "tree" or entry.get("mode") != "040000":
        raise SnapshotError("Workflow directory is not a regular Git tree.")
    return sha(entry.get("sha"))


def read_blob(installation, repo, oid, size):
    data, _ = installation.get(f"{repo}/git/blobs/{oid}")
    blob = as_object(data)
    if (sha(blob.get("sha")) != oid or blob.get("encoding") != "base64"
            or type(blob.get("size")) is not int or blob["size"] != size):
        raise SnapshotError("GitHub returned unexpected workflow blob metadata.")
    encoded = blob.get("content")
    if not isinstance(encoded, str):
        raise SnapshotError("GitHub returned invalid workflow blob content.")
    encoded = encoded.replace("\n", "")
    if len(encoded) != 4 * ((size + 2) // 3):
        raise SnapshotError("GitHub returned unexpected workflow blob size.")
    try:
        content = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise SnapshotError("GitHub returned invalid workflow blob content.") from None
    if len(content) != size:
        raise SnapshotError("GitHub returned unexpected workflow blob size.")
    digest = hashlib.sha1(f"blob {size}\0".encode("ascii"), usedforsecurity=False)
    digest.update(content)
    if digest.hexdigest() != oid:
        raise SnapshotError("Workflow blob content does not match its Git object identifier.")
    return content


def stage_workflows(installation, repo, head, root):
    data, _ = installation.get(f"{repo}/git/commits/{head}")
    commit = as_object(data)
    if sha(commit.get("sha")) != head:
        raise SnapshotError("GitHub returned an unexpected commit.")
    github = find_directory(installation, repo, sha(as_object(commit.get("tree")).get("sha")), ".github")
    if github is None:
        return
    workflows = find_directory(installation, repo, github, "workflows")
    if workflows is None:
        return
    files = {}
    size_total = 0
    for entry in tree_entries(installation, repo, workflows):
        name = entry.get("path")
        if not isinstance(name, str):
            raise SnapshotError("Invalid workflow tree entry.")
        if name != "actions.lock" and not name.endswith((".yml", ".yaml")):
            continue
        try:
            name_bytes = name.encode("utf-8")
        except UnicodeError:
            raise SnapshotError("Unsupported workflow filename.") from None
        if (len(name_bytes) > 255 or any(ord(c) < 32 or c in '\x7f/\\:<>"|?*' for c in name)
                or RESERVED_NAME.fullmatch(name.split(".", 1)[0].rstrip(" ")) or name in files):
            raise SnapshotError("Unsupported workflow filename.")
        if entry.get("type") != "blob" or entry.get("mode") not in FILE_MODES:
            raise SnapshotError("Workflow input is not a regular Git file.")
        size = entry.get("size")
        if type(size) is not int or not 0 <= size <= MAX_BYTES:
            raise SnapshotError("Workflow input exceeds the file size limit or has invalid size metadata.")
        size_total += size
        files[name] = (sha(entry.get("sha")), size)
        if size_total > MAX_TOTAL_BYTES or len(files) - ("actions.lock" in files) > MAX_WORKFLOWS:
            raise SnapshotError("Workflow snapshot exceeds the scan limits.")
    directory = root / ".github" / "workflows"
    directory.mkdir(parents=True)
    for name, (oid, size) in sorted(files.items()):
        content = read_blob(installation, repo, oid, size)
        with (directory / name).open("xb") as stream:
            stream.write(content)


def scan_commit(installation, repo, head, visibility):
    try:
        with TemporaryDirectory(prefix="actionready-") as directory:
            root = Path(directory)
            stage_workflows(installation, repo, head, root)
            return scan(root, visibility)
    except (SnapshotError, InvalidResponse, OSError) as exc:
        reason = "Could not stage the workflow snapshot." if isinstance(exc, OSError) else str(exc)
        return Report(0, [Finding("AR000", "error", ".github/workflows", "", reason,
                                  "Review the workflow files and scan limits.")], incomplete=True)


def _display_path(path):
    # A code span has no mentions or links. Keep Markdown/HTML delimiters,
    # control characters and invisible Unicode out of the rendered path.
    escapes = {ord(char): f"\\u{ord(char):04x}" for char in "`<>@&[]"}
    return json.dumps(path, ensure_ascii=True)[1:-1].translate(escapes)[:600]


def check_report(report):
    counts = Counter(finding.level for finding in report.findings)
    if report.incomplete:
        conclusion, state = "neutral", "Scan incomplete. Manual review required."
    elif not report.workflows:
        conclusion, state = "neutral", "No workflow files found."
    elif counts["error"]:
        conclusion, state = "failure", "Scan completed with errors."
    elif counts["warning"]:
        conclusion, state = "neutral", "Scan completed with warnings."
    else:
        conclusion, state = "success", "Scan completed."
    summary = [
        state,
        "",
        f"Workflows {report.workflows} · Errors {counts['error']} · Warnings {counts['warning']}"
        f" · Informational {counts['info']}",
        "",
        "Static analysis of this default-branch commit. Findings are advisory.",
    ]
    findings = sorted(report.findings, key=lambda finding: LEVEL_ORDER[finding.level])
    length = sum(len(line) + 1 for line in summary)
    shown = 0
    for finding in findings[:50]:
        context = FINDING_CONTEXT.get(finding.rule, "Observed configuration")
        row = (f"- **{finding.level.upper()} {finding.rule}** `{_display_path(finding.file)}` "
               f"— {context}. {finding.message} {finding.guidance}")
        if length + len(row) + 1 > 30_000:
            break
        summary.append(row)
        length += len(row) + 1
        shown += 1
    if shown < len(findings):
        summary.append(f"\nShowing {shown} of {len(findings)} findings.")
    return {
        "name": CHECK_NAME,
        "external_id": CHECK_ID,
        "status": "completed",
        "conclusion": conclusion,
        "output": {"title": "ActionReady workflow scan", "summary": "\n".join(summary)},
    }


def publish_check(api, installation, app_id, repo, head, report, *, skip_unchanged=False):
    query = urlencode({"check_name": CHECK_NAME, "app_id": app_id, "filter": "all"})
    path = f"{repo}/commits/{head}/check-runs?{query}"
    payload = check_report(report)
    for item in api.pages(installation.get, path, key="check_runs", limit=10):
        run = as_object(item)
        app = run.get("app")
        if (isinstance(app, dict) and type(app.get("id")) is int and app["id"] == app_id and run.get("name") == CHECK_NAME
                and run.get("external_id") == CHECK_ID and run.get("head_sha") == head):
            run_id = positive_id(run.get("id"))
            output = run.get("output")
            if (skip_unchanged and not report.incomplete and isinstance(output, dict)
                    and all(run.get(key) == payload[key] for key in ("status", "conclusion"))
                    and all(output.get(key) == value for key, value in payload["output"].items())):
                return False
            updated, _ = installation.request("PATCH", f"{repo}/check-runs/{run_id}", payload)
            if positive_id(as_object(updated).get("id")) != run_id:
                raise InvalidResponse("GitHub returned an unexpected Check run ID.")
            return True
    payload["head_sha"] = head
    created, _ = installation.request("POST", f"{repo}/check-runs", payload)
    if as_object(created).get("head_sha") != head:
        raise InvalidResponse("GitHub returned an unexpected Check commit.")
    positive_id(created.get("id"))
    return True


def run_scan(api, auth, *, publish, target=None, repository_id=None, installation_id=None,
             skip_unchanged=False):
    counts = Counter()

    def error(context, exc):
        counts["errors"] += 1
        print(f"ActionReady {context}: {exc}", file=sys.stderr)

    try:
        for item in api.pages(lambda path: api.request("GET", path, auth.token()), "/app/installations"):
            item = as_object(item)
            install_id = positive_id(item.get("id"))
            if item.get("suspended_at") is not None or installation_id not in (None, install_id):
                continue
            counts["installations"] += 1
            installation = Installation(api, auth, install_id, publish=publish)
            try:
                for item in api.pages(installation.get, "/installation/repositories", key="repositories"):
                    item = as_object(item)
                    name = item.get("full_name")
                    if target and (not isinstance(name, str) or name.lower() != target.lower()):
                        continue
                    if repository_id is not None and item.get("id") != repository_id:
                        continue
                    counts["repositories"] += 1
                    if item.get("archived") or item.get("disabled"):
                        counts["skipped"] += 1
                        continue
                    repo_id = positive_id(item.get("id"))
                    try:
                        repo = "/repos/" + repo_name(name)
                        head = head_commit(installation, repo, item.get("default_branch"))
                        if head is None:
                            counts["skipped"] += 1
                            continue
                        report = scan_commit(installation, repo, head, item.get("visibility", "unknown"))
                        counts["scanned"] += 1
                        counts["incomplete"] += report.incomplete
                        if publish:
                            changed = publish_check(api, installation, auth.app_id, repo, head, report,
                                                    skip_unchanged=skip_unchanged)
                            counts["checks" if changed else "unchanged"] += 1
                    except InstallationUnavailable:
                        raise
                    except GitHubError as exc:
                        error(f"repository ID {repo_id}", exc)
            except GitHubError as exc:
                error(f"installation ID {install_id}", exc)
            try:
                installation.close()
            except GitHubError:
                error(f"installation ID {install_id}", GitHubError("Could not revoke the installation token."))
    except (GitHubError, RunLimit) as exc:
        error("run", exc)
    if not counts["installations"]:
        error("run", GitHubError("No matching active GitHub App installations."))
    elif (target or repository_id is not None) and not counts["repositories"]:
        error("run", GitHubError("Requested repository was not enumerated by an active installation."))
    print("ActionReady GitHub App — " + ", ".join(
        f"{label} {counts[label]}" for label in
        ("installations", "repositories", "scanned", "skipped", "checks", "unchanged", "incomplete", "errors")
    ))
    return int(bool(counts["errors"] or counts["incomplete"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="scan without creating or updating Checks")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--repository", metavar="OWNER/REPO", help="restrict the scan to an installed repository")
    selection.add_argument("--repository-id", type=int, help="restrict the scan to an installed repository ID")
    parser.add_argument("--installation-id", type=int, help="restrict the scan to an active installation")
    parser.add_argument("--skip-unchanged", action="store_true", help="keep identical completed Checks")
    args = parser.parse_args(argv)
    private_key = os.environ.pop("ACTIONREADY_APP_PRIVATE_KEY", "")
    try:
        if args.repository:
            repo_name(args.repository)
        if args.installation_id is not None:
            positive_id(args.installation_id)
        if args.repository_id is not None:
            positive_id(args.repository_id)
        if not private_key:
            raise GitHubError("Set ACTIONREADY_APP_PRIVATE_KEY to the GitHub App private PEM.")
        auth = AppAuth(APP_ID, private_key)
    except GitHubError as exc:
        print(f"ActionReady: {exc}", file=sys.stderr)
        return 1
    finally:
        del private_key
    return run_scan(GitHubAPI(), auth, publish=not args.dry_run,
                    target=args.repository, repository_id=args.repository_id,
                    installation_id=args.installation_id, skip_unchanged=args.skip_unchanged)


if __name__ == "__main__":
    sys.exit(main())
