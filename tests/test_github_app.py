"""Unit and integration tests. GitHub HTTP responses are mocked in this suite."""

import base64
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from actionready import github_api, github_app
from actionready.github_api import APIError, AppAuth, GitHubAPI, GitHubError, Installation, RunLimit
from actionready.models import Finding, Report

APP_ID = github_app.APP_ID
APP_BEARER = "synthetic-app-bearer"
INSTALL_BEARER = "synthetic-installation-bearer"
REPO = "/repos/example/installed"
HEAD = "a" * 40
ROOT = "b" * 40
GITHUB = "c" * 40
WORKFLOWS = "d" * 40
WORKFLOW = "e" * 40
LOCK = "f" * 40
NEXT = '<https://api.github.com/next?page=2>; rel="next"'
BASE_TIME = 1_800_000_000


class Clock:
    def __init__(self):
        self.now = 0
        self.sleeps = []

    def wall(self):
        return BASE_TIME + self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def api(self, send):
        return GitHubAPI(send=send, clock=lambda: self.now, wall_clock=self.wall, sleep=self.sleep)


class FixtureAuth:
    app_id = APP_ID

    def token(self):
        return APP_BEARER


def token_response(token=INSTALL_BEARER, ttl=3600):
    return {"token": token, "expires_at": datetime.fromtimestamp(BASE_TIME + ttl, timezone.utc).isoformat()}


def tree(oid, entries, *, truncated=False):
    return {"sha": oid, "tree": entries, "truncated": truncated}


def entry(name, oid, *, mode="040000", size=None):
    return {
        "path": name, "sha": oid, "mode": mode,
        "type": "tree" if mode == "040000" else "blob", "size": size,
    }


def blob(oid, content):
    return {"sha": oid, "size": len(content), "encoding": "base64",
            "content": base64.encodebytes(content).decode("ascii")}


def response(data=None, *, status=200, headers=None):
    return status, headers or {}, json.dumps(data).encode() if data is not None else b""


class GitHubFixture:
    """Strict mock of the App, installation, Git data and Check endpoints."""

    def __init__(self, workflow=b"on: push\njobs: {}\n", branch="main", other_repos=()):
        self.calls = []
        self.workflow = workflow
        self.lock = b"""version: v0.0.3
workflows:
  .github/workflows/ci.yml:
    - owner/action@v1
dependencies:
  owner/action@v1:
    ref: v1
    commit: sha1-1234567890123456789012345678901234567890
    owner_id: 42
    repo_id: 43
"""
        self.branch = branch
        self.clock = Clock()
        self.api = self.clock.api(self.send)
        self.override = {}
        self.check_runs = []
        self.repo_page = []
        self.repositories = [
            {"id": 12, "full_name": "example/archived", "archived": True},
            *other_repos,
            {"id": 13, "full_name": "example/installed", "default_branch": branch, "visibility": "public"},
        ]
        self.trees = {
            ROOT: tree(ROOT, [entry(".github", GITHUB), entry("another-directory", "0" * 40)]),
            GITHUB: tree(GITHUB, [entry("workflows", WORKFLOWS)]),
            WORKFLOWS: tree(WORKFLOWS, [
                entry("ci.yml", WORKFLOW, mode="100755", size=len(workflow)),
                entry("actions.lock", LOCK, mode="100644", size=len(self.lock)),
                entry("unrelated.sh", "1" * 40, mode="100755", size=10),
                entry("nested", "2" * 40),
            ]),
        }

    def send(self, method, url, headers, payload, timeout):
        split = urlsplit(url)
        route = split.path
        query = parse_qs(split.query)
        body = json.loads(payload) if payload else None
        self.calls.append((method, route, query, body, headers["Authorization"]))
        expected = APP_BEARER if route.startswith("/app/") else INSTALL_BEARER
        if headers["Authorization"] != "Bearer " + expected:
            raise AssertionError("Credential sent outside its scope.")
        if (method, route) in self.override:
            return self.override[method, route]
        if (method, route) == ("GET", "/app/installations"):
            if query["page"] == ["1"]:
                return response([{"id": 98, "suspended_at": "suspended"}], headers={"Link": NEXT})
            return response([{"id": 99, "suspended_at": None}])
        if (method, route) == ("POST", "/app/installations/99/access_tokens"):
            return response(token_response(), status=201)
        if (method, route) == ("DELETE", "/installation/token"):
            return response(status=204)
        if (method, route) == ("GET", "/installation/repositories"):
            if self.repo_page and query["page"] == ["1"]:
                return response({"repositories": self.repo_page}, headers={"Link": NEXT})
            return response({"repositories": self.repositories})
        if (method, route) == ("GET", f"{REPO}/git/ref/heads/{github_app.quote(self.branch, safe='')}"):
            return response({"ref": f"refs/heads/{self.branch}", "object": {"type": "commit", "sha": HEAD}})
        if (method, route) == ("GET", f"{REPO}/git/commits/{HEAD}"):
            return response({"sha": HEAD, "tree": {"sha": ROOT}})
        if method == "GET" and route.startswith(f"{REPO}/git/trees/"):
            return response(self.trees[route.rsplit("/", 1)[1]])
        if (method, route) == ("GET", f"{REPO}/git/blobs/{WORKFLOW}"):
            return response(blob(WORKFLOW, self.workflow))
        if (method, route) == ("GET", f"{REPO}/git/blobs/{LOCK}"):
            return response(blob(LOCK, self.lock))
        if (method, route) == ("GET", f"{REPO}/commits/{HEAD}/check-runs"):
            return response({"check_runs": self.check_runs})
        if method in ("POST", "PATCH") and route.startswith(f"{REPO}/check-runs"):
            return response({"id": 574}, status=201 if method == "POST" else 200)
        raise AssertionError(f"Unexpected fixture request {method} {route}")

    def run(self, **kwargs):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = github_app.run_scan(self.api, FixtureAuth(), **kwargs)
        return result, output.getvalue()

    def writes(self):
        return [(method, path, data) for method, path, _, data, _ in self.calls
                if method in ("POST", "PATCH") and "/check-runs" in path]


class AuthenticationTests(unittest.TestCase):
    def test_jwt_signature_and_refresh(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()).decode()
        clock = Clock()
        auth = AppAuth(APP_ID, pem, clock=clock.wall)
        jwt = auth.token()
        header, claims, signature = jwt.split(".")

        def decode(part):
            return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

        self.assertEqual(json.loads(decode(header))["alg"], "RS256")
        self.assertEqual(json.loads(decode(claims)), {
            "iss": str(APP_ID), "iat": BASE_TIME - 60, "exp": BASE_TIME + 480,
        })
        key.public_key().verify(decode(signature), f"{header}.{claims}".encode(),
                                padding.PKCS1v15(), hashes.SHA256())
        self.assertEqual(auth.token(), jwt)
        clock.sleep(420)
        self.assertNotEqual(auth.token(), jwt)

    def test_installation_refreshes_on_expiry_and_one_unauthorized_response(self):
        clock = Clock()
        calls = []
        results = [
            response(token_response("first", ttl=180)),
            response({}),
            response(token_response("second")),
            response(status=401),
            response(token_response("third")),
            response({}),
            response(status=204),
        ]

        def send(method, path, headers, payload, timeout):
            calls.append((method, path, headers["Authorization"]))
            return results.pop(0)

        installation = Installation(clock.api(send), FixtureAuth(), 99, publish=True)
        installation.get("/installation/repositories")
        clock.sleep(121)
        installation.get("/installation/repositories")
        installation.close()
        self.assertEqual([bearer for _, _, bearer in calls], [
            f"Bearer {APP_BEARER}", "Bearer first", f"Bearer {APP_BEARER}", "Bearer second",
            f"Bearer {APP_BEARER}", "Bearer third", "Bearer third",
        ])
        self.assertEqual(calls[-1][:2], ("DELETE", "/installation/token"))

    def test_missing_or_invalid_key_never_falls_back_or_prints_input(self):
        for secret in ("", "sensitive-invalid-key"):
            with self.subTest(secret_set=bool(secret)), patch.dict(
                os.environ, {"ACTIONREADY_APP_PRIVATE_KEY": secret, "GH_TOKEN": "another-sensitive-value"},
            ), redirect_stderr(io.StringIO()) as output:
                self.assertEqual(github_app.main(["--dry-run"]), 1)
                self.assertNotIn("sensitive", output.getvalue())
                self.assertNotIn("ACTIONREADY_APP_PRIVATE_KEY", os.environ)


class TransportTests(unittest.TestCase):
    def test_retry_after_and_pacing_between_writes(self):
        clock = Clock()
        call_times = []
        outcomes = iter([response(status=429, headers={"Retry-After": "3"}), response(), response()])

        def send(*args):
            call_times.append(clock.now)
            return next(outcomes)

        api = clock.api(send)
        api.request("POST", "/check-runs", "token")
        api.request("PATCH", "/check-runs/1", "token")
        self.assertEqual(call_times, [0, 3, 4])

    def test_primary_limit_stops_without_unsafe_retry(self):
        clock = Clock()
        api = clock.api(lambda *args: response(
            status=403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(BASE_TIME + 3600)},
        ))
        with self.assertRaises(RunLimit):
            api.request("GET", "/app/installations", "token")
        self.assertEqual(api.requests, 1)
        self.assertFalse(clock.sleeps)

    def test_secondary_limit_and_safe_transient_retry(self):
        clock = Clock()
        results = iter([response({"message": "secondary rate limit"}, status=403), response(status=503),
                        response({"ok": True})])
        api = clock.api(lambda *args: next(results))
        self.assertEqual(api.request("GET", "/app/installations", "token")[0], {"ok": True})
        self.assertEqual(clock.sleeps, [60, 2])

    def test_ambiguous_post_does_not_retry_or_echo_response(self):
        clock = Clock()
        api = clock.api(lambda *args: response({"message": "secret"}, status=503))
        with self.assertRaisesRegex(APIError, "^GitHub returned HTTP 503"):
            api.request("POST", "/check-runs", "token")
        self.assertEqual(api.requests, 1)

    def test_redirect_is_not_followed_and_pagination_does_not_use_link_target(self):
        clock = Clock()
        targets = []
        outcomes = iter([
            response([1], headers={"Link": '<https://untrusted.example/leak>; rel="next"'}),
            response([2]),
            response(status=302, headers={"Location": "https://untrusted.example/leak"}),
        ])

        def send(method, path, *args):
            targets.append(path)
            return next(outcomes)

        api = clock.api(send)
        self.assertEqual(list(api.pages(lambda path: api.request("GET", path, "token"), "/list")), [1, 2])
        with self.assertRaises(APIError):
            api.request("GET", "/redirect", "token")
        self.assertEqual(targets, ["/list?per_page=100&page=1", "/list?per_page=100&page=2", "/redirect"])

    def test_budgets_and_malformed_json_fail_closed(self):
        clock = Clock()
        api = clock.api(lambda *args: (200, {}, b"x" * 101))
        with patch.object(github_api, "MAX_RESPONSE_BYTES", 100):
            with self.assertRaisesRegex(GitHubError, "response size"):
                api.request("GET", "/oversized", "token")
        with self.assertRaisesRegex(GitHubError, "Invalid GitHub JSON"):
            api.request("GET", "/malformed", "token")
        with patch.object(github_api, "MAX_REQUESTS", 2):
            with self.assertRaisesRegex(RunLimit, "request budget"):
                api.request("GET", "/cap", "token")
        api = clock.api(lambda *args: response([], headers={"Link": NEXT}))
        with self.assertRaisesRegex(GitHubError, "pagination limit"):
            list(api.pages(lambda path: api.request("GET", path, "token"), "/list", limit=2))
        clock.sleep(github_api.RUN_SECONDS)
        with self.assertRaisesRegex(RunLimit, "time budget"):
            api.request("GET", "/cap", "token")


class MockedGitHubIntegrationTests(unittest.TestCase):
    def test_discovers_scans_and_reports_same_sha_without_running_content(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "executed"
            workflow = f"""on: push
permissions: write-all
jobs:
  ci:
    steps:
      - uses: owner/action@v1
      - run: touch '{marker.as_posix()}'
""".encode()
            fixture = GitHubFixture(workflow, branch="feature/ci")
            fixture.repo_page = [{"id": 12, "full_name": "example/archived", "archived": True}]
            fixture.repositories = fixture.repositories[1:]
            code, output = fixture.run(publish=True)
            self.assertFalse(marker.exists())
        self.assertEqual(code, 0, output)
        self.assertIn("repositories 2, scanned 1, skipped 1, checks 1", output)
        [(method, route, payload)] = fixture.writes()
        self.assertEqual((method, route, payload["head_sha"]), ("POST", REPO + "/check-runs", HEAD))
        self.assertEqual(payload["conclusion"], "neutral")  # Explicit write-all warning
        summary = payload["output"]["summary"]
        self.assertIn("AR202", summary)
        self.assertIn("AR303", summary)  # Existing scanner used the staged lockfile
        self.assertNotIn("touch", summary)
        self.assertNotIn("installed", output)
        self.assertNotIn(INSTALL_BEARER, output)
        token_call = next(call for call in fixture.calls if call[1].endswith("/access_tokens"))
        self.assertEqual(token_call[3], {"permissions": {"contents": "read", "checks": "write"}})

    def test_updates_only_its_own_check(self):
        fixture = GitHubFixture()
        matching = {"id": 22, "app": {"id": APP_ID}, "name": github_app.CHECK_NAME,
                    "external_id": github_app.CHECK_ID, "head_sha": HEAD}
        fixture.check_runs = [
            dict(matching, id=20, app={"id": 1}),
            dict(matching, id=21, head_sha=ROOT),
            matching,
        ]
        code, output = fixture.run(publish=True)
        self.assertEqual(code, 0, output)
        [(method, route, payload)] = fixture.writes()
        self.assertEqual((method, route), ("PATCH", REPO + "/check-runs/22"))
        self.assertNotIn("head_sha", payload)
        self.assertEqual(payload["conclusion"], "success")

    def test_dry_run_targets_only_authorized_repository_and_reduces_permissions(self):
        fixture = GitHubFixture()
        code, output = fixture.run(publish=False, target="Example/Installed", installation_id=99)
        self.assertEqual(code, 0, output)
        self.assertEqual(fixture.writes(), [])
        self.assertFalse(any("check-runs" in call[1] for call in fixture.calls))
        self.assertEqual(fixture.calls[2][3], {"permissions": {"contents": "read"}})
        fixture = GitHubFixture()
        code, output = fixture.run(publish=False, target="other/unauthorized")
        self.assertEqual(code, 1)
        self.assertIn("not enumerated", output)
        self.assertFalse(any("/repos/" in call[1] for call in fixture.calls))

    def test_empty_repo_is_skipped_but_authorization_errors_remain_visible(self):
        fixture = GitHubFixture(other_repos=[
            {"id": 14, "full_name": "example/empty", "default_branch": "main"},
            {"id": 15, "full_name": "example/inaccessible", "default_branch": "main"},
        ])
        fixture.override[("GET", "/repos/example/empty/git/ref/heads/main")] = response(status=409)
        fixture.override[("GET", "/repos/example/inaccessible/git/ref/heads/main")] = response(
            {"message": "private-workflow-contents"}, status=404,
        )
        code, output = fixture.run(publish=True)
        self.assertEqual(code, 1)
        self.assertIn("repository ID 15: GitHub returned HTTP 404.", output)
        self.assertIn("scanned 1, skipped 2, checks 1", output)
        self.assertNotIn("private-workflow-contents", output)
        self.assertNotIn("inaccessible", output)

    def test_missing_workflows_yields_neutral_completed_check(self):
        fixture = GitHubFixture()
        fixture.trees[GITHUB] = tree(GITHUB, [])
        code, output = fixture.run(publish=True)
        self.assertEqual(code, 0, output)
        self.assertEqual(fixture.writes()[0][2]["conclusion"], "neutral")
        self.assertIn("No workflow files found", fixture.writes()[0][2]["output"]["summary"])

    def test_oversized_symlink_traversal_and_truncated_tree_are_never_downloaded(self):
        invalid_trees = (
            tree(WORKFLOWS, [entry("oversized.yml", WORKFLOW, mode="100644", size=github_app.MAX_BYTES + 1)]),
            tree(WORKFLOWS, [entry("link.yml", WORKFLOW, mode="120000", size=3)]),
            tree(WORKFLOWS, [entry("../escape.yml", WORKFLOW, mode="100644", size=3)]),
            tree(WORKFLOWS, [entry(r"..\escape.yml", WORKFLOW, mode="100644", size=3)]),
            tree(WORKFLOWS, [entry("aux.yml", WORKFLOW, mode="100644", size=3)]),
            tree(WORKFLOWS, [], truncated=True),
        )
        for invalid in invalid_trees:
            with self.subTest(tree=invalid):
                fixture = GitHubFixture()
                fixture.trees[WORKFLOWS] = invalid
                code, output = fixture.run(publish=True)
                self.assertEqual(code, 1, output)
                self.assertFalse(any("/git/blobs/" in call[1] for call in fixture.calls))
                self.assertEqual(fixture.writes()[0][2]["conclusion"], "neutral")
                self.assertIn("Scan incomplete", fixture.writes()[0][2]["output"]["summary"])

    def test_file_count_and_aggregate_limit_apply_before_blob_fetch(self):
        for limit, value in (("MAX_TOTAL_BYTES", 1), ("MAX_WORKFLOWS", 0)):
            with self.subTest(limit=limit), patch.object(github_app, limit, value):
                fixture = GitHubFixture()
                code, output = fixture.run(publish=True)
                self.assertEqual(code, 1, output)
                self.assertFalse(any("/git/blobs/" in call[1] for call in fixture.calls))

    def test_symlinked_parent_rejected_and_invalid_yaml_kept_incomplete(self):
        fixture = GitHubFixture()
        fixture.trees[ROOT] = tree(ROOT, [entry(".github", GITHUB, mode="120000", size=3)])
        self.assertEqual(fixture.run(publish=True)[0], 1)
        self.assertFalse(any(call[1].endswith(GITHUB) for call in fixture.calls))
        fixture = GitHubFixture(b"on: push\njobs: !!python/object/apply:os.system ['exit 42']\n")
        self.assertEqual(fixture.run(publish=True)[0], 1)
        summary = fixture.writes()[0][2]["output"]["summary"]
        self.assertIn("Workflow could not be safely parsed", summary)
        self.assertNotIn("os.system", summary)

    def test_check_output_bounds_and_escapes_untrusted_filenames(self):
        name = ".github/workflows/`<a>@example[link]\n\u202e" + "x" * 700
        result = github_app.check_report(Report(1, [
            Finding("AR201", "info", name, "arbitrary-workflow-key", "Message.", "Guidance."),
        ] * 1000))
        summary = result["output"]["summary"]
        self.assertLess(len(summary), 31_000)
        for raw in ("<a>", "@example", "[link]", "\u202e", "arbitrary-workflow-key"):
            self.assertNotIn(raw, summary)
        self.assertIn("of 1000 findings", summary)


if __name__ == "__main__":
    unittest.main()
