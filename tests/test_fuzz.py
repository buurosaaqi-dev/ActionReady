"""Deterministic bounded parser mutation tests against synthetic data."""
import json
from pathlib import Path
import random
import tempfile
import unittest

from actionready.scanner import scan
from actionready.reports import html_report, sarif

SEEDS = [
    b"on: push\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n",
    b"on: [push, pull_request]\njobs: {test: {steps: [{run: echo synthetic}]}}\n",
    b"on: push\njobs: {}\n",
    b"on: &event push\njobs: {test: *event}\n",
    b"on: push\njobs: {test: {steps: [null, {}]}}\n",
]
LOCK_SEED = b"version: v0.0.3\nworkflows: {}\ndependencies: {}\n"

def mutate(rng, seed):
    data = bytearray(seed)
    for _ in range(rng.randint(1, 8)):
        pos = rng.randrange(len(data) + 1)
        op = rng.randrange(3)
        if op == 0 and pos < len(data):
            del data[pos:pos + rng.randint(1, 8)]
        elif op == 1 and pos < len(data):
            data[pos] = rng.randrange(256)
        else:
            data[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
    return bytes(data)

class FuzzTests(unittest.TestCase):
    def test_deterministic_mutations(self):
        rng = random.Random(20261128)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            folder = root / ".github/workflows"
            folder.mkdir(parents=True)
            workflow = folder / "test.yml"
            lockfile = folder / "actions.lock"
            for case in range(1200):
                if case % 3 == 0:
                    workflow.write_bytes(SEEDS[0])
                    lockfile.write_bytes(mutate(rng, LOCK_SEED))
                else:
                    workflow.write_bytes(mutate(rng, rng.choice(SEEDS)))
                    lockfile.write_bytes(LOCK_SEED)
                with self.subTest(case=case):
                    report = scan(root, "public")
                    json.dumps(report.to_dict(), ensure_ascii=True)
                    json.dumps(sarif(report), ensure_ascii=True)
                    html_report(report).encode("utf-8")
                    self.assertLessEqual(len(report.findings), 10000)

if __name__ == "__main__":
    unittest.main()
