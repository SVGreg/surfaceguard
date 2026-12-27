"""Tests for scripts/pr-green.sh, run against a fake `gh` (no network).

The fake `gh pr checks` always exits 0, which is what the real one does for a
cancelled check, so every refusal below comes from the script's own decision.
The fake `gh pr view` applies the script's real --jq filter with jq.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "pr-green.sh"

FAKE_GH = """#!/usr/bin/env bash
if [ "$2" = checks ]; then exit 0; fi
[ -f "$ROLLUP" ] || exit 1
while [ $# -gt 0 ]; do
  if [ "$1" = --jq ]; then exec jq -r "$2" "$ROLLUP"; fi
  shift
done
exit 1
"""


def run_check(conclusion, status="COMPLETED", name="job"):
    return {"__typename": "CheckRun", "name": name, "status": status, "conclusion": conclusion}


def status(state):
    return {"__typename": "StatusContext", "context": "external", "state": state}


class PRGreen(unittest.TestCase):
    def gate(self, checks, args=("1",)):
        with tempfile.TemporaryDirectory() as tmp:
            gh = Path(tmp, "gh")
            gh.write_text(FAKE_GH)
            gh.chmod(0o755)
            rollup = Path(tmp, "rollup.json")
            if checks is not None:
                rollup.write_text(json.dumps({"statusCheckRollup": checks}))
            env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}", ROLLUP=str(rollup))
            return subprocess.run([str(SCRIPT), *args], env=env, capture_output=True, text=True)

    def test_passed_and_skipped_are_green(self):
        r = self.gate([run_check("SUCCESS"), run_check("SKIPPED"), status("SUCCESS")])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("3 checks", r.stdout)

    def test_cancelled_is_refused_and_named(self):
        # PR #481: one macOS job never got a runner.
        r = self.gate([run_check("SUCCESS"), run_check("CANCELLED", name="install on macos")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("install on macos", r.stderr)

    def test_every_other_conclusion_is_refused(self):
        for c in ("FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE",
                  "STALE", "NEUTRAL", "SOMETHING_NEW", "", None):
            with self.subTest(conclusion=c):
                self.assertEqual(self.gate([run_check("SUCCESS"), run_check(c)]).returncode, 1)

    def test_unfinished_is_refused(self):
        for s in ("QUEUED", "IN_PROGRESS", "WAITING"):
            with self.subTest(status=s):
                self.assertEqual(self.gate([run_check("", status=s)]).returncode, 1)

    def test_commit_status_not_success_is_refused(self):
        for s in ("PENDING", "FAILURE", "ERROR"):
            with self.subTest(state=s):
                self.assertEqual(self.gate([status(s)]).returncode, 1)

    def test_no_checks_is_refused(self):
        self.assertEqual(self.gate([]).returncode, 1)

    def test_api_failure_is_refused(self):
        self.assertEqual(self.gate(None).returncode, 1)

    def test_usage(self):
        self.assertEqual(self.gate([], args=()).returncode, 3)


if __name__ == "__main__":
    unittest.main()
