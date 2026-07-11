"""CLI subprocess tests: check exit codes, explain trace, lint output."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VALID_POLICY = {
    "default": "deny",
    "rules": [
        {"id": "ok-tmp", "action": "allow", "priority": 10,
         "match": {"tool": "fs.*", "where": [
             {"field": "path", "op": "prefix", "value": "/tmp/"}]},
         "reason": "fs confined to /tmp"},
        {"id": "confirm-deploy", "action": "confirm", "priority": 5,
         "match": {"tool": "deploy.*"}, "reason": "human in the loop"},
        {"id": "sim-db", "action": "dry_run", "priority": 5,
         "match": {"tool": "db.*"}},
    ],
}

INVALID_POLICY = {
    "default": "deny",
    "rules": [
        {"id": "dup", "match": {"tool": "*", "where": [
            {"field": "x", "op": "startswith", "value": "y"}]},
         "action": "allow"},
        {"id": "dup", "match": {"tool": "*"}, "action": "block"},
    ],
}


def run_cli(*argv):
    return subprocess.run(
        [sys.executable, "-m", "toolgate"] + list(argv),
        cwd=REPO_ROOT, capture_output=True, text=True)


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.valid = os.path.join(cls._tmp.name, "policy.json")
        cls.invalid = os.path.join(cls._tmp.name, "bad_policy.json")
        with open(cls.valid, "w", encoding="utf-8") as fh:
            json.dump(VALID_POLICY, fh)
        with open(cls.invalid, "w", encoding="utf-8") as fh:
            json.dump(INVALID_POLICY, fh)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_check_allow_exit_0(self):
        r = run_cli("check", self.valid, "fs.rm", '{"path": "/tmp/x"}')
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["verdict"], "allow")
        self.assertEqual(out["rule_id"], "ok-tmp")
        self.assertEqual(out["reason"], "fs confined to /tmp")

    def test_check_deny_exit_1(self):
        r = run_cli("check", self.valid, "fs.rm", '{"path": "/etc/passwd"}')
        self.assertEqual(r.returncode, 1)
        out = json.loads(r.stdout)
        self.assertEqual(out["verdict"], "deny")

    def test_check_confirm_exit_3(self):
        r = run_cli("check", self.valid, "deploy.prod", '{"version": "1"}')
        self.assertEqual(r.returncode, 3)
        out = json.loads(r.stdout)
        self.assertEqual(out["verdict"], "confirm")
        self.assertEqual(out["rule_id"], "confirm-deploy")

    def test_check_dry_run_exit_0(self):
        r = run_cli("check", self.valid, "db.migrate", '{"rev": "abc"}')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["verdict"], "dry_run")

    def test_explain_prints_full_trace(self):
        r = run_cli("explain", self.valid, "fs.rm", '{"path": "/etc/passwd"}')
        self.assertEqual(r.returncode, 0, r.stderr)
        for rid in ("ok-tmp", "confirm-deploy", "sim-db"):
            self.assertIn(rid, r.stdout)
        self.assertIn("final verdict: deny", r.stdout)
        self.assertIn("-> False", r.stdout)  # failing predicate detail

    def test_lint_invalid_policy_exit_1_prints_each_problem(self):
        r = run_cli("lint", self.invalid)
        self.assertEqual(r.returncode, 1)
        self.assertIn("unknown op", r.stdout)
        self.assertIn("'startswith'", r.stdout)
        self.assertIn("unknown action", r.stdout)
        self.assertIn("'block'", r.stdout)
        self.assertIn("duplicate rule id", r.stdout)
        # one line per problem plus a summary line
        problem_lines = [l for l in r.stdout.splitlines() if l.strip()]
        self.assertGreaterEqual(len(problem_lines), 4)

    def test_lint_valid_policy_exit_0(self):
        r = run_cli("lint", self.valid)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ok: policy is valid", r.stdout)

    def test_check_bad_args_json_exit_2(self):
        r = run_cli("check", self.valid, "fs.rm", "not-json")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not valid JSON", r.stderr)


if __name__ == "__main__":
    unittest.main()
