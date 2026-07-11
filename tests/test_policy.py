"""Policy.from_dict validation errors and to_dict/from_dict round-trip."""

import json
import unittest

from toolgate import Policy, PolicyError


def base_policy(**overrides):
    d = {
        "default": "deny",
        "rules": [
            {"id": "r1", "match": {"tool": "fs.*"}, "action": "allow",
             "priority": 1, "reason": "ok"},
        ],
    }
    d.update(overrides)
    return d


class TestFromDictValidation(unittest.TestCase):
    def test_unknown_op(self):
        d = base_policy(rules=[{
            "id": "r1", "action": "allow",
            "match": {"tool": "*", "where": [
                {"field": "path", "op": "startswith", "value": "/x"}]},
        }])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        msg = str(cm.exception)
        self.assertIn("unknown op", msg)
        self.assertIn("'startswith'", msg)
        self.assertIn("prefix", msg)  # message lists the valid ops

    def test_unknown_action(self):
        d = base_policy(rules=[{"id": "r1", "match": {"tool": "*"},
                                "action": "block"}])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        msg = str(cm.exception)
        self.assertIn("unknown action", msg)
        self.assertIn("'block'", msg)
        self.assertIn("dry_run", msg)  # message lists the valid actions

    def test_duplicate_rule_ids(self):
        d = base_policy(rules=[
            {"id": "same", "match": {"tool": "a"}, "action": "allow"},
            {"id": "same", "match": {"tool": "b"}, "action": "deny"},
        ])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        msg = str(cm.exception)
        self.assertIn("duplicate rule id", msg)
        self.assertIn("'same'", msg)

    def test_bad_glob_type(self):
        d = base_policy(rules=[{"id": "r1", "match": {"tool": 3},
                                "action": "allow"}])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        msg = str(cm.exception)
        self.assertIn("match.tool must be a string glob", msg)
        self.assertIn("int", msg)

    def test_invalid_regex_reported(self):
        d = base_policy(rules=[{
            "id": "r1", "action": "allow",
            "match": {"tool": "*", "where": [
                {"field": "x", "op": "regex", "value": "("}]},
        }])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        self.assertIn("invalid regex", str(cm.exception))

    def test_unknown_default_action(self):
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(base_policy(default="nope"))
        self.assertIn("unknown default action", str(cm.exception))

    def test_all_problems_collected_in_one_error(self):
        d = base_policy(rules=[
            {"id": "a", "match": {"tool": "*"}, "action": "block"},
            {"id": "a", "match": {"tool": 5}, "action": "allow"},
        ])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        msg = str(cm.exception)
        self.assertIn("unknown action", msg)
        self.assertIn("match.tool must be a string glob", msg)
        self.assertIn("duplicate rule id", msg)

    def test_error_names_offending_rule(self):
        d = base_policy(rules=[
            {"id": "fine", "match": {"tool": "*"}, "action": "allow"},
            {"id": "broken", "match": {"tool": "*"}, "action": "explode"},
        ])
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        self.assertIn("rules[1]", str(cm.exception))
        self.assertIn("'broken'", str(cm.exception))


class TestRoundTrip(unittest.TestCase):
    def test_to_dict_from_dict_roundtrip(self):
        d = {
            "default": "confirm",
            "rules": [
                {"id": "full", "action": "allow", "priority": 7,
                 "reason": "everything set",
                 "match": {"tool": "fs.*", "where": [
                     {"field": "path", "op": "prefix", "value": "/tmp/"},
                     {"field": "size", "op": "le", "value": 10}]},
                 "redact": ["token"],
                 "limits": {"max_calls": 3, "max_arg_bytes": 256}},
                {"id": "bare", "match": {"tool": "*"}, "action": "deny",
                 "priority": 0, "reason": ""},
            ],
        }
        p1 = Policy.from_dict(d)
        d1 = p1.to_dict()
        p2 = Policy.from_dict(d1)
        self.assertEqual(d1, p2.to_dict())
        self.assertEqual(d1, d)  # normalized form equals the input here
        json.dumps(d1)  # JSON-able

    def test_roundtrip_fills_defaults(self):
        d = {"rules": [{"id": "r", "match": {"tool": "*"},
                        "action": "allow"}]}
        p = Policy.from_dict(d)
        out = p.to_dict()
        self.assertEqual(out["default"], "deny")
        self.assertEqual(out["rules"][0]["priority"], 0)
        self.assertEqual(out["rules"][0]["reason"], "")
        self.assertEqual(Policy.from_dict(out).to_dict(), out)


if __name__ == "__main__":
    unittest.main()
