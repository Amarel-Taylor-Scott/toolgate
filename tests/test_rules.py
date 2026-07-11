"""Rule matching: globs, every predicate op, AND semantics, priority."""

import unittest

from toolgate import Gate, Policy, Rule


def rule(rid, tool, action="allow", where=None, **kw):
    match = {"tool": tool}
    if where is not None:
        match["where"] = where
    return Rule(id=rid, match=match, action=action, **kw)


def pred(field, op, value):
    return {"field": field, "op": op, "value": value}


def one_rule_policy(p):
    """Policy with a single allow rule constrained by predicate ``p``."""
    return Policy([rule("r", "*", where=[p])])


class TestGlobMatching(unittest.TestCase):
    def test_glob_star_and_exact(self):
        policy = Policy([rule("fs", "fs.*"), rule("exact", "web.get")])
        self.assertEqual(policy.match("fs.rm", {}).id, "fs")
        self.assertEqual(policy.match("fs.read", {}).id, "fs")
        self.assertEqual(policy.match("web.get", {}).id, "exact")
        self.assertIsNone(policy.match("web.post", {}))
        self.assertIsNone(policy.match("fs", {}))  # 'fs.*' needs the dot

    def test_glob_question_mark_and_charset(self):
        policy = Policy([rule("q", "db.v?"), rule("set", "op[ab]")])
        self.assertEqual(policy.match("db.v1", {}).id, "q")
        self.assertIsNone(policy.match("db.v12", {}))
        self.assertEqual(policy.match("opa", {}).id, "set")
        self.assertIsNone(policy.match("opc", {}))


class TestPredicateOps(unittest.TestCase):
    def test_op_eq(self):
        policy = one_rule_policy(pred("mode", "eq", "ro"))
        self.assertIsNotNone(policy.match("t", {"mode": "ro"}))
        self.assertIsNone(policy.match("t", {"mode": "rw"}))

    def test_op_ne(self):
        policy = one_rule_policy(pred("mode", "ne", "rw"))
        self.assertIsNotNone(policy.match("t", {"mode": "ro"}))
        self.assertIsNone(policy.match("t", {"mode": "rw"}))

    def test_op_prefix(self):
        policy = one_rule_policy(pred("path", "prefix", "/safe/"))
        self.assertIsNotNone(policy.match("t", {"path": "/safe/a.txt"}))
        self.assertIsNone(policy.match("t", {"path": "/tmp/a.txt"}))
        # non-string actual is False, not an error
        self.assertIsNone(policy.match("t", {"path": 123}))

    def test_op_suffix(self):
        policy = one_rule_policy(pred("path", "suffix", ".txt"))
        self.assertIsNotNone(policy.match("t", {"path": "a.txt"}))
        self.assertIsNone(policy.match("t", {"path": "a.py"}))

    def test_op_contains_substring_and_membership(self):
        policy = one_rule_policy(pred("cmd", "contains", "sudo"))
        self.assertIsNotNone(policy.match("t", {"cmd": "run sudo rm"}))
        self.assertIsNone(policy.match("t", {"cmd": "run ls"}))
        # membership form: value in a list-valued field
        policy2 = one_rule_policy(pred("tags", "contains", "prod"))
        self.assertIsNotNone(policy2.match("t", {"tags": ["dev", "prod"]}))
        self.assertIsNone(policy2.match("t", {"tags": ["dev"]}))
        # un-containable actual is False, not an error
        self.assertIsNone(policy2.match("t", {"tags": 7}))

    def test_op_regex(self):
        policy = one_rule_policy(pred("ref", "regex", r"^v\d+\.\d+$"))
        self.assertIsNotNone(policy.match("t", {"ref": "v1.2"}))
        self.assertIsNone(policy.match("t", {"ref": "main"}))
        self.assertIsNone(policy.match("t", {"ref": 12}))  # non-str actual

    def test_op_lt(self):
        policy = one_rule_policy(pred("n", "lt", 10))
        self.assertIsNotNone(policy.match("t", {"n": 9}))
        self.assertIsNone(policy.match("t", {"n": 10}))
        self.assertIsNone(policy.match("t", {"n": "9"}))  # non-numeric

    def test_op_le(self):
        policy = one_rule_policy(pred("n", "le", 10))
        self.assertIsNotNone(policy.match("t", {"n": 10}))
        self.assertIsNone(policy.match("t", {"n": 11}))

    def test_op_gt(self):
        policy = one_rule_policy(pred("n", "gt", 0.5))
        self.assertIsNotNone(policy.match("t", {"n": 0.6}))
        self.assertIsNone(policy.match("t", {"n": 0.5}))

    def test_op_ge(self):
        policy = one_rule_policy(pred("n", "ge", 3))
        self.assertIsNotNone(policy.match("t", {"n": 3}))
        self.assertIsNone(policy.match("t", {"n": 2}))

    def test_op_in(self):
        policy = one_rule_policy(pred("env", "in", ["dev", "staging"]))
        self.assertIsNotNone(policy.match("t", {"env": "dev"}))
        self.assertIsNone(policy.match("t", {"env": "prod"}))


class TestWhereSemantics(unittest.TestCase):
    def test_all_predicates_must_hold_and(self):
        policy = Policy([rule("r", "*", where=[
            pred("path", "prefix", "/safe/"),
            pred("size", "le", 100),
        ])])
        self.assertIsNotNone(policy.match("t", {"path": "/safe/a", "size": 100}))
        self.assertIsNone(policy.match("t", {"path": "/safe/a", "size": 101}))
        self.assertIsNone(policy.match("t", {"path": "/bad/a", "size": 1}))

    def test_missing_field_makes_predicate_false(self):
        policy = one_rule_policy(pred("path", "prefix", "/safe/"))
        self.assertIsNone(policy.match("t", {}))
        self.assertIsNone(policy.match("t", {"other": "/safe/a"}))
        # even for 'ne' — a missing field never satisfies a predicate
        policy_ne = one_rule_policy(pred("mode", "ne", "rw"))
        self.assertIsNone(policy_ne.match("t", {}))


class TestPriority(unittest.TestCase):
    def test_priority_beats_declaration_order(self):
        policy = Policy([
            rule("declared-first", "t", action="allow", priority=1),
            rule("higher", "t", action="deny", priority=10),
        ])
        self.assertEqual(policy.match("t", {}).id, "higher")

    def test_priority_tie_first_declared_wins(self):
        policy = Policy([
            rule("first", "t", action="allow", priority=5),
            rule("second", "t", action="deny", priority=5),
        ])
        self.assertEqual(policy.match("t", {}).id, "first")

    def test_lower_priority_rule_used_when_higher_does_not_match(self):
        policy = Policy([
            rule("high", "fs.*", priority=10),
            rule("low", "*", action="deny", priority=0),
        ])
        self.assertEqual(policy.match("web.get", {}).id, "low")


class TestDefaultVerdict(unittest.TestCase):
    def test_default_deny_when_nothing_matches(self):
        gate = Gate(Policy([rule("fs", "fs.*")], default="deny"))
        d = gate.check("web.get", {"url": "u"})
        self.assertEqual(d.verdict, "deny")
        self.assertIsNone(d.rule_id)
        self.assertEqual(d.reason, "default")

    def test_default_allow_when_nothing_matches(self):
        gate = Gate(Policy([], default="allow"))
        d = gate.check("anything", {"x": 1})
        self.assertEqual(d.verdict, "allow")
        self.assertIsNone(d.rule_id)


if __name__ == "__main__":
    unittest.main()
