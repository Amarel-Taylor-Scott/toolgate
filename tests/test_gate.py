"""Gate behavior: decisions, redaction, budgets, confirm, dry-run, explain,
audit, clock, approval tokens."""

import hashlib
import json
import unittest

from toolgate import (DryRunResult, Gate, NeedsConfirmation,
                      PermissionDenied, Policy, approval_token, arg_byte_len,
                      canonical_json)

# A secret-looking test value, constructed programmatically on purpose.
FAKE_KEY = "sk-" + "x" * 30


class Spy(object):
    """Records every kwargs dict it is called with; returns a fixed value."""

    def __init__(self, returns="spy-result"):
        self.calls = []
        self.returns = returns

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return self.returns


def make_policy(rules, default="deny"):
    return Policy.from_dict({"default": default, "rules": rules})


class TestRedaction(unittest.TestCase):
    def test_allow_path_real_tool_receives_redacted_args(self):
        policy = make_policy([{
            "id": "web", "match": {"tool": "web.*"}, "action": "allow",
            "redact": ["api_key"], "reason": "key never reaches the tool"}])
        gate = Gate(policy)
        spy = Spy(returns="ok")
        tools = gate.guard({"web.get": spy})
        out = tools["web.get"](url="https://example", api_key=FAKE_KEY)
        self.assertEqual(out, "ok")
        self.assertEqual(spy.calls, [{"url": "https://example",
                                      "api_key": "[REDACTED]"}])
        # the decision recorded the redacted args too
        self.assertEqual(gate.audit[-1].redacted_args["api_key"], "[REDACTED]")
        self.assertEqual(gate.audit[-1].redacted_args["url"], "https://example")

    def test_dry_run_path_simulator_receives_redacted_args(self):
        policy = make_policy([{
            "id": "deploy", "match": {"tool": "deploy.*"},
            "action": "dry_run", "redact": ["secret"]}])
        gate = Gate(policy)
        real, sim = Spy(), Spy(returns="simulated")
        tools = gate.guard({"deploy.app": real},
                           simulators={"deploy.app": sim})
        out = tools["deploy.app"](version="1.0", secret=FAKE_KEY)
        self.assertEqual(out, "simulated")
        self.assertEqual(sim.calls, [{"version": "1.0",
                                      "secret": "[REDACTED]"}])
        self.assertEqual(real.calls, [])  # real tool never invoked

    def test_redact_field_missing_from_args_is_noop(self):
        policy = make_policy([{
            "id": "r", "match": {"tool": "t"}, "action": "allow",
            "redact": ["absent"]}])
        gate = Gate(policy)
        d = gate.check("t", {"present": 1})
        self.assertEqual(d.redacted_args, {"present": 1})


class TestDeny(unittest.TestCase):
    def test_deny_raises_permission_denied_with_rule_id_and_reason(self):
        policy = make_policy([{
            "id": "no-rm", "match": {"tool": "fs.rm"}, "action": "deny",
            "reason": "rm is forbidden here"}], default="allow")
        gate = Gate(policy)
        spy = Spy()
        tools = gate.guard({"fs.rm": spy})
        with self.assertRaises(PermissionDenied) as cm:
            tools["fs.rm"](path="/etc/passwd")
        e = cm.exception
        self.assertEqual(e.rule_id, "no-rm")
        self.assertEqual(e.reason, "rm is forbidden here")
        self.assertEqual(e.decision.verdict, "deny")
        self.assertEqual(spy.calls, [])  # tool never ran


class TestBudgets(unittest.TestCase):
    def test_rule_max_calls_exhausts_to_deny(self):
        policy = make_policy([{
            "id": "web", "match": {"tool": "web.*"}, "action": "allow",
            "limits": {"max_calls": 2}}])
        gate = Gate(policy)
        tools = gate.guard({"web.get": Spy()})
        tools["web.get"](url="a")
        tools["web.get"](url="b")
        with self.assertRaises(PermissionDenied) as cm:
            tools["web.get"](url="c")
        self.assertEqual(cm.exception.reason, "budget_exhausted:rule:web")
        self.assertEqual(cm.exception.decision.verdict, "deny")

    def test_gate_level_set_budget_on_glob(self):
        policy = make_policy([{
            "id": "any", "match": {"tool": "*"}, "action": "allow"}])
        gate = Gate(policy)
        gate.set_budget("web.*", 1)
        tools = gate.guard({"web.get": Spy(), "web.post": Spy(),
                            "fs.read": Spy()})
        tools["web.get"](url="a")           # consumes the web.* budget
        with self.assertRaises(PermissionDenied) as cm:
            tools["web.post"](url="b")      # same glob budget -> exhausted
        self.assertEqual(cm.exception.reason, "budget_exhausted:gate:web.*")
        tools["fs.read"](path="/x")         # other tools unaffected

    def test_max_arg_bytes_exactly_at_limit_passes_one_over_denies(self):
        args = {"path": "/tmp/a"}
        limit = arg_byte_len(args)  # canonical JSON byte length
        policy = make_policy([{
            "id": "sized", "match": {"tool": "t"}, "action": "allow",
            "limits": {"max_arg_bytes": limit}}])
        gate = Gate(policy)
        d = gate.check("t", args)
        self.assertEqual(d.verdict, "allow")  # exactly at the limit
        over = {"path": "/tmp/ab"}            # one byte over
        self.assertEqual(arg_byte_len(over), limit + 1)
        d2 = gate.check("t", over)
        self.assertEqual(d2.verdict, "deny")
        self.assertEqual(d2.reason, "arg_bytes_exceeded:sized")

    def test_confirm_and_deny_do_not_consume_budget(self):
        policy = make_policy([
            {"id": "c", "match": {"tool": "c.*"}, "action": "confirm"},
            {"id": "d", "match": {"tool": "d.*"}, "action": "deny"},
            {"id": "a", "match": {"tool": "a.*"}, "action": "allow"},
        ])
        gate = Gate(policy)
        gate.set_budget("*", 1)  # one allow/dry_run check total
        self.assertEqual(gate.check("c.x", {}).verdict, "confirm")
        self.assertEqual(gate.check("d.x", {}).verdict, "deny")
        # budget still intact: the allow succeeds...
        self.assertEqual(gate.check("a.x", {}).verdict, "allow")
        # ...and only now is it exhausted
        d = gate.check("a.x", {})
        self.assertEqual(d.verdict, "deny")
        self.assertEqual(d.reason, "budget_exhausted:gate:*")


class TestConfirmFlow(unittest.TestCase):
    def make_gate(self):
        policy = make_policy([{
            "id": "prod", "match": {"tool": "deploy.prod"},
            "action": "confirm", "reason": "production needs a human"}])
        gate = Gate(policy)
        spy = Spy(returns="deployed")
        approvals = set()
        tools = gate.guard({"deploy.prod": spy}, approvals=approvals)
        return gate, tools, spy, approvals

    def test_confirm_raises_needs_confirmation(self):
        gate, tools, spy, approvals = self.make_gate()
        with self.assertRaises(NeedsConfirmation) as cm:
            tools["deploy.prod"](version="1.2")
        e = cm.exception
        self.assertEqual(e.decision.verdict, "confirm")
        self.assertEqual(e.decision.rule_id, "prod")
        self.assertEqual(e.token, approval_token("deploy.prod",
                                                 {"version": "1.2"}))
        self.assertEqual(spy.calls, [])

    def test_approval_token_lets_the_call_pass(self):
        gate, tools, spy, approvals = self.make_gate()
        approvals.add(approval_token("deploy.prod", {"version": "1.2"}))
        out = tools["deploy.prod"](version="1.2")
        self.assertEqual(out, "deployed")
        self.assertEqual(spy.calls, [{"version": "1.2"}])

    def test_token_is_args_specific(self):
        gate, tools, spy, approvals = self.make_gate()
        approvals.add(approval_token("deploy.prod", {"version": "1.2"}))
        with self.assertRaises(NeedsConfirmation):
            tools["deploy.prod"](version="9.9")  # different args, no pass
        self.assertEqual(spy.calls, [])

    def test_approval_token_format(self):
        args = {"b": 2, "a": 1}
        expected_hash = hashlib.sha256(
            canonical_json(args).encode("utf-8")).hexdigest()
        self.assertEqual(approval_token("t", args), "t:" + expected_hash)
        # canonical: key order does not matter
        self.assertEqual(approval_token("t", {"a": 1, "b": 2}),
                         approval_token("t", {"b": 2, "a": 1}))


class TestDryRun(unittest.TestCase):
    def make_gate(self, with_sim):
        policy = make_policy([{
            "id": "dep", "match": {"tool": "deploy.*"}, "action": "dry_run",
            "redact": ["secret"]}])
        gate = Gate(policy)
        real = Spy(returns="REAL-EFFECT")
        sim = Spy(returns={"would": "deploy"})
        sims = {"deploy.app": sim} if with_sim else None
        tools = gate.guard({"deploy.app": real}, simulators=sims)
        return tools, real, sim

    def test_without_simulator_returns_dry_run_result(self):
        tools, real, sim = self.make_gate(with_sim=False)
        out = tools["deploy.app"](version="2.0", secret=FAKE_KEY)
        self.assertIsInstance(out, DryRunResult)
        self.assertEqual(out.tool, "deploy.app")
        self.assertEqual(out.args, {"version": "2.0",
                                    "secret": "[REDACTED]"})
        self.assertEqual(real.calls, [])

    def test_simulator_called_with_redacted_args_result_returned(self):
        tools, real, sim = self.make_gate(with_sim=True)
        out = tools["deploy.app"](version="2.0", secret=FAKE_KEY)
        self.assertEqual(out, {"would": "deploy"})
        self.assertEqual(sim.calls, [{"version": "2.0",
                                      "secret": "[REDACTED]"}])
        self.assertEqual(real.calls, [])


class TestExplain(unittest.TestCase):
    def make_gate(self):
        policy = make_policy([
            {"id": "prod-confirm", "match": {"tool": "deploy.prod"},
             "action": "confirm", "priority": 20},
            {"id": "tmp-only", "action": "allow", "priority": 10,
             "match": {"tool": "fs.*", "where": [
                 {"field": "path", "op": "prefix", "value": "/tmp/"}]}},
            {"id": "catch-all", "match": {"tool": "*"}, "action": "deny",
             "priority": 0, "reason": "default deny rule"},
        ])
        return Gate(policy)

    def test_mentions_every_rule_matched_or_skipped_and_verdict(self):
        gate = self.make_gate()
        out = gate.explain("fs.rm", {"path": "/etc/passwd"})
        for rid in ("prod-confirm", "tmp-only", "catch-all"):
            self.assertIn(rid, out)
        self.assertIn("skipped", out)          # glob and predicate skips
        self.assertIn("MATCHED", out)          # catch-all matched
        # failing predicate detail, predicate by predicate
        self.assertIn("op='prefix'", out)
        self.assertIn("-> False", out)
        self.assertIn("actual='/etc/passwd'", out)
        self.assertIn("final verdict: deny", out)
        self.assertIn("'catch-all'", out.splitlines()[-1])

    def test_matched_but_not_selected_is_reported(self):
        gate = self.make_gate()
        out = gate.explain("fs.read", {"path": "/tmp/x"})
        self.assertIn("MATCHED — selected", out)     # tmp-only wins
        self.assertIn("matched — not selected", out)  # catch-all also matched
        self.assertIn("final verdict: allow", out)

    def test_explain_shows_default_when_no_rule_matches(self):
        gate = Gate(make_policy([{"id": "only-fs", "match": {"tool": "fs.*"},
                                  "action": "allow"}]))
        out = gate.explain("web.get", {"url": "u"})
        self.assertIn("no rule matched", out)
        self.assertIn("final verdict: deny (default)", out)

    def test_explain_reports_budget_flip_and_consumes_nothing(self):
        policy = make_policy([{"id": "w", "match": {"tool": "web.*"},
                               "action": "allow",
                               "limits": {"max_calls": 1}}])
        gate = Gate(policy)
        audit_before = len(gate.audit)
        # explain twice before any call: no budget consumed, no audit entries
        self.assertIn("final verdict: allow", gate.explain("web.get", {}))
        self.assertIn("final verdict: allow", gate.explain("web.get", {}))
        self.assertEqual(len(gate.audit), audit_before)
        self.assertEqual(gate.check("web.get", {}).verdict, "allow")
        out = gate.explain("web.get", {})
        self.assertIn("budget_exhausted:rule:w", out)
        self.assertIn("final verdict: deny", out)


class TestAuditAndClock(unittest.TestCase):
    def test_every_check_appears_exactly_once_seq_strictly_increasing(self):
        policy = make_policy([
            {"id": "a", "match": {"tool": "a"}, "action": "allow"},
            {"id": "d", "match": {"tool": "d"}, "action": "deny"},
            {"id": "c", "match": {"tool": "c"}, "action": "confirm"},
        ])
        gate = Gate(policy)
        tools = gate.guard({"a": Spy(), "d": Spy(), "c": Spy()})
        tools["a"](x=1)
        with self.assertRaises(PermissionDenied):
            tools["d"](x=2)
        with self.assertRaises(NeedsConfirmation):
            tools["c"](x=3)
        self.assertEqual(len(gate.audit), 3)
        self.assertEqual([d.verdict for d in gate.audit],
                         ["allow", "deny", "confirm"])
        seqs = [d.seq for d in gate.audit]
        self.assertTrue(all(b > a for a, b in zip(seqs, seqs[1:])),
                        "seq must be strictly increasing: %r" % seqs)

    def test_audit_to_json_parses(self):
        policy = make_policy([{"id": "a", "match": {"tool": "*"},
                               "action": "allow", "redact": ["k"]}])
        gate = Gate(policy)
        gate.check("t1", {"k": FAKE_KEY, "n": 1})
        gate.check("t2", {})
        parsed = json.loads(gate.audit_to_json())
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["verdict"], "allow")
        self.assertEqual(parsed[0]["redacted_args"]["k"], "[REDACTED]")
        self.assertEqual(parsed[0]["tool"], "t1")
        self.assertEqual(parsed[1]["seq"], parsed[0]["seq"] + 1)

    def test_clock_stamps_t_and_none_omits_it(self):
        policy = make_policy([{"id": "a", "match": {"tool": "*"},
                               "action": "allow"}])
        ticks = iter([10, 20])
        gate = Gate(policy, clock=lambda: next(ticks))
        d1 = gate.check("t", {})
        d2 = gate.check("t", {})
        self.assertEqual((d1.t, d2.t), (10, 20))
        self.assertEqual(d1.to_dict()["t"], 10)
        gate_no_clock = Gate(policy)
        d3 = gate_no_clock.check("t", {})
        self.assertIsNone(d3.t)
        self.assertNotIn("t", d3.to_dict())

    def test_check_rejects_non_dict_args(self):
        gate = Gate(make_policy([]))
        with self.assertRaises(TypeError):
            gate.check("t", ["not", "a", "dict"])


if __name__ == "__main__":
    unittest.main()
