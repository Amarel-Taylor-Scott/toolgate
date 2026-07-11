"""Transactions: journal, reverse-order rollback, strict mode, sealing,
policy-checked inverses."""

import json
import unittest

from fakefs import ALLOW_ALL, build_env
from toolgate import (DryRunResult, IrreversibleCall, RollbackIncomplete,
                      TransactionActive, TransactionSealed)


class TestJournal(unittest.TestCase):
    def test_happy_path_journal_contents(self):
        gate, tools, fs, log = build_env(initial={"/a": "1"})
        with gate.transaction() as tx:
            tools["create"](path="/b", content="2")
            tools["write"](path="/a", content="9")
            self.assertEqual(len(tx.journal), 2)
            e0, e1 = tx.journal
            self.assertEqual(set(e0), {"seq", "tool", "args", "result",
                                       "inverse"})
            self.assertEqual(e0["tool"], "create")
            self.assertEqual(e0["args"], {"path": "/b", "content": "2"})
            self.assertEqual(e0["result"], {"path": "/b"})
            self.assertEqual(e0["inverse"], "create_inverse")
            self.assertEqual(e1["tool"], "write")
            self.assertEqual(e1["result"], {"old": "1"})
            self.assertLess(e0["seq"], e1["seq"])
            # journal seqs are the audit decision seqs
            audit_seqs = [d.seq for d in gate.audit]
            self.assertIn(e0["seq"], audit_seqs)
            self.assertIn(e1["seq"], audit_seqs)
            json.dumps(tx.journal)  # JSON-able
            tx.commit()
        self.assertEqual(fs, {"/a": "9", "/b": "2"})

    def test_dry_run_calls_are_not_journaled(self):
        rules = list(ALLOW_ALL) + [{
            "id": "sim-create", "match": {"tool": "create"},
            "action": "dry_run", "priority": 10}]
        gate, tools, fs, log = build_env(rules=rules)
        with gate.transaction() as tx:
            out = tools["create"](path="/x", content="1")
            self.assertIsInstance(out, DryRunResult)
            self.assertEqual(tx.journal, [])
        self.assertEqual(fs, {})  # nothing executed


class TestRollback(unittest.TestCase):
    def test_rollback_runs_inverses_in_reverse_and_restores_state(self):
        gate, tools, fs, log = build_env(initial={"/a": "1"})
        snapshot = dict(fs)
        with gate.transaction() as tx:
            tools["create"](path="/b", content="2")
            tools["write"](path="/a", content="9")
            tools["delete"](path="/a")
            self.assertEqual(fs, {"/b": "2"})
            forward = list(log)
            tx.rollback()
        self.assertEqual(fs, snapshot)  # exact initial state restored
        self.assertEqual(forward, [("create", "/b"), ("write", "/a"),
                                   ("delete", "/a")])
        # inverses ran in REVERSE order of the forward calls:
        # undo delete /a first, then write /a, then create /b.
        self.assertEqual(log[3:], [("create", "/a"), ("write", "/a"),
                                   ("delete", "/b")])
        self.assertEqual(tx.state, "rolled_back")

    def test_exception_in_with_block_auto_rolls_back_and_reraises(self):
        gate, tools, fs, log = build_env(initial={"/a": "1"})
        snapshot = dict(fs)

        class PlanFailed(Exception):
            pass

        with self.assertRaises(PlanFailed):
            with gate.transaction() as tx:
                tools["write"](path="/a", content="broken")
                tools["create"](path="/junk", content="x")
                raise PlanFailed("agent plan went sideways")
        self.assertEqual(fs, snapshot)
        self.assertEqual(tx.state, "rolled_back")
        self.assertIsNone(tx.rollback_error)

    def test_commit_seals_and_rollback_after_commit_errors(self):
        gate, tools, fs, log = build_env()
        with gate.transaction() as tx:
            tools["create"](path="/keep", content="v")
            tx.commit()
        self.assertEqual(fs, {"/keep": "v"})  # effects persist
        with self.assertRaises(TransactionSealed):
            tx.rollback()
        with self.assertRaises(TransactionSealed):
            tx.commit()

    def test_clean_exit_without_commit_auto_commits(self):
        gate, tools, fs, log = build_env()
        with gate.transaction() as tx:
            tools["create"](path="/kept", content="v")
        self.assertEqual(tx.state, "committed")
        self.assertEqual(fs, {"/kept": "v"})
        with self.assertRaises(TransactionSealed):
            tx.rollback()

    def test_inverse_calls_appear_in_audit_and_are_allowed(self):
        gate, tools, fs, log = build_env(initial={"/a": "1"})
        with gate.transaction() as tx:
            tools["create"](path="/b", content="2")
            tools["delete"](path="/a")
            n_forward = len(gate.audit)
            tx.rollback()
        rollback_decisions = gate.audit[n_forward:]
        # inverse of delete /a is create /a; inverse of create /b is delete /b
        self.assertEqual([(d.tool, d.verdict) for d in rollback_decisions],
                         [("create", "allow"), ("delete", "allow")])
        self.assertEqual(rollback_decisions[0].redacted_args,
                         {"path": "/a", "content": "1"})

    def test_inverse_denied_by_policy_raises_rollback_incomplete(self):
        rules = list(ALLOW_ALL) + [{
            "id": "protect", "action": "deny", "priority": 10,
            "match": {"tool": "delete", "where": [
                {"field": "path", "op": "eq", "value": "/protected"}]},
            "reason": "no deleting /protected"}]
        gate, tools, fs, log = build_env(rules=rules)
        with self.assertRaises(RollbackIncomplete) as cm:
            with gate.transaction() as tx:
                tools["create"](path="/protected", content="p")
                seq_protected = tx.journal[0]["seq"]
                tools["create"](path="/ok", content="o")
                tx.rollback()  # raises: inverse delete /protected is denied
        e = cm.exception
        self.assertEqual(e.seqs, [seq_protected])
        self.assertEqual(e.failures[0]["tool"], "create")
        self.assertIn("denied", e.failures[0]["reason"])
        # everything else was still undone: /ok gone, /protected remains
        self.assertEqual(fs, {"/protected": "p"})
        self.assertEqual(tx.state, "rolled_back")
        # the denied inverse attempt itself is in the audit
        denied = [d for d in gate.audit
                  if d.verdict == "deny" and d.tool == "delete"]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0].rule_id, "protect")


class TestStrictMode(unittest.TestCase):
    def test_strict_irreversible_call_preempts_execution(self):
        gate, tools, fs, log = build_env()
        ran = []

        def burn(target):
            ran.append(target)
            return "burned"

        gate.mark_mutating("burn")  # mutating, but NO inverse registered
        extra = gate.guard({"burn": burn})
        with gate.transaction(strict=True) as tx:
            with self.assertRaises(IrreversibleCall) as cm:
                extra["burn"](target="/x")
            self.assertEqual(cm.exception.tool, "burn")
            self.assertEqual(ran, [])          # tool never executed
            self.assertEqual(tx.journal, [])   # nothing journaled

    def test_non_strict_rollback_incomplete_lists_seqs_after_partial_undo(self):
        gate, tools, fs, log = build_env(initial={"/x": "orig"})
        burned = []

        def burn(target):
            burned.append(target)
            return "burned"

        gate.mark_mutating("burn")
        extra = gate.guard({"burn": burn})
        with gate.transaction(strict=False) as tx:
            tools["write"](path="/x", content="v1")
            extra["burn"](target="side-effect")   # executes, inverse: None
            tools["write"](path="/x", content="v2")
            self.assertEqual(tx.journal[1]["inverse"], None)
            burn_seq = tx.journal[1]["seq"]
            with self.assertRaises(RollbackIncomplete) as cm:
                tx.rollback()
        e = cm.exception
        self.assertEqual(e.seqs, [burn_seq])
        self.assertEqual(e.failures[0]["reason"], "no inverse registered")
        # the reversible entries around it were still undone
        self.assertEqual(fs, {"/x": "orig"})
        self.assertEqual(burned, ["side-effect"])  # un-undoable side effect

    def test_outside_transaction_mutating_tools_run_without_journal(self):
        gate, tools, fs, log = build_env()
        tools["create"](path="/free", content="v")  # no txn: fine, no journal
        self.assertEqual(fs, {"/free": "v"})


class TestNesting(unittest.TestCase):
    def test_nested_transactions_raise_transaction_active(self):
        gate, tools, fs, log = build_env()
        with gate.transaction():
            with self.assertRaises(TransactionActive):
                with gate.transaction():
                    pass

    def test_sequential_transactions_are_fine(self):
        gate, tools, fs, log = build_env()
        with gate.transaction() as t1:
            tools["create"](path="/one", content="1")
        with gate.transaction() as t2:
            tools["create"](path="/two", content="2")
            t2.rollback()
        self.assertEqual(fs, {"/one": "1"})


if __name__ == "__main__":
    unittest.main()
