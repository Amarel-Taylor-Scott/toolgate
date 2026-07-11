"""Invariant property test: any journaled plan rolls back to the exact
initial state, across 30 seeded random op sequences."""

import random
import unittest

from fakefs import build_env

PATHS = ["/f0", "/f1", "/f2", "/f3", "/f4"]
N_SEEDS = 30
N_OPS = 14


class TestRollbackInvariant(unittest.TestCase):
    def test_random_guarded_op_sequences_roll_back_to_initial_state(self):
        for seed in range(N_SEEDS):
            rng = random.Random(seed)
            gate, tools, fs, log = build_env(
                initial={"/f0": "init0", "/f1": "init1"})
            snapshot = dict(fs)
            with gate.transaction() as tx:
                for i in range(N_OPS):
                    path = rng.choice(PATHS)
                    content = "s%d-%d" % (seed, i)
                    if path in fs:
                        op = rng.choice(("write", "delete"))
                    else:
                        # 'write' on a missing path exercises the
                        # write-inverse-is-delete branch
                        op = rng.choice(("create", "write"))
                    if op == "delete":
                        tools["delete"](path=path)
                    else:
                        tools[op](path=path, content=content)
                self.assertEqual(len(tx.journal), N_OPS)
                tx.rollback()
            self.assertEqual(
                fs, snapshot,
                "seed %d: rollback did not restore the initial state "
                "(journal tools: %r)" % (seed,
                                         [e["tool"] for e in tx.journal]))


if __name__ == "__main__":
    unittest.main()
