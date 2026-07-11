"""Transactions with an undo journal.

A :class:`Transaction` groups guarded mutating calls so a bad plan can be
compensated. Every executed mutating call (verdict ``allow``, or ``confirm``
with a valid approval) is journaled with its registered inverse;
``rollback()`` replays the inverses in reverse order *through the same
guarded tools*, so compensation is itself policy-checked, budgeted, and
audited. Inverses are best-effort compensation, not ACID isolation.

Nested transactions are not supported: entering a second transaction while
one is active raises :class:`TransactionActive`.
"""

from .errors import (NeedsConfirmation, PermissionDenied, RollbackIncomplete,
                     ToolgateError, TransactionActive, TransactionSealed)


class Transaction(object):
    """Context manager created by :meth:`Gate.transaction`.

    Attributes:
        journal: list of JSON-able records ``{"seq", "tool", "args",
            "result", "inverse"}`` — one per executed mutating call, in
            execution order. ``inverse`` is the registered inverse
            function's name, or None if the tool has no inverse.
        state: ``"open"``, ``"committed"``, or ``"rolled_back"``.
        strict: if True, a marked-mutating tool without a registered inverse
            raises :class:`IrreversibleCall` *before* executing.
        rollback_error: set to the :class:`RollbackIncomplete` instance when
            an automatic rollback (triggered by an exception leaving the
            ``with`` block) could not undo everything — the original
            exception still propagates.
    """

    def __init__(self, gate, strict=True):
        self.gate = gate
        self.strict = bool(strict)
        self.journal = []
        self.state = "open"
        self.rollback_error = None
        self._inverse_fns = {}   # seq -> inverse_fn or None
        self._rolling_back = False

    # -- context manager ------------------------------------------------ #

    def __enter__(self):
        if self.state != "open":
            raise TransactionSealed("cannot enter a transaction that is "
                                    "already %s" % self.state)
        if self.gate._active_txn is not None:
            raise TransactionActive(
                "nested transactions are not supported: a transaction is "
                "already active on this gate")
        self.gate._active_txn = self
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is not None:
                if self.state == "open":
                    try:
                        self.rollback()
                    except RollbackIncomplete as rb:
                        self.rollback_error = rb
            else:
                if self.state == "open":
                    self.commit()
        finally:
            if self.gate._active_txn is self:
                self.gate._active_txn = None
        return False  # never swallow the original exception

    # -- journal -------------------------------------------------------- #

    def _record(self, seq, tool, args, result, inverse_fn):
        name = None
        if inverse_fn is not None:
            name = getattr(inverse_fn, "__name__", repr(inverse_fn))
        self.journal.append({"seq": seq, "tool": tool, "args": args,
                             "result": result, "inverse": name})
        self._inverse_fns[seq] = inverse_fn

    # -- lifecycle ------------------------------------------------------ #

    def commit(self):
        """Seal the transaction; subsequent rollback raises."""
        if self.state != "open":
            raise TransactionSealed("cannot commit: transaction is already %s"
                                    % self.state)
        self.state = "committed"

    def rollback(self):
        """Undo journaled calls in reverse order via the guarded tools.

        Entries without an inverse, or whose inverse call fails (e.g. the
        inverse is itself denied by policy), are collected; everything else
        is still undone, then :class:`RollbackIncomplete` is raised listing
        the failures. The transaction is sealed either way.
        """
        if self.state != "open":
            raise TransactionSealed("cannot roll back: transaction is "
                                    "already %s" % self.state)
        failures = []
        self._rolling_back = True
        try:
            for entry in reversed(self.journal):
                seq, tool = entry["seq"], entry["tool"]
                inverse_fn = self._inverse_fns.get(seq)
                if inverse_fn is None:
                    failures.append({"seq": seq, "tool": tool,
                                     "reason": "no inverse registered"})
                    continue
                try:
                    inv_tool, inv_args = inverse_fn(entry["args"],
                                                    entry["result"])
                    guarded = self.gate._guarded.get(inv_tool)
                    if guarded is None:
                        raise ToolgateError("inverse tool %r is not guarded "
                                            "on this gate" % (inv_tool,))
                    guarded(**inv_args)
                except PermissionDenied as e:
                    failures.append({"seq": seq, "tool": tool,
                                     "reason": "inverse denied by policy: %s"
                                               % e.decision.reason})
                except NeedsConfirmation:
                    failures.append({"seq": seq, "tool": tool,
                                     "reason": "inverse requires confirmation"})
                except Exception as e:
                    failures.append({"seq": seq, "tool": tool,
                                     "reason": "%s: %s"
                                               % (type(e).__name__, e)})
        finally:
            self._rolling_back = False
            self.state = "rolled_back"
        if failures:
            raise RollbackIncomplete(failures)
