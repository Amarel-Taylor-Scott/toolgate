"""Exception types for toolgate.

Every toolgate-specific error derives from :class:`ToolgateError`, so callers
can catch the whole family with one clause. Errors that stem from a policy
decision carry the full :class:`toolgate.gate.Decision` on ``.decision``.
"""


class ToolgateError(Exception):
    """Base class for all toolgate errors."""


class PolicyError(ToolgateError, ValueError):
    """Raised when a policy or rule definition is invalid."""


class PermissionDenied(ToolgateError):
    """A guarded call was denied by policy (or by an exhausted budget).

    Attributes:
        decision: the full Decision that denied the call.
    """

    def __init__(self, decision):
        self.decision = decision
        super().__init__(
            "tool call denied by policy (rule=%r, reason=%r)"
            % (decision.rule_id, decision.reason)
        )

    @property
    def rule_id(self):
        return self.decision.rule_id

    @property
    def reason(self):
        return self.decision.reason


class NeedsConfirmation(ToolgateError):
    """A guarded call matched a ``confirm`` rule and no approval was found.

    Attributes:
        decision: the full Decision.
        token: the approval token that, once added to the ``approvals`` set
            passed to :meth:`Gate.guard`, lets this exact (tool, args) call
            proceed.
    """

    def __init__(self, decision, token):
        self.decision = decision
        self.token = token
        super().__init__(
            "tool call requires confirmation (rule=%r); add token %r to the "
            "approvals set to proceed" % (decision.rule_id, token)
        )

    @property
    def rule_id(self):
        return self.decision.rule_id

    @property
    def reason(self):
        return self.decision.reason


class IrreversibleCall(ToolgateError):
    """Strict transaction refused a mutating call that has no inverse.

    Raised *before* the tool executes, so nothing has happened yet.
    """

    def __init__(self, tool, decision=None):
        self.tool = tool
        self.decision = decision
        super().__init__(
            "strict transaction: mutating tool %r has no registered inverse; "
            "call refused before execution" % (tool,)
        )


class RollbackIncomplete(ToolgateError):
    """Rollback undid what it could, but some journal entries remain.

    Attributes:
        failures: list of ``{"seq": int, "tool": str, "reason": str}`` dicts,
            in the order rollback attempted them (reverse journal order).
    """

    def __init__(self, failures):
        self.failures = list(failures)
        seqs = [f["seq"] for f in self.failures]
        super().__init__(
            "rollback incomplete: %d journal entr%s could not be undone "
            "(seqs %r)" % (len(seqs), "y" if len(seqs) == 1 else "ies", seqs)
        )

    @property
    def seqs(self):
        return [f["seq"] for f in self.failures]


class TransactionActive(ToolgateError):
    """A transaction is already active on this gate (no nesting)."""


class TransactionSealed(ToolgateError):
    """The transaction was already committed or rolled back."""
