"""The Gate: a pure, deterministic decision engine around your tools.

``Gate.check`` decides; ``Gate.guard`` wraps callables so every invocation is
checked first. The gate itself performs no IO, keeps no wall-clock time (an
optional ``clock`` callable may stamp decisions), and uses no randomness.
"""

import hashlib
import json
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Optional

from .errors import IrreversibleCall, NeedsConfirmation, PermissionDenied
from .rules import eval_predicate
from .txn import Transaction

REDACTED = "[REDACTED]"


def canonical_json(args):
    """Canonical JSON encoding of an args dict (sorted keys, compact)."""
    try:
        return json.dumps(args, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as e:
        raise TypeError("args must be JSON-serializable for canonical "
                        "encoding: %s" % e)


def arg_byte_len(args):
    """UTF-8 byte length of the canonical JSON of ``args``."""
    return len(canonical_json(args).encode("utf-8"))


def approval_token(tool, args):
    """Token that approves exactly this (tool, args) pair.

    ``f"{tool}:{sha256(canonical_json(args))}"`` — add it to the ``approvals``
    set given to :meth:`Gate.guard` to let a ``confirm``-gated call through.
    Any change to the args changes the token.
    """
    digest = hashlib.sha256(canonical_json(args).encode("utf-8")).hexdigest()
    return "%s:%s" % (tool, digest)


@dataclass
class Decision:
    """The outcome of one ``Gate.check``.

    ``redacted_args`` is the args dict the tool would receive: redaction is
    applied when the final verdict is ``allow`` or ``dry_run`` and the matched
    rule lists ``redact`` fields; otherwise it is an unmodified copy.
    ``t`` is present only when the Gate was given a ``clock``.
    """

    verdict: str
    rule_id: Optional[str]
    reason: str
    redacted_args: dict
    seq: int
    tool: Optional[str] = None
    t: Optional[float] = None

    def to_dict(self):
        d = {"verdict": self.verdict, "rule_id": self.rule_id,
             "reason": self.reason, "redacted_args": self.redacted_args,
             "seq": self.seq, "tool": self.tool}
        if self.t is not None:
            d["t"] = self.t
        return d


@dataclass
class DryRunResult:
    """Returned by a guarded ``dry_run`` call that has no simulator."""

    tool: str
    args: dict


class Gate(object):
    """Enforces a :class:`Policy` around a set of tool callables.

    Args:
        policy: the :class:`toolgate.policy.Policy` to enforce.
        clock: optional zero-arg callable returning a number, stamped on
            decisions as ``t``. If None, decisions carry no timestamp —
            the gate never reads the wall clock itself.
    """

    def __init__(self, policy, clock=None):
        self.policy = policy
        self.clock = clock
        self.audit = []          # append-only list of every Decision made
        self.mutating = set()    # tool names considered mutating
        self._inverses = {}      # tool name -> inverse_fn(args, result)
        self._guarded = {}       # tool name -> guarded wrapper (for rollback)
        self._seq = 0
        self._rule_calls = {}    # rule id -> consumed allow/dry_run checks
        self._budgets = {}       # tool glob -> {"max": int, "used": int}
        self._active_txn = None

    # ------------------------------------------------------------------ #
    # Decisions
    # ------------------------------------------------------------------ #

    def check(self, tool, args):
        """Decide one call. Pure bookkeeping — never invokes the tool.

        Budget accounting happens here: a check whose final verdict is
        ``allow`` or ``dry_run`` consumes one call from the matched rule's
        ``max_calls`` and from every matching gate-level budget. ``deny``
        and ``confirm`` verdicts consume nothing.
        """
        if not isinstance(args, dict):
            raise TypeError("args must be a dict of keyword arguments, got %s"
                            % type(args).__name__)
        rule = self.policy.match(tool, args)
        if rule is None:
            verdict, rule_id = self.policy.default, None
            reason = "default"
        else:
            verdict, rule_id = rule.action, rule.id
            reason = rule.reason or ("rule:%s" % rule.id)
        if verdict in ("allow", "dry_run"):
            over = self._arg_bytes_over(rule, args)
            if over is not None:
                verdict = "deny"
                reason = "arg_bytes_exceeded:%s" % rule.id
            else:
                which = self._exhausted_budget(tool, rule)
                if which is not None:
                    verdict = "deny"
                    reason = "budget_exhausted:%s" % which
                else:
                    self._consume_budget(tool, rule)
        redacted = dict(args)
        if rule is not None and rule.redact and verdict in ("allow", "dry_run"):
            for f in rule.redact:
                if f in redacted:
                    redacted[f] = REDACTED
        self._seq += 1
        t = self.clock() if self.clock is not None else None
        decision = Decision(verdict=verdict, rule_id=rule_id, reason=reason,
                            redacted_args=redacted, seq=self._seq, tool=tool,
                            t=t)
        self.audit.append(decision)
        return decision

    def explain(self, tool, args):
        """Human-readable trace of how the policy decides this call.

        Walks every rule in evaluation order, reporting matched/skipped with
        predicate-by-predicate detail, then the final verdict (including any
        budget flip). Unlike :meth:`check`, this consumes no budget and
        appends nothing to the audit.
        """
        lines = ["toolgate explain: tool=%r args=%s"
                 % (tool, canonical_json(args)),
                 "policy default: %s" % self.policy.default]
        selected = None
        for rule in self.policy.ordered_rules():
            head = ("rule %r (priority=%d, action=%s)"
                    % (rule.id, rule.priority, rule.action))
            if not fnmatchcase(tool, rule.tool_glob):
                lines.append("%s: skipped — tool glob %r does not match %r"
                             % (head, rule.tool_glob, tool))
                continue
            pred_lines = []
            all_ok = True
            for j, p in enumerate(rule.where):
                ok, detail = eval_predicate(p, args)
                pred_lines.append("    where[%d]: field=%r op=%r value=%r -> "
                                  "%s (%s)" % (j, p["field"], p["op"],
                                               p["value"], ok, detail))
                if not ok:
                    all_ok = False
            if all_ok:
                if selected is None:
                    selected = rule
                    lines.append("%s: MATCHED — selected (tool glob %r "
                                 "matches)" % (head, rule.tool_glob))
                else:
                    lines.append("%s: matched — not selected (rule %r won on "
                                 "priority/declaration order)"
                                 % (head, selected.id))
            else:
                lines.append("%s: skipped — predicate failed" % head)
            lines.extend(pred_lines)
        if selected is None:
            verdict = self.policy.default
            lines.append("no rule matched -> policy default applies")
        else:
            verdict = selected.action
        if verdict in ("allow", "dry_run"):
            over = self._arg_bytes_over(selected, args)
            if over is not None:
                n, m = over
                lines.append("limit: canonical args are %d bytes > "
                             "max_arg_bytes=%d -> deny (arg_bytes_exceeded:%s)"
                             % (n, m, selected.id))
                verdict = "deny"
            else:
                which = self._exhausted_budget(tool, selected)
                if which is not None:
                    lines.append("budget: %s exhausted -> deny "
                                 "(budget_exhausted:%s)" % (which, which))
                    verdict = "deny"
        lines.append("final verdict: %s%s"
                     % (verdict,
                        " (rule %r)" % selected.id if selected else " (default)"))
        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    # Budgets
    # ------------------------------------------------------------------ #

    def set_budget(self, tool_glob, max_calls):
        """Cap allow/dry_run checks for tools matching ``tool_glob``.

        Re-setting a budget for the same glob resets its counter.
        """
        self._budgets[tool_glob] = {"max": int(max_calls), "used": 0}

    def _arg_bytes_over(self, rule, args):
        if rule is None or not rule.limits or "max_arg_bytes" not in rule.limits:
            return None
        n = arg_byte_len(args)
        m = rule.limits["max_arg_bytes"]
        return (n, m) if n > m else None

    def _exhausted_budget(self, tool, rule):
        if rule is not None and rule.limits and "max_calls" in rule.limits:
            if self._rule_calls.get(rule.id, 0) >= rule.limits["max_calls"]:
                return "rule:%s" % rule.id
        for glob, b in self._budgets.items():
            if fnmatchcase(tool, glob) and b["used"] >= b["max"]:
                return "gate:%s" % glob
        return None

    def _consume_budget(self, tool, rule):
        if rule is not None:
            self._rule_calls[rule.id] = self._rule_calls.get(rule.id, 0) + 1
        for glob, b in self._budgets.items():
            if fnmatchcase(tool, glob):
                b["used"] += 1

    # ------------------------------------------------------------------ #
    # Guarding
    # ------------------------------------------------------------------ #

    def guard(self, tools, simulators=None, approvals=None):
        """Wrap ``tools`` so every invocation is checked first.

        Guarded tools accept **keyword arguments only** — the kwargs form the
        args dict the policy sees. Behavior per verdict:

        - ``deny``: raise :class:`PermissionDenied` (decision attached).
        - ``confirm``: raise :class:`NeedsConfirmation` unless
          ``approval_token(tool, args)`` is in ``approvals``. The set is held
          by reference, so tokens added later are honored.
        - ``dry_run``: call ``simulators[tool]`` with the redacted args if
          present, else return :class:`DryRunResult`.
        - ``allow``: call the real tool with the redacted args.

        Returns a new dict of wrapped callables. Wrappers are also remembered
        by the gate so transaction rollback can dispatch inverse calls
        through them.
        """
        simulators = dict(simulators) if simulators else {}
        approvals = approvals if approvals is not None else set()
        wrapped = {}
        for name, fn in tools.items():
            wrapped[name] = self._make_wrapper(name, fn, simulators, approvals)
        self._guarded.update(wrapped)
        return wrapped

    def _make_wrapper(self, name, fn, simulators, approvals):
        def wrapper(**args):
            decision = self.check(name, args)
            verdict = decision.verdict
            if verdict == "deny":
                raise PermissionDenied(decision)
            if verdict == "confirm":
                token = approval_token(name, args)
                if token not in approvals:
                    raise NeedsConfirmation(decision, token)
            if verdict == "dry_run":
                sim = simulators.get(name)
                if sim is not None:
                    return sim(**decision.redacted_args)
                return DryRunResult(name, decision.redacted_args)
            # verdict is "allow", or "confirm" with a valid approval token.
            call_args = decision.redacted_args
            txn = self._active_txn
            journal_this = (txn is not None and not txn._rolling_back
                            and name in self.mutating)
            inverse_fn = None
            if journal_this:
                inverse_fn = self._inverses.get(name)
                if inverse_fn is None and txn.strict:
                    raise IrreversibleCall(name, decision)
            result = fn(**call_args)
            if journal_this:
                txn._record(decision.seq, name, call_args, result, inverse_fn)
            return result

        wrapper.__name__ = "guarded_%s" % name.replace(".", "_")
        wrapper.__doc__ = getattr(fn, "__doc__", None)
        return wrapper

    # ------------------------------------------------------------------ #
    # Transactions
    # ------------------------------------------------------------------ #

    def register_inverse(self, tool_name, inverse_fn):
        """Declare ``tool_name`` mutating and provide its compensation.

        ``inverse_fn(args, result)`` must return ``(inverse_tool_name,
        inverse_args)`` — the compensating call, executed via the same
        guarded tools on rollback (so it is policy-checked and audited).
        """
        self._inverses[tool_name] = inverse_fn
        self.mutating.add(tool_name)

    def mark_mutating(self, name):
        """Declare ``name`` mutating without providing an inverse."""
        self.mutating.add(name)

    def transaction(self, strict=True):
        """Create a :class:`Transaction` context manager (no nesting)."""
        return Transaction(self, strict=strict)

    # ------------------------------------------------------------------ #
    # Audit
    # ------------------------------------------------------------------ #

    def audit_to_json(self):
        """The full audit trail as a JSON string."""
        return json.dumps([d.to_dict() for d in self.audit])
