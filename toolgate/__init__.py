"""toolgate — a capability firewall for agent tool calls.

A pure, deterministic decision engine that sits between an agent and its
tools: declarative policies decide per-call allow / deny / confirm /
dry-run / redact, budgets cap usage, and mutating calls run inside
transactions with an undo journal so a bad plan can be rolled back.
toolgate never performs IO itself — it wraps the callables you give it and
enforces decisions around them.

Quick tour::

    from toolgate import Gate, Policy

    policy = Policy.from_dict({
        "default": "deny",
        "rules": [{"id": "tmp-only", "action": "allow", "priority": 10,
                   "match": {"tool": "fs.*", "where": [
                       {"field": "path", "op": "prefix", "value": "/tmp/"}]},
                   "reason": "fs confined to /tmp"}],
    })
    gate = Gate(policy)
    tools = gate.guard({"fs.rm": lambda path: "rm " + path})
    tools["fs.rm"](path="/tmp/x")      # runs
    tools["fs.rm"](path="/etc/passwd") # raises PermissionDenied
"""

from .errors import (IrreversibleCall, NeedsConfirmation, PermissionDenied,
                     PolicyError, RollbackIncomplete, ToolgateError,
                     TransactionActive, TransactionSealed)
from .gate import (REDACTED, Decision, DryRunResult, Gate, approval_token,
                   arg_byte_len, canonical_json)
from .policy import Policy, policy_dict_errors
from .rules import ACTIONS, OPS, Rule
from .txn import Transaction

__version__ = "0.1.0"

__all__ = [
    "ACTIONS",
    "OPS",
    "REDACTED",
    "Decision",
    "DryRunResult",
    "Gate",
    "IrreversibleCall",
    "NeedsConfirmation",
    "PermissionDenied",
    "Policy",
    "PolicyError",
    "RollbackIncomplete",
    "Rule",
    "ToolgateError",
    "Transaction",
    "TransactionActive",
    "TransactionSealed",
    "approval_token",
    "arg_byte_len",
    "canonical_json",
    "policy_dict_errors",
    "__version__",
]
