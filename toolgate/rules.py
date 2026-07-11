"""Rules: tool globs plus argument predicates.

A :class:`Rule` matches a call by tool name (``fnmatch``-style glob,
case-sensitive) and, optionally, by a list of argument predicates that must
*all* hold (AND). Predicates are purely lexical/structural comparisons on
top-level argument fields — there is no semantic understanding of values.
"""

import re
from fnmatch import fnmatchcase

from .errors import PolicyError

ACTIONS = ("allow", "confirm", "deny", "dry_run")
OPS = ("contains", "eq", "ge", "gt", "in", "le", "lt", "ne", "prefix",
       "regex", "suffix")
_NUMERIC_OPS = ("lt", "le", "gt", "ge")
_RULE_KEYS = {"id", "match", "action", "redact", "limits", "reason", "priority"}
_MATCH_KEYS = {"tool", "where"}
_PREDICATE_KEYS = {"field", "op", "value"}
_LIMIT_KEYS = {"max_calls", "max_arg_bytes"}


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _is_number(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def eval_predicate(pred, args):
    """Evaluate one predicate dict against an args dict.

    Returns ``(ok, detail)`` where ``detail`` is a short human-readable
    string used by ``Gate.explain``. A field missing from ``args`` makes the
    predicate False (for every op, including ``ne``).
    """
    field = pred["field"]
    op = pred["op"]
    value = pred.get("value")
    if not isinstance(args, dict) or field not in args:
        return False, "field %r missing from args" % (field,)
    actual = args[field]
    if op == "eq":
        ok = actual == value
    elif op == "ne":
        ok = actual != value
    elif op == "prefix":
        ok = (isinstance(actual, str) and isinstance(value, str)
              and actual.startswith(value))
    elif op == "suffix":
        ok = (isinstance(actual, str) and isinstance(value, str)
              and actual.endswith(value))
    elif op == "contains":
        try:
            ok = value in actual
        except TypeError:
            ok = False
    elif op == "regex":
        ok = isinstance(actual, str) and re.search(value, actual) is not None
    elif op in _NUMERIC_OPS:
        if _is_number(actual) and _is_number(value):
            if op == "lt":
                ok = actual < value
            elif op == "le":
                ok = actual <= value
            elif op == "gt":
                ok = actual > value
            else:
                ok = actual >= value
        else:
            ok = False
    elif op == "in":
        try:
            ok = actual in value
        except TypeError:
            ok = False
    else:  # unreachable for validated rules
        raise PolicyError("unknown op %r" % (op,))
    return ok, "actual=%r" % (actual,)


def predicate_errors(p, label):
    """Validate one predicate dict; return a list of problem strings."""
    if not isinstance(p, dict):
        return ["%s: predicate must be an object like "
                "{'field': ..., 'op': ..., 'value': ...}, got %s"
                % (label, type(p).__name__)]
    errs = []
    unknown = sorted(set(p) - _PREDICATE_KEYS)
    if unknown:
        errs.append("%s: unknown predicate key(s) %s (valid: field, op, value)"
                    % (label, ", ".join(repr(k) for k in unknown)))
    if not isinstance(p.get("field"), str) or not p.get("field"):
        errs.append("%s: predicate 'field' must be a non-empty string" % label)
    op = p.get("op")
    if op not in OPS:
        errs.append("%s: unknown op %r (valid: %s)"
                    % (label, op, ", ".join(OPS)))
        return errs
    if "value" not in p:
        errs.append("%s: predicate is missing a 'value'" % label)
        return errs
    v = p["value"]
    if op == "regex":
        if not isinstance(v, str):
            errs.append("%s: op 'regex' needs a string value, got %s"
                        % (label, type(v).__name__))
        else:
            try:
                re.compile(v)
            except re.error as e:
                errs.append("%s: invalid regex %r (%s)" % (label, v, e))
    elif op in _NUMERIC_OPS:
        if not _is_number(v):
            errs.append("%s: op %r needs a numeric value, got %s"
                        % (label, op, type(v).__name__))
    elif op == "in":
        if not isinstance(v, list):
            errs.append("%s: op 'in' needs a list value, got %s"
                        % (label, type(v).__name__))
    return errs


def rule_dict_errors(d, label="rule"):
    """Validate a rule dict; return a list of problem strings (empty = ok)."""
    if not isinstance(d, dict):
        return ["%s: rule must be an object, got %s" % (label, type(d).__name__)]
    errs = []
    unknown = sorted(set(d) - _RULE_KEYS)
    if unknown:
        errs.append("%s: unknown key(s) %s (valid: %s)"
                    % (label, ", ".join(repr(k) for k in unknown),
                       ", ".join(sorted(_RULE_KEYS))))
    rid = d.get("id")
    if not isinstance(rid, str) or not rid:
        errs.append("%s: 'id' must be a non-empty string" % label)
    match = d.get("match")
    if not isinstance(match, dict):
        errs.append("%s: 'match' must be an object with a 'tool' glob" % label)
    else:
        unknown_m = sorted(set(match) - _MATCH_KEYS)
        if unknown_m:
            errs.append("%s: unknown match key(s) %s (valid: tool, where)"
                        % (label, ", ".join(repr(k) for k in unknown_m)))
        tool = match.get("tool")
        if not isinstance(tool, str):
            errs.append("%s: match.tool must be a string glob pattern, got %s"
                        % (label, type(tool).__name__))
        where = match.get("where", [])
        if not isinstance(where, list):
            errs.append("%s: match.where must be a list of predicates" % label)
        else:
            for j, p in enumerate(where):
                errs.extend(predicate_errors(p, "%s: match.where[%d]" % (label, j)))
    action = d.get("action")
    if action not in ACTIONS:
        errs.append("%s: unknown action %r (valid: %s)"
                    % (label, action, ", ".join(ACTIONS)))
    redact = d.get("redact")
    if redact is not None:
        if (not isinstance(redact, list)
                or not all(isinstance(f, str) for f in redact)):
            errs.append("%s: 'redact' must be a list of arg field names "
                        "(strings)" % label)
    limits = d.get("limits")
    if limits is not None:
        if not isinstance(limits, dict):
            errs.append("%s: 'limits' must be an object" % label)
        else:
            unknown_l = sorted(set(limits) - _LIMIT_KEYS)
            if unknown_l:
                errs.append("%s: unknown limit(s) %s (valid: max_arg_bytes, "
                            "max_calls)" % (label,
                                            ", ".join(repr(k) for k in unknown_l)))
            for k in sorted(set(limits) & _LIMIT_KEYS):
                if not _is_int(limits[k]) or limits[k] < 0:
                    errs.append("%s: limits.%s must be a non-negative int"
                                % (label, k))
    if not isinstance(d.get("reason", ""), str):
        errs.append("%s: 'reason' must be a string" % label)
    if not _is_int(d.get("priority", 0)):
        errs.append("%s: 'priority' must be an int" % label)
    return errs


class Rule(object):
    """One declarative rule.

    Args:
        id: unique rule identifier.
        match: ``{"tool": <glob>, "where": [<predicate>, ...]}``. ``where``
            is optional; all predicates must hold (AND). A predicate whose
            field is missing from the args is False.
        action: one of ``allow``, ``deny``, ``confirm``, ``dry_run``.
        redact: optional list of arg field names replaced by ``"[REDACTED]"``
            before the tool sees them (takes effect on allow/dry_run).
        limits: optional ``{"max_calls": int, "max_arg_bytes": int}``.
        reason: human-readable justification, copied onto decisions.
        priority: higher wins; ties go to the first declared rule.
    """

    def __init__(self, id, match, action, redact=None, limits=None,
                 reason="", priority=0):
        self.id = id
        self.match = match
        self.action = action
        self.redact = redact
        self.limits = limits
        self.reason = reason
        self.priority = priority
        errs = rule_dict_errors(self.to_dict(),
                                "rule %r" % (id,) if isinstance(id, str) and id
                                else "rule")
        if errs:
            raise PolicyError("invalid rule: " + "; ".join(errs))
        # Normalized copies (validation passed, shapes are known-good).
        where = match.get("where") or []
        self.match = {"tool": match["tool"]}
        if where:
            self.match["where"] = [dict(p) for p in where]
        self.redact = list(redact) if redact is not None else None
        self.limits = dict(limits) if limits is not None else None

    @property
    def tool_glob(self):
        return self.match["tool"]

    @property
    def where(self):
        return self.match.get("where", [])

    def matches(self, tool, args):
        """True if the tool glob matches and every predicate holds."""
        if not fnmatchcase(tool, self.tool_glob):
            return False
        for p in self.where:
            ok, _ = eval_predicate(p, args)
            if not ok:
                return False
        return True

    def to_dict(self):
        """JSON-able dict form (inverse of :meth:`from_dict`)."""
        d = {"id": self.id, "match": self.match, "action": self.action,
             "priority": self.priority, "reason": self.reason}
        if self.redact is not None:
            d["redact"] = list(self.redact)
        if self.limits is not None:
            d["limits"] = dict(self.limits)
        return d

    @classmethod
    def from_dict(cls, d):
        errs = rule_dict_errors(d)
        if errs:
            raise PolicyError("invalid rule: " + "; ".join(errs))
        return cls(id=d["id"], match=d["match"], action=d["action"],
                   redact=d.get("redact"), limits=d.get("limits"),
                   reason=d.get("reason", ""), priority=d.get("priority", 0))

    def __repr__(self):
        return ("Rule(id=%r, match=%r, action=%r, priority=%r)"
                % (self.id, self.match, self.action, self.priority))
