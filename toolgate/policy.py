"""Policy: an ordered set of rules plus a default verdict.

A policy is plain data (``from_dict`` / ``to_dict`` round-trip through JSON),
validated on load with collected, human-readable error messages.
"""

from .errors import PolicyError
from .rules import ACTIONS, Rule, rule_dict_errors

_POLICY_KEYS = {"default", "rules"}


def policy_dict_errors(d):
    """Validate a policy dict; return ALL problems as a list of strings.

    Used by ``Policy.from_dict`` (which raises on any problem) and by
    ``toolgate lint`` (which prints each problem).
    """
    if not isinstance(d, dict):
        return ["policy must be an object with a 'rules' list, got %s"
                % type(d).__name__]
    errs = []
    unknown = sorted(set(d) - _POLICY_KEYS)
    if unknown:
        errs.append("policy: unknown key(s) %s (valid: default, rules)"
                    % ", ".join(repr(k) for k in unknown))
    default = d.get("default", "deny")
    if default not in ACTIONS:
        errs.append("policy: unknown default action %r (valid: %s)"
                    % (default, ", ".join(ACTIONS)))
    rules = d.get("rules")
    if not isinstance(rules, list):
        errs.append("policy: 'rules' must be a list of rule objects")
        return errs
    seen = {}
    for i, rd in enumerate(rules):
        rid = rd.get("id") if isinstance(rd, dict) else None
        label = "rules[%d]" % i
        if isinstance(rid, str) and rid:
            label += " (id=%r)" % rid
        errs.extend(rule_dict_errors(rd, label))
        if isinstance(rid, str) and rid:
            if rid in seen:
                errs.append("policy: duplicate rule id %r (rules[%d] and "
                            "rules[%d])" % (rid, seen[rid], i))
            else:
                seen[rid] = i
    return errs


class Policy(object):
    """An ordered rule set with a default verdict for unmatched calls.

    Args:
        rules: iterable of :class:`Rule` instances (or rule dicts, which are
            converted via ``Rule.from_dict``).
        default: verdict when no rule matches — one of ``allow``,
            ``confirm``, ``deny``, ``dry_run`` (default ``"deny"``).
    """

    def __init__(self, rules, default="deny"):
        converted = []
        for r in rules:
            converted.append(r if isinstance(r, Rule) else Rule.from_dict(r))
        errs = []
        if default not in ACTIONS:
            errs.append("policy: unknown default action %r (valid: %s)"
                        % (default, ", ".join(ACTIONS)))
        seen = {}
        for i, r in enumerate(converted):
            if r.id in seen:
                errs.append("policy: duplicate rule id %r (rules[%d] and "
                            "rules[%d])" % (r.id, seen[r.id], i))
            else:
                seen[r.id] = i
        if errs:
            raise PolicyError("invalid policy: " + "; ".join(errs))
        self.rules = list(converted)
        self.default = default
        # Evaluation order: priority descending; ties keep declaration order
        # (sorted() is stable).
        self._ordered = sorted(self.rules, key=lambda r: -r.priority)

    def ordered_rules(self):
        """Rules in evaluation order (priority desc, then declaration)."""
        return list(self._ordered)

    def match(self, tool, args):
        """Return the highest-priority matching :class:`Rule`, or None."""
        for rule in self._ordered:
            if rule.matches(tool, args):
                return rule
        return None

    def to_dict(self):
        """JSON-able dict form (inverse of :meth:`from_dict`)."""
        return {"default": self.default,
                "rules": [r.to_dict() for r in self.rules]}

    @classmethod
    def from_dict(cls, d):
        """Build a Policy from a dict, validating everything first.

        Raises :class:`PolicyError` listing *all* problems found.
        """
        errs = policy_dict_errors(d)
        if errs:
            raise PolicyError("invalid policy: " + "; ".join(errs))
        return cls([Rule.from_dict(rd) for rd in d["rules"]],
                   default=d.get("default", "deny"))

    def __repr__(self):
        return "Policy(%d rules, default=%r)" % (len(self.rules), self.default)
