"""Command-line interface: check / explain / lint a policy file.

Exit codes:
    check:   0 = allow or dry_run, 3 = confirm, 1 = deny, 2 = load/usage error
    explain: 0 on success, 2 = load/usage error
    lint:    0 = policy valid, 1 = problems found (each printed on its line)
"""

import argparse
import json
import sys

from .errors import PolicyError
from .gate import Gate
from .policy import Policy, policy_dict_errors

_VERDICT_EXIT = {"allow": 0, "dry_run": 0, "confirm": 3, "deny": 1}


def _read_json_file(path):
    """Return (data, None) or (None, problem-string)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh), None
    except OSError as e:
        return None, "cannot read policy file: %s" % e
    except ValueError as e:  # json.JSONDecodeError subclasses ValueError
        return None, "policy file is not valid JSON: %s" % e


def _load_gate(policy_path):
    """Return (gate, None) or (None, problem-string)."""
    data, err = _read_json_file(policy_path)
    if err:
        return None, err
    try:
        return Gate(Policy.from_dict(data)), None
    except PolicyError as e:
        return None, str(e)


def _parse_args_json(text):
    """Return (args-dict, None) or (None, problem-string)."""
    try:
        args = json.loads(text)
    except ValueError as e:
        return None, "args are not valid JSON: %s" % e
    if not isinstance(args, dict):
        return None, ("args must be a JSON object, got %s"
                      % type(args).__name__)
    return args, None


def cmd_check(ns):
    gate, err = _load_gate(ns.policy)
    if err:
        print(err, file=sys.stderr)
        return 2
    args, err = _parse_args_json(ns.args_json)
    if err:
        print(err, file=sys.stderr)
        return 2
    decision = gate.check(ns.tool, args)
    print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
    return _VERDICT_EXIT[decision.verdict]


def cmd_explain(ns):
    gate, err = _load_gate(ns.policy)
    if err:
        print(err, file=sys.stderr)
        return 2
    args, err = _parse_args_json(ns.args_json)
    if err:
        print(err, file=sys.stderr)
        return 2
    print(gate.explain(ns.tool, args))
    return 0


def cmd_lint(ns):
    data, err = _read_json_file(ns.policy)
    if err:
        print(err)
        return 1
    problems = policy_dict_errors(data)
    for p in problems:
        print(p)
    if problems:
        print("invalid: %d problem(s) found" % len(problems))
        return 1
    print("ok: policy is valid (%d rules, default=%s)"
          % (len(data.get("rules", [])), data.get("default", "deny")))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="toolgate",
        description="Capability firewall for agent tool calls: check, "
                    "explain, or lint a JSON policy.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser(
        "check", help="decide one call; prints the Decision as JSON "
                      "(exit 0 allow/dry_run, 3 confirm, 1 deny)")
    p_check.add_argument("policy", help="path to policy JSON file")
    p_check.add_argument("tool", help="tool name, e.g. fs.rm")
    p_check.add_argument("args_json", help="call args as a JSON object")
    p_check.set_defaults(func=cmd_check)

    p_explain = sub.add_parser(
        "explain", help="print a rule-by-rule trace of the decision")
    p_explain.add_argument("policy", help="path to policy JSON file")
    p_explain.add_argument("tool", help="tool name")
    p_explain.add_argument("args_json", help="call args as a JSON object")
    p_explain.set_defaults(func=cmd_explain)

    p_lint = sub.add_parser(
        "lint", help="validate a policy file (exit 1 on problems, "
                     "each printed)")
    p_lint.add_argument("policy", help="path to policy JSON file")
    p_lint.set_defaults(func=cmd_lint)

    ns = parser.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
