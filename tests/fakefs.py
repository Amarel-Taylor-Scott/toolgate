"""Shared dict-based fake filesystem fixture for transaction tests.

Provides guarded create/write/delete tools over a plain dict, with inverses
registered, plus an ordered operation log for asserting execution order.
No real IO happens anywhere.
"""

from toolgate import Gate, Policy

ALLOW_ALL = [{"id": "allow-all", "match": {"tool": "*"}, "action": "allow",
              "priority": 0, "reason": "test policy"}]


def build_env(initial=None, rules=None, default="deny"):
    """Return ``(gate, tools, fs, log)``.

    - ``fs``: dict path -> content (the fake filesystem).
    - ``log``: ordered list of ``(op, path)`` tuples for every executed op.
    - ``tools``: guarded ``create`` / ``write`` / ``delete`` callables.
    """
    fs = dict(initial or {})
    log = []

    def fs_create(path, content):
        if path in fs:
            raise ValueError("create: path exists: %s" % path)
        fs[path] = content
        log.append(("create", path))
        return {"path": path}

    def fs_write(path, content):
        old = fs.get(path)
        fs[path] = content
        log.append(("write", path))
        return {"old": old}

    def fs_delete(path):
        old = fs.pop(path)
        log.append(("delete", path))
        return {"old": old}

    policy = Policy.from_dict({
        "default": default,
        "rules": rules if rules is not None else list(ALLOW_ALL),
    })
    gate = Gate(policy)

    def create_inverse(args, result):
        return ("delete", {"path": args["path"]})

    def write_inverse(args, result):
        if result["old"] is None:
            return ("delete", {"path": args["path"]})
        return ("write", {"path": args["path"], "content": result["old"]})

    def delete_inverse(args, result):
        return ("create", {"path": args["path"], "content": result["old"]})

    gate.register_inverse("create", create_inverse)
    gate.register_inverse("write", write_inverse)
    gate.register_inverse("delete", delete_inverse)

    tools = gate.guard({"create": fs_create, "write": fs_write,
                        "delete": fs_delete})
    return gate, tools, fs, log
