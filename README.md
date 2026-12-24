# toolgate

> A **capability firewall for agent tool calls**. toolgate is a pure,
> deterministic *decision engine* that sits between an agent and its tools:
> declarative policies decide per-call **allow / deny / confirm / dry-run /
> redact**, budgets cap usage, and mutating calls run inside **transactions
> with an undo journal** so a bad plan can be rolled back. toolgate never
> performs IO itself — it wraps the callables you give it and enforces
> decisions around them. Python 3.9+, stdlib only, zero dependencies.

## Why

An agent with tools is an agent with capabilities, and capabilities need
boundaries that live *outside* the model's judgment:

- **Policy as data.** Rules are plain JSON — diffable, lintable, reviewable,
  and testable without running an agent.
- **Budgets.** A loop that calls a tool 400 times should hit a wall at the
  number you chose, not at your API bill.
- **Dry-runs.** Route risky calls to a simulator (or a structured
  `DryRunResult`) so plans can be inspected before anything happens.
- **Plan-then-commit.** Mutating calls are journaled with registered
  inverses; if the plan goes sideways, `rollback()` replays the inverses in
  reverse order — through the same policy-checked, audited gate.

Everything is deterministic: no clock reads (you may inject one), no
randomness, no threads, no network. Same policy + same calls = same
decisions, always.

## Install

```bash
pip install git+https://github.com/Amarel-Taylor-Scott/toolgate
```

The package named `toolgate` on PyPI is a different project by another author.

Or vendor it — the package is a handful of stdlib-only files.

## Quickstart

### Guard a toy toolset

```python
from toolgate import Gate, Policy, PermissionDenied, NeedsConfirmation

policy = Policy.from_dict({
    "default": "deny",                       # unmatched calls are denied
    "rules": [
        {"id": "rm-tmp-only", "action": "allow", "priority": 10,
         "match": {"tool": "fs.rm", "where": [
             {"field": "path", "op": "prefix", "value": "/tmp/"}]},
         "reason": "rm is confined to /tmp"},
        {"id": "web-capped", "action": "allow", "priority": 5,
         "match": {"tool": "web.*"},
         "redact": ["api_key"],              # tool never sees the key
         "limits": {"max_calls": 2},         # budget: 2 calls, then deny
         "reason": "web calls capped and key-redacted"},
        {"id": "deploy-dry", "action": "dry_run", "priority": 5,
         "match": {"tool": "deploy.*"},
         "reason": "deploys are simulated"},
        {"id": "prod-confirm", "action": "confirm", "priority": 20,
         "match": {"tool": "deploy.prod"},
         "reason": "production needs a human"},
    ],
})

gate = Gate(policy)
approvals = set()
tools = gate.guard(
    {
        "fs.rm":         lambda path: "removed %s" % path,
        "web.get":       lambda url, api_key: "GET %s with %s" % (url, api_key),
        "deploy.stage":  lambda version: "STAGED %s FOR REAL" % version,
        "deploy.prod":   lambda version: "PROD %s FOR REAL" % version,
    },
    simulators={"deploy.stage": lambda version: "would stage %s" % version},
    approvals=approvals,
)

tools["fs.rm"](path="/tmp/scratch")          # 'removed /tmp/scratch'

try:
    tools["fs.rm"](path="/etc/passwd")       # no rule matches -> default deny
except PermissionDenied as e:
    print(e.reason)                          # 'default'

key = "sk-" + "x" * 30
tools["web.get"](url="https://a", api_key=key)   # tool sees '[REDACTED]'
tools["web.get"](url="https://b", api_key=key)   # budget now exhausted
try:
    tools["web.get"](url="https://c", api_key=key)
except PermissionDenied as e:
    print(e.reason)                          # 'budget_exhausted:rule:web-capped'

tools["deploy.stage"](version="1.2")         # 'would stage 1.2' (simulator)

try:
    tools["deploy.prod"](version="1.2")      # confirm rule wins on priority
except NeedsConfirmation as e:
    approvals.add(e.token)                   # a human said yes to THIS call
tools["deploy.prod"](version="1.2")          # 'PROD 1.2 FOR REAL'

print(gate.explain("fs.rm", {"path": "/etc/passwd"}))   # rule-by-rule trace
print(len(gate.audit))                       # every decision, incl. denials
```

### A transaction that rolls back

```python
from toolgate import Gate, Policy

fs = {"/app/config": "v1"}                   # toy state; any dict-like world

def create(path, content):
    fs[path] = content; return {"path": path}
def write(path, content):
    old = fs.get(path); fs[path] = content; return {"old": old}
def delete(path):
    return {"old": fs.pop(path)}

gate = Gate(Policy.from_dict({"default": "allow", "rules": []}))
gate.register_inverse("create", lambda args, res: ("delete", {"path": args["path"]}))
gate.register_inverse("write",  lambda args, res:
    ("delete", {"path": args["path"]}) if res["old"] is None
    else ("write", {"path": args["path"], "content": res["old"]}))
gate.register_inverse("delete", lambda args, res:
    ("create", {"path": args["path"], "content": res["old"]}))
tools = gate.guard({"create": create, "write": write, "delete": delete})

try:
    with gate.transaction(strict=True) as tx:
        tools["write"](path="/app/config", content="v2")
        tools["create"](path="/app/flag", content="on")
        raise RuntimeError("plan validation failed")   # bad plan!
except RuntimeError:
    pass

print(fs)          # {'/app/config': 'v1'} — auto-rollback restored everything
print(tx.state)    # 'rolled_back'
```

### CLI

```bash
toolgate check   policy.json fs.rm '{"path": "/tmp/x"}'   # Decision as JSON
toolgate explain policy.json fs.rm '{"path": "/etc/passwd"}'
toolgate lint    policy.json
```

`check` exits 0 for allow/dry_run, 3 for confirm, 1 for deny (2 for
load/usage errors). `lint` prints each problem and exits 1 if any.

## Policy reference

A policy is `{"default": <action>, "rules": [<rule>, ...]}`. `default`
(applied when no rule matches) is `"deny"` unless you say otherwise.

### Rule fields

| field | type | meaning |
|---|---|---|
| `id` | str | unique identifier (duplicates are a load error) |
| `match.tool` | str | tool-name glob (`fnmatch`, case-sensitive): `fs.*`, `db.v?`, `*` |
| `match.where` | list, optional | arg predicates; **all** must hold (AND) |
| `action` | str | `allow`, `deny`, `confirm`, or `dry_run` |
| `redact` | list, optional | arg field names replaced by `"[REDACTED]"` before the tool (or simulator) sees them; takes effect on allow/dry_run |
| `limits.max_calls` | int, optional | budget: how many allow/dry_run checks this rule may grant |
| `limits.max_arg_bytes` | int, optional | per-call cap on the UTF-8 byte length of the canonical JSON of the args (exactly at the limit passes) |
| `reason` | str | copied onto decisions and error messages |
| `priority` | int | higher wins; ties go to the first declared rule |

### Predicate ops

Each predicate is `{"field": <arg name>, "op": <op>, "value": <value>}`.
Predicates look at **top-level** arg fields; a missing field makes the
predicate false (for every op, including `ne`).

| op | true when |
|---|---|
| `eq` / `ne` | `actual == value` / `actual != value` |
| `prefix` / `suffix` | `actual` is a str and starts/ends with `value` |
| `contains` | `value in actual` (substring for strings, membership for lists) |
| `regex` | `actual` is a str and `re.search(value, actual)` matches |
| `lt` `le` `gt` `ge` | numeric comparison; non-numeric `actual` is false |
| `in` | `actual in value` (`value` must be a list) |

Type mismatches make a predicate false — they never raise at check time.
Value shapes (regex compiles, numeric ops get numbers, `in` gets a list) are
validated at load time with collected, human-readable errors.

### Decisions, budgets, audit

`gate.check(tool, args)` returns a `Decision` with `verdict`, `rule_id`,
`reason`, `redacted_args`, `seq` (strictly increasing per gate), `tool`, and
`t` (only if you passed `clock=` — toolgate never reads the clock itself).

Budget accounting lives in `check`: a check whose **final verdict** is
`allow` or `dry_run` consumes one call from the matched rule's `max_calls`
and from every matching gate-level budget (`gate.set_budget("web.*", 20)`).
`deny` and `confirm` verdicts consume nothing. When a budget is exhausted
the verdict flips to `deny` with reason `budget_exhausted:rule:<id>` or
`budget_exhausted:gate:<glob>`; an oversized call is denied with
`arg_bytes_exceeded:<id>`. Re-setting a gate budget resets its counter.

Every `check` — including the ones `guard` raises on — is appended to
`gate.audit` exactly once; `gate.audit_to_json()` serializes it.
`gate.explain(tool, args)` prints a rule-by-rule, predicate-by-predicate
trace with the final verdict; it consumes no budget and audits nothing.

### Guarded tools

`gate.guard(tools, simulators=None, approvals=None)` returns wrapped
callables that accept **keyword arguments only** (the kwargs are the args
dict the policy sees) and call `check` first:

- **deny** → raise `PermissionDenied(decision)`.
- **confirm** → raise `NeedsConfirmation(decision)` (which carries
  `.token`) unless `approval_token(tool, args)` is in `approvals`. The set
  is held by reference, so tokens added later are honored. Tokens are
  `f"{tool}:{sha256(canonical_json(args))}"` — approving one call does not
  approve the same tool with different args. An approved confirm call runs
  with its original args (redact takes effect only for allow/dry_run).
- **dry_run** → call `simulators[tool]` with the redacted args if present,
  else return `DryRunResult(tool, redacted_args)`.
- **allow** → call the real tool with the redacted args.

## Transactions & inverses

```python
gate.register_inverse("write", lambda args, result: ("write", {...}))  # marks mutating
gate.mark_mutating("send_email")   # mutating, but no inverse exists
with gate.transaction(strict=True) as tx:
    ...
```

- A tool is **mutating** iff its name is in `gate.mutating` — populated by
  `register_inverse` (which also stores the compensation) or explicitly by
  `mark_mutating` for tools without an inverse.
- Inside a transaction, each **executed** mutating call (verdict `allow`,
  or `confirm` with a valid approval) appends a JSON-able journal record
  `{"seq", "tool", "args", "result", "inverse"}` — `args` as the tool
  actually received them (post-redaction), `inverse` the inverse function's
  name or `None`. Dry-runs and denials are never journaled (nothing ran).
- **strict=True**: calling a marked-mutating tool with no registered
  inverse raises `IrreversibleCall` *before* executing it. **strict=False**
  lets it run with `inverse: None` in the journal; a later rollback undoes
  everything it can, then raises `RollbackIncomplete` listing the
  un-undoable entries (`.failures`, `.seqs`).
- `tx.rollback()` computes each entry's compensating call via
  `inverse_fn(args, result) -> (tool_name, inverse_args)` and executes it
  **in reverse journal order through the same guarded tools** — so inverses
  are themselves policy-checked, budget-consuming, and audited. An inverse
  denied by policy (or otherwise failing) is collected into
  `RollbackIncomplete` while the rest is still undone. The inverse's tool
  name must be guarded on this gate (most recent `guard()` wrapper wins).
- An uncaught exception inside the `with` block triggers automatic
  rollback, then the original exception is re-raised (if that rollback was
  itself incomplete, the `RollbackIncomplete` is stashed on
  `tx.rollback_error`). A clean exit without an explicit `commit()`
  auto-commits. `commit()` seals the transaction: any later `commit`/
  `rollback` raises `TransactionSealed`.
- **Nested transactions are not supported** — entering a second transaction
  while one is active raises `TransactionActive`. Sequential transactions
  on one gate are fine.

## API

| name | what it is |
|---|---|
| `Rule(id, match, action, redact=None, limits=None, reason="", priority=0)` | one declarative rule; `.matches(tool, args)`, `.to_dict()`, `Rule.from_dict(d)` |
| `Policy(rules, default="deny")` | ordered rule set; `.match(tool, args)`, `.to_dict()`, `Policy.from_dict(d)` (validates, collecting all problems) |
| `Gate(policy, clock=None)` | the decision engine |
| `Gate.check(tool, args)` | pure decision + budget accounting → `Decision` |
| `Gate.explain(tool, args)` | human-readable trace; consumes/audits nothing |
| `Gate.guard(tools, simulators=None, approvals=None)` | wrap callables with enforcement |
| `Gate.set_budget(tool_glob, max_calls)` | gate-level budget across tools |
| `Gate.register_inverse(name, fn)` / `Gate.mark_mutating(name)` | transaction bookkeeping |
| `Gate.transaction(strict=True)` | context manager → `Transaction` |
| `Gate.audit` / `Gate.audit_to_json()` | append-only decision log |
| `Decision` / `DryRunResult` | dataclasses; both `.to_dict()`-able / plain |
| `Transaction` | `.journal`, `.state`, `.commit()`, `.rollback()`, `.rollback_error` |
| `approval_token(tool, args)` | token for approving one exact call |
| `canonical_json(args)` / `arg_byte_len(args)` | the canonical encoding used for tokens and `max_arg_bytes` |
| exceptions | `ToolgateError` ← `PolicyError`, `PermissionDenied`, `NeedsConfirmation`, `IrreversibleCall`, `RollbackIncomplete`, `TransactionActive`, `TransactionSealed` |

CLI: `toolgate check|explain|lint` (see Quickstart for exit codes).

## Guarantees, mapped to tests

Every claim below is pinned by a deterministic test in `tests/`:

| guarantee | test |
|---|---|
| glob + every predicate op + AND + missing-field-is-false | `test_rules.TestGlobMatching` / `TestPredicateOps` / `TestWhereSemantics` |
| priority beats declaration order; ties → first declared; default verdict | `test_rules.TestPriority` / `TestDefaultVerdict` |
| load-time validation (unknown op/action, duplicate ids, bad glob type), all problems collected; round-trip | `test_policy.*` |
| the real tool / simulator receives redacted args | `test_gate.TestRedaction` (spy-asserted) |
| deny raises `PermissionDenied` carrying rule_id + reason, tool never runs | `test_gate.TestDeny` |
| rule + gate budgets exhaust to deny; exact `max_arg_bytes` boundary; confirm/deny consume nothing | `test_gate.TestBudgets` |
| confirm flow: raise, approve-by-token, token is args-specific | `test_gate.TestConfirmFlow` |
| dry-run: simulator result returned, else `DryRunResult` | `test_gate.TestDryRun` |
| explain names every rule, matched/skipped, failing predicate, final verdict; consumes nothing | `test_gate.TestExplain` |
| audit records every check exactly once, seq strictly increasing, JSON round-trip | `test_gate.TestAuditAndClock` |
| journal contents; rollback runs inverses in reverse and restores exact state | `test_txn.TestJournal` / `TestRollback` |
| auto-rollback re-raises the original; commit seals; denied inverse → `RollbackIncomplete` with partial undo, audited | `test_txn.TestRollback` |
| strict `IrreversibleCall` pre-empts execution; non-strict partial rollback lists un-undoable seqs | `test_txn.TestStrictMode` |
| 30 seeded random guarded plans on a fake filesystem all roll back to the exact initial state | `test_property.TestRollbackInvariant` |
| CLI exit codes 0/1/3, explain trace, lint prints each problem | `test_cli.TestCli` |

Run them: `python3 -m unittest discover -s tests -v` (74 tests).

## Limitations

Honest edges — by design or by scope:

- **Decisions are lexical/structural.** Predicates compare values; they do
  not understand them. A `prefix: /safe/` rule happily allows
  `/safe/../etc/passwd`, and a redacted field can be smuggled inside
  another field. Normalize/canonicalize args *before* the gate if that
  matters to you.
- **Single-threaded.** Budgets, audit, and transaction state are plain
  Python structures with no locking. One gate, one thread.
- **Inverses are best-effort compensation, not ACID.** There is no
  isolation or atomicity: other actors can observe intermediate state, a
  crash mid-rollback leaves partial state, and an inverse is only as
  correct as the function you registered.
- **Nested transactions are unsupported** (`TransactionActive`).
- **Redaction is shallow and execution-scoped.** Only top-level arg fields
  are redacted, only on allow/dry_run; deny/confirm decisions record the
  original args in the audit.
- **Predicates see top-level arg fields only** — no dotted paths into
  nested structures.
- **Nothing is persisted.** Audit, budgets, and journals live in memory on
  the gate; snapshot `audit_to_json()` / `tx.journal` yourself if you need
  durability.

## License

MIT © 2026 Amarel Taylor Scott
