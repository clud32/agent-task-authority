"""Observe or gate structured tool requests and proposed deliveries. Python 3.9+."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from uuid import uuid4


STATES = {"confirmed", "refuted", "unknown"}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False)


def read_object(path):
    return object_from(json.loads(path.read_text(encoding="utf-8-sig")), str(path))


def object_from(value, name):
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    return value


def strings(value, name):
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{name} must be an array of strings")
    return value


def check_names(value, checks, name):
    names = strings(value, name)
    if not set(names) <= checks.keys():
        raise ValueError(f"{name} references an undefined check")
    return names


def load_policy(path):
    policy = read_object(path)
    if not isinstance(policy.get("card"), str) or not policy["card"].strip():
        raise ValueError("policy must identify the active card and version")
    checks = object_from(policy["checks"], "checks")
    for name, spec in checks.items():
        object_from(spec, name)
        if not isinstance(spec.get("source"), str) or not spec["source"]:
            raise ValueError(f"{name} must name an evidence file")
        strings(spec["path"], f"{name}.path")
        canonical(spec["equals"])

    halt = object_from(policy.get("halt_when", {}), "halt_when")
    check_names(list(halt), checks, "halt_when")
    for name, states in halt.items():
        if not states or not set(strings(states, f"halt_when.{name}")) <= STATES:
            raise ValueError(f"halt_when.{name} must list recognized check states")

    tools = object_from(policy["tools"], "tools")
    for name, rules in tools.items():
        if not isinstance(rules, list):
            raise ValueError(f"{name} must list its allowed requests")
        authorized_inputs = set()
        for rule in rules:
            object_from(rule, name)
            authorized = canonical(object_from(rule["input"], f"{name}.input"))
            if authorized in authorized_inputs:
                raise ValueError(f"{name} has more than one rule for the same request")
            authorized_inputs.add(authorized)
            check_names(rule.get("require", []), checks, f"{name}.require")
            if "run" in rule:
                argv = strings(rule["run"], f"{name}.run")
                if not argv or not Path(argv[0]).is_absolute():
                    raise ValueError(f"{name}.run must name an absolute executable path")

    if "delivery" in policy:
        delivery = object_from(policy["delivery"], "delivery")
        check_names(delivery["claims"], checks, "delivery.claims")
        check_names(delivery.get("require", []), checks, "delivery.require")
        artifacts = object_from(delivery.get("artifacts", {}), "delivery.artifacts")
        if any(not isinstance(file, str) or not file for file in artifacts.values()):
            raise ValueError("delivery.artifacts must map names to paths")
    return policy


def inspect_checks(policy, base, names):
    results = {}
    sources = {}
    for name in dict.fromkeys(names):
        spec = policy["checks"][name]
        source = (base / spec["source"]).resolve()
        if source not in sources:
            try:
                raw = source.read_bytes()
                sources[source] = (json.loads(raw.decode("utf-8-sig")), sha256(raw).hexdigest())
            except (OSError, UnicodeError, ValueError):
                sources[source] = (None, None)

        observed, digest = sources[source]
        status = "unknown"
        if digest is not None:
            try:
                for key in spec["path"]:
                    observed = object_from(observed, name)[key]
                status = "confirmed" if canonical(observed) == canonical(spec["equals"]) else "refuted"
            except (KeyError, ValueError):
                status = "unknown"
        results[name] = {"status": status, "source_sha256": digest}
    return results


def matched_rule(policy, name, encoded):
    return next((item for item in policy["tools"].get(name, [])
                 if canonical(item["input"]) == encoded), None)


def halt_reasons(policy, results):
    return [f"card_halted:{name}:{results[name]['status']}"
            for name, states in policy.get("halt_when", {}).items() if results[name]["status"] in states]


def tool_decision(policy, base, request):
    name = request["tool_name"]
    if not isinstance(name, str) or not name:
        raise ValueError("tool_name must be a non-empty string")
    payload = object_from(request["tool_input"], "tool_input")
    encoded = canonical(payload)
    result = {"tool": name, "input_sha256": sha256(encoded.encode("ascii")).hexdigest(),
              "tool_use_id": request.get("tool_use_id"), "checks": {}}
    if name not in policy["tools"]:
        return {**result, "verdict": "outside_scope", "reasons": []}

    rule = matched_rule(policy, name, encoded)
    if rule is None:
        return {**result, "verdict": "block", "reasons": ["request_not_authorized"]}

    required = rule.get("require", [])
    result["checks"] = inspect_checks(policy, base, [*required, *policy.get("halt_when", {})])
    reasons = halt_reasons(policy, result["checks"])
    reasons.extend(f"{name}:{result['checks'][name]['status']}" for name in required
                   if result["checks"][name]["status"] != "confirmed")
    return {**result, "verdict": "block" if reasons else "allow", "reasons": reasons}


def delivery_decision(policy, base, proposal):
    delivery = policy["delivery"]
    claims = object_from(proposal["claims"], "claims")
    if any(not isinstance(value, str) or value not in STATES for value in claims.values()):
        raise ValueError("claim values must be confirmed, refuted, or unknown")
    if proposal["status"] not in ("ready", "held"):
        raise ValueError("delivery status must be ready or held")

    required_claims = delivery["claims"]
    required_checks = delivery.get("require", [])
    results = inspect_checks(policy, base, [*required_claims, *required_checks, *policy.get("halt_when", {})])
    reasons = halt_reasons(policy, results)
    for name, statement in claims.items():
        if name not in required_claims:
            reasons.append(f"{name}:unregistered_claim")
        elif statement != results[name]["status"]:
            reasons.append(f"{name}:expected_{results[name]['status']}")

    artifacts = {}
    if proposal["status"] == "ready":
        reasons.extend(f"{name}:missing_claim" for name in required_claims if name not in claims)
        reasons.extend(f"{name}:{results[name]['status']}" for name in required_checks
                       if results[name]["status"] != "confirmed")
        for name, filename in delivery.get("artifacts", {}).items():
            try:
                artifacts[name] = sha256((base / filename).read_bytes()).hexdigest()
            except OSError:
                reasons.append(f"{name}:artifact_unavailable")

    return {"verdict": "ready" if proposal["status"] == "ready" and not reasons else "held",
            "reasons": reasons, "checks": results, "artifacts": artifacts}


def log_event(path, entry):
    event = {"recorded_at": datetime.now(timezone.utc).isoformat(), **entry}
    with closing(sqlite3.connect(path, timeout=4)) as database, database:
        database.execute("CREATE TABLE IF NOT EXISTS guard_events (event TEXT NOT NULL)")
        database.execute("INSERT INTO guard_events (event) VALUES (?)", (canonical(event),))


def events(path, limit):
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as database:
        rows = database.execute("SELECT event FROM guard_events ORDER BY rowid DESC LIMIT ?", (limit,))
        return [json.loads(row[0]) for row in rows][::-1]


def assess(kind, policy_path, payload, log, *, observe=False):
    policy = load_policy(policy_path)
    base = policy_path.resolve().parent
    if kind == "tool":
        result = tool_decision(policy, base, payload)
    else:
        result = delivery_decision(policy, base, payload)
    event = {"kind": kind, "card": policy["card"],
             "mode": "observe" if observe else "enforce", **result}
    log_event(log, event)
    return event


def invoke(policy_path, request, log):
    """Execute only the owner-configured command for an allowed structured request."""
    policy = load_policy(policy_path)
    base = policy_path.resolve().parent
    request.setdefault("tool_use_id", uuid4().hex)
    verdict = tool_decision(policy, base, request)
    rule = matched_rule(policy, verdict["tool"], canonical(request["tool_input"]))
    if verdict["verdict"] == "outside_scope" or (rule and "run" not in rule):
        verdict.update(verdict="block", reasons=["no_configured_dispatch"])
    context = {"card": policy["card"], "mode": "enforce", "entry_point": "invoke"}
    log_event(log, {"kind": "tool", **context, **verdict})
    if verdict["verdict"] != "allow":
        print(canonical(verdict), file=sys.stderr)
        return 2

    try:
        result = subprocess.run(rule["run"], input=canonical(request["tool_input"]).encode("ascii"),
                                cwd=base, check=False)
    except (OSError, KeyboardInterrupt) as error:
        print(f"runtime_guard: {type(error).__name__} during execution; verify the effect before retrying",
              file=sys.stderr)
        return 3
    try:
        log_event(log, {"kind": "tool_result", **context, "tool_use_id": request["tool_use_id"],
                        "status": "exited", "exit_code": result.returncode})
    except (OSError, sqlite3.Error, KeyboardInterrupt) as error:
        print(f"runtime_guard: {type(error).__name__} after execution; verify the effect before retrying",
              file=sys.stderr)
        return 3
    return 0 if result.returncode == 0 else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    hook = commands.add_parser("hook", help="handle a synchronous tool hook")
    hook.add_argument("--observe", action="store_true", help="log verdicts without blocking")
    review = commands.add_parser("review", help="review a candidate delivery from standard input")
    dispatch = commands.add_parser("invoke", help="gate and run an explicitly configured tool")
    for command in (hook, review, dispatch):
        command.add_argument("--policy", required=True, type=Path)
        command.add_argument("--log", required=True, type=Path)
    show = commands.add_parser("events", help="read recent audit events")
    show.add_argument("--log", required=True, type=Path)
    show.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()

    try:
        if args.command == "events":
            if args.limit < 1:
                raise ValueError("limit must be positive")
            print(canonical(events(args.log, args.limit)))
            return 0

        payload = object_from(json.loads(sys.stdin.buffer.read()), "input")
        if args.command == "invoke":
            return invoke(args.policy, payload, args.log)
        if args.command == "review":
            result = assess("delivery", args.policy, payload, args.log)
            print(canonical(result))
            return 0 if result["verdict"] == "ready" else 2

        result = assess("tool", args.policy, payload, args.log, observe=args.observe)
        if result["verdict"] == "block" and not args.observe:
            print(canonical({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": ", ".join(result["reasons"])}}))
        return 0
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(f"runtime_guard: {type(error).__name__}", file=sys.stderr)
        # Codex treats exit 2 from a synchronous PreToolUse hook as a denial.
        if args.command == "hook" and args.observe:
            return 1
        return 2


if __name__ == "__main__":
    sys.exit(main())
