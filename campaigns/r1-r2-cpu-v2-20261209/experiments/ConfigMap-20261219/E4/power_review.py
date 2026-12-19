"""Offline review of one E4 reservation. Read only the public power.jsonl.

The return value describes the supervisor's evidence of VM release. Collector
return codes are retained separately. Workload eligibility, restoration and the
private ledger's complete chain require independent checks.
"""
from datetime import datetime
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
from pathlib import Path
import re


A, B = "runtimeguard-worker-a", "runtimeguard-worker-b"
CORE = frozenset((A, "runtimeguard-control-plane", "runtimeguard-pilot"))
ALL = CORE | {B}
OFF = "VM deallocated"
CONFIRMED = "PowerState/deallocated"
# CPU-20261216 pricing snapshot. The pilot and control plane use D4s_v7,
# while each enrolled worker uses D8s_v7.
RATES = {"solo": Decimal("1.059"), "split": Decimal("1.588")}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def reject_constant(token):
    raise ValueError("nonfinite JSON value " + token)


def seconds(value):
    need(type(value) in (float, int) and math.isfinite(value) and value >= 0, "invalid timestamp")
    return value


def members(names, roles):
    need(type(names) is list and names and len(names) == len(set(names))
         and set(names) <= roles, "invalid or unreserved role")


def inventory(states, roles):
    need(type(states) is dict and set(states) == ALL
         and all(type(x) is str and x.startswith("VM ") for x in states.values()),
         "incomplete VM inventory")
    need(B in roles or states[B] == OFF, "worker B active outside reservation")


def ledger(totals, mode, proof_elapsed):
    """Check the closing public snapshot against the CPU campaign allowances."""
    need(totals["pending"] is None, "reservation still pending")
    total, active, worker_b = (totals[k] for k in ("seconds", "active", "worker_b"))
    # The supervisor samples the billed elapsed time after the last instance
    # view, or uses the same reading in recovery. The confirmation line is
    # logged after ledger release, so its timestamp is not a billing floor.
    minimum = math.ceil(proof_elapsed)
    need(all(type(v) is int for v in (total, active, worker_b))
         and 0 < minimum <= total <= 60*3600 and 0 <= active <= min(total, 52*3600)
         and (minimum if mode == "split" else 0) <= worker_b <= min(total, 6*3600),
         "inconsistent or excessive ledger times")
    usd = Decimal(str(totals["usd"]))
    need(usd.is_finite() and RATES[mode]*minimum/3600 <= usd <= 70, "invalid ledger cost")
    need(re.fullmatch(r"[a-f0-9]{64}", totals["chain"]), "invalid ledger chain digest")
    return dict(ledger_seconds=total, ledger_active_s=active, ledger_worker_b_s=worker_b,
                ledger_usd=str(usd), ledger_chain=totals["chain"], ledger_closed=True)


def inspect(session, data):
    match = re.fullmatch(r"([0-9]{8}T[0-9]{6}Z)-(solo|split)", session)
    need(match, "unexpected E4 session name")
    datetime.strptime(match[1], "%Y%m%dT%H%M%SZ")
    mode = match[2]
    roles = ALL if mode == "split" else CORE
    rows = [json.loads(line, object_pairs_hook=unique, parse_constant=reject_constant)
            for line in data.splitlines()]
    need(len(rows) >= 4 and all(type(r) is dict for r in rows), "incomplete power journal")
    first, lease, last = rows[0], rows[1], rows[-1]
    need(first["session"] == session and first["initial"] == dict.fromkeys(ALL, OFF),
         "session identity or initial state")
    members(lease["roles"], roles)
    need(lease["reservation"] == "E4" and set(lease["roles"]) == roles, "E4 role mismatch")
    limit = lease["limit"]
    need(type(limit) is int and 2100 <= limit <= 21600, "invalid reservation horizon")
    hourly = Decimal(str(lease["hourly"]))
    need(hourly == RATES[mode], "hourly rate differs from CPU-20261216")
    for marker, expected in (("initial", 0), ("session", 0), ("reservation", 1), ("roles", 1),
                             ("limit", 1), ("hourly", 1), ("confirmed", len(rows)-1),
                             ("totals", len(rows)-1)):
        need([i for i, row in enumerate(rows) if marker in row] == [expected],
             "missing, repeated or misplaced " + marker)

    previous_utc = previous_elapsed = 0
    actions = []
    release_started = False
    last_inventory = None
    for i, row in enumerate(rows):
        utc, elapsed = seconds(row["utc"]), seconds(row["elapsed"])
        need(previous_utc <= utc and previous_elapsed <= elapsed <= limit, "power chronology or deadline")
        previous_utc, previous_elapsed = utc, elapsed
        events = set(row) & {"views", "recovery_views", "instance_views", "action", "deallocation_requested"}
        need(len(events) <= 1 and (not events or 2 <= i < len(rows)-1), "misplaced power event")
        need(("inventory" in row) == ("recovery_views" in row), "unpaired recovery inventory")
        if "views" in row or "inventory" in row:
            last_inventory = row.get("views", row.get("inventory"))
            inventory(last_inventory, roles)
        if "resumed" in row:
            need(row["resumed"] == session and "views" in row and not release_started
                 and all(row["views"][role] == "VM running" for role in roles),
                 "resume identity or state")
        if "action" in row:
            need(not release_started and row["action"] in ("collect", "resume", "restore")
                 and type(row["rc"]) is int and not any(a == "restore" for a, _ in actions),
                 "invalid supervisor action order")
            actions.append((row["action"], row["rc"]))
        if "deallocation_requested" in row:
            members(row["deallocation_requested"], roles)
            release_started = True
        if "instance_views" in row or "recovery_views" in row:
            release_started = True
            codes = row.get("instance_views", row.get("recovery_views"))
            need(type(codes) is dict and set(codes) == roles
                 and all(type(v) is str and v.startswith("PowerState/") for v in codes.values()),
                 "instance view roster")
    need(first["utc"] < last["utc"] and first["elapsed"] < last["elapsed"], "empty reservation")
    interrupted = last.get("interrupted", False)
    need(type(interrupted) is bool, "invalid recovery flag")
    # Both the normal supervisor and close-only recovery append the successful
    # per-role proof immediately before recording the ledger release.
    proof = rows[-2]
    key = "recovery_views" if interrupted else "instance_views"
    expected = dict.fromkeys(roles, CONFIRMED)
    need(last_inventory == first["initial"] and proof.get(key) == expected
         and last["confirmed"] == expected, "missing final deallocation evidence")
    if not interrupted:
        need(rows[-3].get("views") == first["initial"], "missing final inventory")
    totals = ledger(last["totals"], mode, proof["elapsed"])
    codes = dict(actions)
    return dict(session=session, mode=mode, role_count=len(roles), roles=",".join(sorted(roles)),
                opened_utc=first["utc"], instance_views_utc=proof["utc"], confirmed_utc=last["utc"],
                limit_s=limit, elapsed_s=last["elapsed"], hourly=float(hourly),
                estimate_usd=float(hourly*Decimal(str(last["elapsed"]))/3600),
                deallocated=len(expected), interrupted=interrupted, collect_rc=codes.get("collect"),
                resumes=sum(action == "resume" for action, _ in actions), resume_rc=codes.get("resume"),
                restore_rc=codes.get("restore"), power_sha256=hashlib.sha256(data).hexdigest(), **totals)


def review(directory):
    """Validate one solo or split session and return a flat CSV-compatible row."""
    folder = Path(directory)
    path = folder / "power.jsonl"
    need(folder.is_dir() and not folder.is_symlink() and path.is_file() and not path.is_symlink(),
         "missing or linked power journal")
    try:
        return inspect(folder.name, path.read_bytes())
    except (OSError, KeyError, TypeError, InvalidOperation, OverflowError) as error:
        raise ValueError(f"invalid E4 power journal ({error})") from error
