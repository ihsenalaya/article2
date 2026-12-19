"""Reconcile a B1 record directory offline. Emit one JSON line per attempt."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from catalog import read, require


def unique_object(items):
    result = {}
    for name, value in items:
        require(name not in result, f"duplicate field {name}")
        result[name] = value
    return result


def decode(text):
    return json.loads(text, object_pairs_hook=unique_object)


def count(value):
    require(type(value) is int and 0 <= value < 2**64, f"invalid unsigned counter {value!r}")
    return value


def identity(row, *fields):
    values = tuple(row[key] for key in fields)
    require(all(isinstance(v, str) and v.strip() for v in values), f"missing identity in {fields}")
    return values


def node_delta(start, end, settled):
    """Use only the worker's monotonic clock and explicit cumulative map values."""
    require(identity(start, "boot") == identity(end, "boot") == identity(settled, "boot"),
            "worker boot changed")
    require(count(start["mono"]) < count(end["mono"]) < count(settled["mono"]),
            "out-of-order snapshots")
    delta = {}
    for key in ("generated", "emitted", "dropped"):
        a, b, c = (count(row[key]) for row in (start, end, settled))
        require(a <= b == c, f"{key} decreased or did not settle")
        delta[key] = c - a
    require(all(row["generated"] == row["emitted"] + row["dropped"]
                for row in (start, end, settled)),
            "node counters do not reconcile")
    return delta


def validate(get):
    """Read the same UTF-8/LF files as the B1-C recorder, one closed attempt at a time."""
    hashes = unique_object(line.split("  ", 1)[::-1] for line in get("SHA256SUMS").splitlines())

    def checked(filename):
        text = get(filename)
        require(hashlib.sha256(text.encode()).hexdigest() == hashes[filename],
                f"checksum mismatch in {filename}")
        return text

    def doc(name):
        return decode(checked(name + ".json"))

    slot = doc("slot")
    series, attempt, name = identity(slot, "series", "slot", "name")
    require(doc("complete")["ok"] is True, "attempt not closed")
    require(slot["kind"] in ("ladder", "mixed", "attribution"), "unknown B1 kind")
    attribution = slot["kind"] == "attribution"

    for role, ready in (("agent", "ready"), ("pod", "running")):
        before, after = doc(role + "-before"), doc(role + "-after")
        fields = ("uid", "container", "image")
        require(before[ready] is True and after[ready] is True and
                identity(before, *fields) == identity(after, *fields) and
                count(before["restarts"]) == count(after["restarts"]), f"{role} changed")
        if role == "agent":
            agent = before
        else:
            require(identity(before, "node") == identity(after, "node"), "node changed")
            pod = before

    start, end, settled = (doc("counters-" + phase) for phase in ("start", "end", "settled"))
    delta = node_delta(start, end, settled)
    windows = ["during", "after"] if attribution else ["before", "during", "after"]
    epoch = None
    for sequence, phase in enumerate(windows, 1):
        report = doc("T-" + phase)
        status = report["status"]
        require(report["spec"]["nodeName"] == pod["node"] and
                report["spec"]["targetRef"]["name"] == name and status["podUID"] == pod["uid"]
                and status["agentIntegrity"]["imageDigest"] == agent["image"],
                f"scope mismatch in {phase}")
        current = (*identity(status, "monitorID", "monitorEpoch", "policyHash"),
                   count(status["policyGeneration"]))
        require(epoch in (None, current) and count(status["evidenceSequence"]) == sequence,
                f"monitor, policy or sequence changed in {phase}")
        epoch = current
        # The Go status fields omit zeros. The three raw map snapshots never may.
        snapshot = start if phase == "before" else settled
        require(count(status.get("dropCount", 0)) == snapshot["dropped"],
                f"evidence disagrees with cumulative drop counter in {phase}")
        if phase != "before":
            expected = delta["dropped"] if phase == "during" else 0
            require(count(status.get("eventsDroppedSinceLastEvidence", 0)) == expected,
                    f"evidence disagrees with node loss in {phase}")

    # Only the load command contributes target attempts. Mixed slots have a separate command.
    ops = [decode(line) for line in checked("ops.jsonl").splitlines()]
    load, = [op for op in ops if op["kind"] == "cmd" and op["label"] == "load"]
    require(load["pod"] == name and load["rc"] == 0 and load["out_truncated"] is False,
            "incomplete generator record")
    if attribution:
        fixture = doc("fixture")
        require(fixture["metadata"]["name"] == name, "wrong generator fixture")
        container, = fixture["spec"]["containers"]
        target = container["command"][-4]
        require(slot["condition"] in ("A1", "A2", "A3") and
                (target == "-") == (slot["condition"] == "A1"), "ambiguous target")
        output = "cmd-load.out"
    else:
        target = load["argv"][1]
        output = f'cmd-{count(load["n"]):02d}.out'
    require(target == "/etc/hostname" or (attribution and target == "-"), "unknown B1 target")
    # Container logs can interleave wrapper diagnostics with the generator's JSON lines.
    lines = checked(output).splitlines()
    summaries = [decode(line) for line in lines if line.lstrip().startswith("{")]
    generator, = [row for row in summaries if "rategen" in row]
    require(count(generator["rategen"]) == 1 and count(generator["rate"]) == count(slot["rate"])
            and count(generator["failed"]) == 0,
            "unexpected generator result")
    iterations = count(generator["attempted"])
    require(iterations > 0, "empty generator run")
    behavior = status["behavior"]  # Cumulative Pod counts from T-after.
    opens = sum(count(behavior.get(field, 0)) for field in ("fileOpenAllowed", "fileOpenDenied"))
    return dict(series=series, slot=attempt, kind=slot["kind"], node=pod["node"],
                boot=start["boot"], agent_uid=agent["uid"], monitor_epoch=epoch[1],
                pod_uid=pod["uid"], start_mono=start["mono"], settled_mono=settled["mono"],
                generator_iterations=iterations, generator_text_lines=len(lines) - len(summaries),
                target_open_attempts=0 if target == "-" else iterations,
                pod_file_opens_final=opens, node_events=delta,
                node_loss_fraction=delta["dropped"] / delta["generated"] if delta["generated"] else None)


def run(args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("records", nargs="+", type=Path, help="B1 records/<attempt> directories")
    parser.add_argument("--git", action="store_true", help="read repository-relative paths from local HEAD")
    opts = parser.parse_args(args)
    failed = False
    seen = set()
    for path in opts.records:
        try:
            result = validate(lambda filename: read((path / filename).as_posix(), opts.git))
            key = result["series"], result["slot"]
            require(result["slot"] == path.name and key not in seen, "wrong or duplicate attempt")
            seen.add(key)
            print(json.dumps(dict(path=str(path), ok=True, **result)))
        except (OSError, ValueError, LookupError, TypeError, AttributeError) as err:
            print(json.dumps(dict(path=str(path), ok=False, error=str(err))))
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(run())
