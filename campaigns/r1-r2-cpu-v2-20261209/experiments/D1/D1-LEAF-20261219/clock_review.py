"""Replay D1 clock records locally.

Each row describes one worker's exchanges in a single burst. Bounds are
worker minus pilot in nanoseconds. Each clock uses its own best exchange.
The intervals apply at those exchanges. D1 compares identities and bytes
without estimating durations between hosts.
"""
import json
from pathlib import Path

import clocks_legacy as clocks
import replay_private_clocks
from design import A, B, HERE, digest, need


def _read(path):
    return json.loads(path.read_bytes())


def _inventory(folder, order, partial=False):
    directory = folder / "clocks"
    labels = [label for label in order if (directory / (label + ".json")).is_file()]
    need(labels == (order[:len(labels)] if partial else order),
         "incomplete clock sequence in " + folder.name)
    expected = {label + suffix for label in labels
                for suffix in (".json", "-summary.json", "-anchors.json")}
    need({p.name for p in directory.glob("*")} == expected,
         "unexpected or missing clock files in " + folder.name)
    return [(folder, label) for label in labels]


def _sequence(session):
    labels = ["admission"]
    # In this series admitted.json captures the initial image rollout, before
    # the first clock burst. Only an actual resumed session can be readmitted.
    power = [json.loads(row) for row in (session / "power.jsonl").read_bytes().splitlines()]
    if any("resumed" in row for row in power):
        labels.append("readmission")
    elif (session / "admitted.json").is_file():
        events = [json.loads(row) for row in (session / "progress.jsonl").read_bytes().splitlines()]
        end, = [e["utc"] for e in events if e["message"]=="clock qualification and admission complete"]
        need(_read(session / "admitted.json")["utc"] < end and
             not any(e.get("action")=="resume" for e in power), "initial rollout chronology")
    labels.append("closure")
    bursts = _inventory(session, labels)
    closure = bursts.pop()
    attempts = sorted((session / "attempts").glob("*"),
                      key=lambda f: _read(f / "start.json")["start"])
    for folder in attempts:
        status = _read(folder / "result.json")["status"]
        need(status in ("complete", "held"), "unclassified clock acquisition")
        bursts.extend(_inventory(folder, ["before", "during", "after"], status == "held"))
    bursts.append(closure)
    need({folder / "clocks" for folder, _ in bursts} ==
         {p for p in session.rglob("clocks") if p.is_dir() and any(p.iterdir())},
         "unclassified clock directory")
    return bursts


def _advance(stamp, previous):
    start, end, raw = (stamp[k] for k in ("monotonic_ns", "end_ns", "raw_ns"))
    need(previous[0] <= start <= end and previous[1] <= raw, "clock sample order")
    return end, raw


def diagnostics(session: Path, rows: list):
    """Append one row per burst and worker in acquisition order."""
    hosts = _read(session / "hosts.json")
    workers = [node for node in (A, B) if node in hosts]
    need(workers == ([A, B] if session.name.endswith("-split") else [A]), "clock workers")
    tools = {name: digest((HERE / name).read_bytes()) for name in clocks.TOOLS}
    previous = {node: ((0, 0), (0, 0)) for node in workers}
    for folder, label in _sequence(session):
        path = folder / "clocks"
        source = _read(path / (label + ".json"))
        need(source["label"] == label and source["reference"] == clocks.PILOT, "clock origin")
        need(source["tools_sha256"] == tools, "clock tool digests")
        summary = replay_private_clocks.summarize(source)
        need(summary == _read(path / (label + "-summary.json")), "clock summary replay")
        anchors = _read(path / (label + "-anchors.json"))
        need([obs["node"] for obs in source["observations"]] == workers
             and sorted(anchors) == workers, "clock roster")
        for obs in source["observations"]:
            node = obs["node"]
            report = summary["nodes"][node]
            anchor = clocks.anchor(obs, report)
            need(anchor == anchors[node], "clock anchor replay")
            for role, host in (("pilot", clocks.PILOT), ("worker", node)):
                need(anchor[role + "_boot_id"] == hosts[host]["boot"]
                     and obs[role]["kernel"] == hosts[host]["kernel"], "clock host identity")
            pilot, worker = previous[node]
            pilot = _advance(obs["pilot"]["clock"], pilot)
            worker = _advance(obs["worker"]["clock"], worker)
            for row in obs["samples"]:
                if row["status"] == "observed":
                    pilot = _advance(row["t4"], _advance(row["t1"], pilot))
                    worker = _advance(row["t3"], _advance(row["t2"], worker))
            previous[node] = _advance(obs["pilot_end"], pilot), worker
            real = report.get("realtime_ns", {})
            rows.append(dict(
                session=session.name, folder=folder.name, node=node, label=label,
                requested=report["requested_exchanges"], observed=report["observed_exchanges"],
                usable=report["monotonic_ns"]["usable_exchanges"], sample=anchor["sample"],
                width_ns=anchor["width_ns"], lower_ns=anchor["lower_ns"], upper_ns=anchor["upper_ns"],
                pilot_mono_ns=anchor["pilot_mono_ns"],
                realtime_sample=real.get("sample"), realtime_usable=real.get("usable_exchanges", 0),
                realtime_width_ns=real.get("width"), realtime_lower_ns=real.get("lower"),
                realtime_upper_ns=real.get("upper"),
                pilot_resolution_ns=obs["pilot"]["resolution_ns"],
                worker_resolution_ns=obs["worker"]["resolution_ns"],
                pilot_max_delta_ns=report["max_observed_client_clock_interval_difference_ns"],
                worker_max_delta_ns=report["max_observed_responder_clock_interval_difference_ns"]))
