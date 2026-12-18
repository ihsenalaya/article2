"""Reconcile D2 device-open exports. No controller, workload or verifier imports."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
SERIES = "E10-live-20261218-D1"
D2 = HERE.parents[1] / "experiments" / "HCPU" / "E10-device-20261218-D2"
DESIGN = "7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c"
ARMS = ("grant", "withhold")
FIXED = ("boot_sha256", "gpu_sha256", "image_sha256", "agent_and_tables_sha256")
PRIVATE = ("pod_uid_sha256", "decision_sha256", "policy_sha256", "observations_sha256")
POD_KEYS = set(FIXED + PRIVATE) | set(
    "slot arm generation configuration_sha256 path application_cgroup event open published_sha256 "
    "reports_verified boundaries terminal cleanup matched_expected_effect".split())
META = {"schema": "E10-D2-open/v1", "scope": "isolated targeted open only", "model_executed": False}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def object_once(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate JSON key")
    return result


def read(path):
    require(path.is_file() and not path.is_symlink(), f"missing or linked {path.name}")
    raw = path.read_bytes()
    obj = json.loads(raw, object_pairs_hook=object_once)
    require(type(obj) is dict, f"invalid document {path.name}")
    return obj, hashlib.sha256(raw).hexdigest()


def integer(n, low=1):
    return type(n) is int and n >= low


def digest(s):
    return type(s) is str and re.fullmatch("[0-9a-f]{64}", s)


def schedule():
    design, pin = read(HERE.parent / SERIES / "plan/frozen.json")
    require(pin == DESIGN and design["series"] == SERIES, "different design")
    slots = [s for s in design["slots"] if s.get("family") == "device"]
    expected = [dict(block=f"F-{n:02}", case=c, family="device", phase="functional", rep=n,
                     slot=f"D1-F-{c}-{n:02}")
                for n in range(1, 11) for c in ("gpu_allow", "gpu_deny")]
    require(slots == expected, "different device schedule")
    return [s["slot"].replace("D1-F-","D2-F-") for s in slots]


def arms(doc, slots, qualification):
    require(set(doc) == set(META) | {"qualification_only", "distinct_pods", "controls"}
            and all(doc[k] == v for k, v in META.items()) and doc["model_executed"] is False
            and doc["qualification_only"] is qualification, "wrong device scope or phase")
    pods = doc["controls"]
    require(type(pods) is list and integer(doc["distinct_pods"])
            and doc["distinct_pods"] == len(pods) == len(slots), "wrong number of Pods")
    for i, pod in enumerate(pods):
        require(type(pod) is dict and set(pod) == POD_KEYS and pod["arm"] == ARMS[i % 2]
                and pod["slot"] == slots[i], f"slot, order or fields at {slots[i]}")
    return pods


def check_pod(p, identity, seen, last):
    slot = p["slot"]
    for key in (*FIXED, *PRIVATE, "configuration_sha256"):
        require(digest(p[key]), f"{slot} invalid {key}")
    require(all(p[k] == identity[k] for k in FIXED), f"{slot} identity drift")
    for key in PRIVATE:
        require(p[key] not in seen[key], f"{slot} reused {key}")
        seen[key].add(p[key])
    require(p["path"] == "/dev/nvidia0" and integer(p["application_cgroup"])
            and integer(p["generation"]), f"{slot} target or generation")
    event, call = p["event"], p["open"]
    require(type(call) is dict and set(call) == {"opened", "errno", "begin", "end"}
            and type(call["opened"]) is bool and integer(call["errno"], 0)
            and call["opened"] == (call["errno"] == 0)
            and integer(call["begin"]) and integer(call["end"]), f"{slot} open result")
    require(type(event) is dict and set(event) == {"ns", "pid", "tid", "mode", "decision"}
            and all(integer(event[k]) for k in ("ns", "pid", "tid", "mode"))
            and event["mode"] == 1 and event["pid"] == event["tid"]
            and integer(event["decision"], 0) and event["decision"] <= 1
            and last < call["begin"] <= event["ns"] <= call["end"], f"{slot} event or order")
    frames, n = p["published_sha256"], p["reports_verified"]
    require(type(frames) is list and integer(n) and len(frames) == n and all(map(digest, frames))
            and len(set(frames)) == n and seen["frames"].isdisjoint(frames), f"{slot} report sequence")
    seen["frames"].update(frames)
    tips = p["boundaries"]
    require(type(tips) is list and len(tips) == 2, f"{slot} boundaries")
    for phase, tip in zip(("pre", "post"), tips):
        require(type(tip) is dict and set(tip) == {"phase", "sequence", "valid",
                "authorized_and_compliant", "conformance"} and tip["phase"] == phase
                and tip["valid"] is True and type(tip["authorized_and_compliant"]) is bool
                and tip["conformance"] in ("conform", "violation", "incomplete")
                and integer(tip["sequence"]) and tip["sequence"] <= n, f"{slot} {phase} report")
    pre, post = tips
    require(pre["sequence"] < post["sequence"] and pre["authorized_and_compliant"]
            and pre["conformance"] == "conform", f"{slot} initial authorization or report order")
    require(type(p["terminal"]) is str and re.fullmatch("[a-z][a-z_]*", p["terminal"])
            and type(p["cleanup"]) is list and len(p["cleanup"]) == 2
            and all(type(b) is bool for b in p["cleanup"]), f"{slot} retirement evidence")

    opened, err, decision = call["opened"], call["errno"], event["decision"]
    allow = p["arm"] == "grant"
    denied = not opened and err == 1 and decision == 1
    match = ((opened and decision == 0) if allow else denied) and (
        post["authorized_and_compliant"] is allow
        and post["conformance"] == ("conform" if allow else "violation"))
    require(p["matched_expected_effect"] is match, f"{slot} inconsistent effect summary")
    out = {k: p[k] for k in ("slot", *PRIVATE, "application_cgroup", "generation",
                              "configuration_sha256", "reports_verified", "terminal")}
    out.update(opened=opened, errno=err, effect="opened" if opened else "EPERM" if err == 1 else "other_error",
               begin_ns=call["begin"], event_ns=event["ns"], end_ns=call["end"],
               pid=event["pid"], tid=event["tid"], mode=event["mode"], decision=decision,
               attributed_eperm_in_view=denied, expected_effect_and_report=match,
               tables_empty_00=p["cleanup"][0], tables_empty_01=p["cleanup"][1],
               terminal_report_sha256=frames[-1])
    for tip in tips:
        stem = tip["phase"] + "_"
        for k in ("sequence", "valid", "authorized_and_compliant", "conformance"):
            out[stem + k] = tip[k]
        out[stem + "report_sha256"] = frames[tip["sequence"] - 1]
    return out


def reconcile(root, minimum=0):
    slots = schedule()
    freeze, freeze_hash = read(root / "freeze.json")
    require(freeze["schema"] == "E10-D2-v1" and freeze["design_sha256"] == DESIGN, "wrong D2 design")
    names = sorted(f.name for f in root.glob("open-pairs-*.json"))
    require(len(names) <= 10 and names == [f"open-pairs-{i:02}.json" for i in range(1, len(names)+1)],
            "missing or misnamed prefix")
    require(len(names) >= minimum, "insufficient device pairs")
    rows, history, seen = [], [], {k: set() for k in (*PRIVATE, "frames")}
    last = 0
    for i, name in enumerate(["controls.json"] + names):
        doc, file_hash = read(root / name)
        expected = slots[:2*i] if i else ["D2-control-" + arm for arm in ARMS]
        pods = arms(doc, expected, i == 0)
        if i == 0:
            identity = {k: pods[0][k] for k in FIXED}
            require(identity["boot_sha256"] == freeze["boot_sha256"], "wrong D2 boot")
        else:
            # JSON comparison by canonical encoding also detects false -> 0 and 1 -> 1.0.
            require(json.dumps(pods[:-2], sort_keys=True) == json.dumps(history, sort_keys=True),
                    f"rewritten earlier slots in {name}")
            history = pods
        row = dict(phase="functional_device_open" if i else "qualification_only",
                   pair=f"{i:02}" if i else "D2", source=name, source_sha256=file_hash,
                   freeze_sha256=freeze_hash, design_sha256=DESIGN,
                   model_executed=False, path="/dev/nvidia0", **identity)
        for pod in pods[-2:]:
            result = check_pod(pod, identity, seen, last)
            last = result["end_ns"]
            row.update({pod["arm"] + "_" + k: v for k, v in result.items()})
        row["reports_verified_total"] = sum(p["reports_verified"] for p in pods[-2:])
        row["paired_open_and_attributed_denial_in_view"] = (
            row["grant_opened"] and row["grant_decision"] == 0 and row["withhold_attributed_eperm_in_view"])
        row["both_effects_and_reports_expected"] = all(p["matched_expected_effect"] for p in pods[-2:])
        row["all_table_reads_empty"] = all(all(p["cleanup"]) for p in pods[-2:])
        row["both_terminal_revoked"] = all(p["terminal"] == "revoked" for p in pods[-2:])
        rows.append(row)
    return rows


def render(rows):
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode("utf-8")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, default=D2)
    cli.add_argument("--require-pairs", type=int, default=0, choices=range(11))
    cli.add_argument("--csv", type=Path, help="write a new UTF-8 CSV instead of stdout")
    args = cli.parse_args()
    try:
        table = reconcile(args.root, args.require_pairs)
        data = render(table)
        if args.csv is None:
            sys.stdout.buffer.write(data)
        else:
            with args.csv.open("xb") as output:
                output.write(data)
        print(f"D2 qualification separate, {len(table)-1}/10 functional open pairs represented, "
              "inference outside scope", file=sys.stderr)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        cli.error(str(exc))
