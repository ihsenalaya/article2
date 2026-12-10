#!/usr/bin/env python3
"""Stream one prepared measurement window from four nodes."""
import argparse
from contextlib import ExitStack
from io import BytesIO
import json
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import time

from replay_node_resources import ROLES

HERE = Path(__file__).resolve().parent
RECEIVER = """set -eu
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
tar -xf - -C "$scratch"
python3 "$scratch/sample_node_resources.py" --cgroups "$scratch/components.json" "$@"
"""


def bundle(components):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data in (
            ("sample_node_resources.py", (HERE / "sample_node_resources.py").read_bytes()),
            ("sample_cgroup.py", (HERE / "sample_cgroup.py").read_bytes()),
            ("components.json", json.dumps(components).encode()),
        ):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, BytesIO(data))
    return output.getvalue()


def command(node, ssh_config, arguments):
    target = node["name"]
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", target) is None:
        raise ValueError(f"Unexpected node name: {target}")
    receiver = ["sh", "-c", RECEIVER, "runtimeguard-sampler", *arguments]
    transport = node["transport"]
    if transport == "local":
        return receiver
    if transport == "docker":
        return ["docker", "exec", "-i", target, *receiver]
    if transport == "ssh" and ssh_config is not None:
        return ["ssh", "-F", str(ssh_config), target, shlex.join(receiver)]
    raise ValueError(f"{target}: missing SSH configuration or unrecognized transport")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clock-plan", type=Path, required=True)
    parser.add_argument("--ssh-config", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=float, required=True, help="whole capture timeout in seconds")
    args = parser.parse_args()
    plan = json.loads(args.clock_plan.read_text())
    if (set(plan["nodes"]) != set(ROLES) or len({n["name"] for n in plan["nodes"].values()}) != len(ROLES)
            or plan["measurement_end_reference_ns"] <= plan["measurement_begin_reference_ns"] or args.timeout <= 0):
        parser.error("requires four distinct nodes, an ordered window and a positive timeout")
    args.out.mkdir(parents=True, exist_ok=False)
    launches = []
    with ExitStack() as stack:
        try:
            for role in ROLES:
                node = plan["nodes"][role]
                lower, upper = node["monotonic_offset_interval_ns"]
                if upper < lower:
                    raise ValueError(f"{role}: reversed clock offset interval")
                offset = (lower + upper) // 2
                arguments = ["--out", "-", "--run-id", plan["run_id"], "--node-role", role,
                             "--begin-monotonic-ns", str(plan["measurement_begin_reference_ns"] + offset),
                             "--end-monotonic-ns", str(plan["measurement_end_reference_ns"] + offset)]
                output = stack.enter_context((args.out / f"{role}.jsonl").open("xb"))
                errors = stack.enter_context((args.out / f"{role}.stderr").open("xb"))
                source = bundle(node["components"])
                process = subprocess.Popen(command(node, args.ssh_config, arguments), stdin=subprocess.PIPE,
                                           stdout=output, stderr=errors)
                launches.append((role, process))
                with process.stdin as stream:
                    stream.write(source)
            deadline = time.monotonic() + args.timeout
            for _, process in launches:
                process.wait(timeout=max(0.01, deadline - time.monotonic()))
        finally:
            for _, process in launches:
                if process.poll() is None:
                    process.terminate()
            statuses = {}
            for role, process in launches:
                try:
                    statuses[role] = process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    statuses[role] = process.wait()
            (args.out / "capture-exits.json").write_text(json.dumps(statuses, indent=2) + "\n")
    if len(statuses) != len(ROLES) or any(statuses.values()):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
