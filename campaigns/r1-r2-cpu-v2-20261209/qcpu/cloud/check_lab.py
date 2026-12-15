"""Check exported inventory, generator controls and release records offline."""
from datetime import datetime
import json
from pathlib import Path

here = Path(__file__).resolve().parent
records = here / "records"


def load(path):
    return json.loads(path.read_bytes())


def require(test, label):
    if not test:
        raise ValueError(label)


def check():
    lock = load(here.parent / "images.json")
    cluster = load(records / "cluster-verified.json")
    inventory = load(records / "environment.json")
    nodes = set(cluster["nodes"])
    workers = {"runtimeguard-worker-a", "runtimeguard-worker-b"}
    pilot = "runtimeguard-pilot"
    names = nodes | {pilot}
    require(nodes == workers | {"runtimeguard-control-plane"} and cluster["cluster_admin"], "Identity")
    for node in names:
        info = inventory[node]
        abi = "1064" if node in workers else ("1077" if node == pilot else "1074")
        kernel = "6.8.0-" + abi + "-azure"
        require(info["kernel"] == kernel and "booted and default " + kernel in
                (records / (node + ".kernel")).read_text(), "Kernel")
        require(info["cgroups"] == "cgroup2fs", "Cgroup")
        if node in nodes:
            state = cluster["nodes"][node]
            require(state["kernelVersion"] == kernel and state["kubeletVersion"] == "v1.30.14"
                    and state["containerRuntimeVersion"] == "containerd://2.2.1", "Runtime")
        if node in workers:
            linked = {p["program"] for p in info["lsm"] if p["link"]}
            require("bpf" in state["lsms"] and {"lsm_exec", "lsm_connect", "lsm_file_open"} <= linked,
                    "Missing hook")
    images = list(inventory["images"].values())
    require(images.count(lock["agent"]) == 2 and images.count(lock["manager"]) == 1, "Image lock")
    generator = (here / "generator.txt").read_text().strip()
    require(load(records / "scratch-exec.json")["n_errors"] == 1, "Missing failed control")
    for op in ("exec", "file"):
        cloud = load(records / ("azure-" + op + ".json"))
        require(cloud["image"] == generator and cloud["node"] == "runtimeguard-worker-a", "Generator")
        for record in (cloud["observation"], load(records / ("local-" + op + ".json"))):
            require(record["op"] == op and record["n"] == record["n_completed"] == 1
                    and record["n_errors"] == 0, "Smoke test")
    rates = load(here.parents[1] / "azure/preflight-20261209T110802Z/cost-scope.json")["rates"]
    starts = {}
    for line in (records / "start.log").read_text().splitlines():
        utc, action, node = line.split()
        if action == "starting":
            starts[node] = datetime.fromisoformat(utc)
    power = load(records / "power.json")
    require(len(power) == 4 and {row["vm"] for row in power} == names == set(starts), "Release scope")
    cost = 0
    for row in power:
        node = row["vm"]
        seconds = (datetime.fromisoformat(row["utc"]) - starts[node]).total_seconds()
        require(row["state"] == ["PowerState/deallocated"] and 0 < seconds < 1800, "Release")
        cost += rates[inventory[node]["size"]]["usd_per_hour"] * seconds / 3600
    print(f"4/4 released, illustrative compute only USD {cost:.4f}")


if __name__ == "__main__":
    check()
