"""Validate the disposable guest test against the two earlier inventories."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def require(test, label):
    if not test:
        raise ValueError(label)


def check(path):
    data = path.read_bytes()
    require(data.endswith(b"\n"), "Unterminated stream")
    rows = [json.loads(line) for line in data.splitlines()]
    require([r["phase"] for r in rows] == ["boot","before","engaged","event","released","complete"],
            "Unexpected stage")
    boot, before, engaged, event, released, _ = rows
    require(boot["kernel"] == "6.8.0-1064-azure" and "bpf" in boot["lsms"].split(","), "Guest")
    inventory = json.loads((HERE.parents[1]/"cloud/records/environment.json").read_bytes())
    names = {"lsm_exec", "lsm_connect", "lsm_file_open"}
    full = names | {"lsm_bpf_lock"}
    for phase, expected, success in [(before,names,True), (engaged,full,False), (released,set(),True)]:
        hooks = phase["links"]
        require({h["name"] for h in hooks} == expected and len(hooks) == len(expected), "Hook set")
        for field in ("link","program"):
            require(len({h[field] for h in hooks if h[field] > 0}) == len(expected), "Link identity")
        require(phase["success"] is success and phase["eperm"] is not success, "Load effect")
    require(all(x in engaged["links"] for x in before["links"]), "Original hooks changed")
    require(event["type"] == 5 and event["mode"] == event["decision"] == event["tgid"] == 1
            and event["timestamp_ns"] > 0, "Missing denial witness")
    for suffix in ("a","b"):
        worker = inventory["runtimeguard-worker-"+suffix]
        require(worker["kernel"] == boot["kernel"] and worker["cgroups"] == "cgroup2fs", "Worker kernel")
        require({p["program"]:p["tag"] for p in worker["lsm"]} ==
                {h["name"]:h["tag"] for h in engaged["links"]}, "Program tag mismatch")
        require({p["program"] for p in worker["lsm"] if p["link"]} == names, "Original scope")
    return dict(kernel=boot["kernel"], matched_worker_inventories=2,
                matched_tags_per_worker=len(full), linked_counts=[len(r["links"]) for r in (before,engaged,released)],
                control_load_succeeded=[r["success"] for r in (before,engaged,released)],
                denied_event_type=event["type"], azure_lock_exercised=False, formal_repetitions=0)


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
