"""Offline two-read consistency check. A kubelet checkpoint alone never proves liveness."""
import json
from pathlib import Path
import re
import runpy
import sys

# Load the sibling's pure validators without running the CLI or changing the import path.
v = runpy.run_path(str(Path(__file__).resolve().parents[1] / "verify_pod_local.py"))
parse, need, leaf = (v[k] for k in ("parse", "need", "leaf"))
GPU = v["RESOURCE"]
CORE = ("pod.json", "pod-end.json", "cri.json", "cgroup", "cgroup-end", "checkpoint")
SECOND = ("cri-end.json", "checkpoint-end", "gpu.uuid", "gpu-end.uuid")
FILES = CORE + SECOND + ("pod.log",)
LIMIT = 16 * 1024 * 1024


def _text(data):
    need(type(data) in (str, bytes) and 0 < len(data) <= LIMIT, "invalid_record")
    return data.decode("utf-8-sig") if isinstance(data, bytes) else data


def _pod(p):
    need(p.get("kind") == "Pod" and p.get("apiVersion") == "v1", "pod_missing_or_not_found")
    m, s, status = p["metadata"], p["spec"], p["status"]
    need(m.get("deletionTimestamp") is None and status["phase"] == "Running", "pod_not_live")
    need(m["namespace"] and m["name"] and s["nodeName"] and re.fullmatch(v["UUID"], m["uid"]), "pod_identity")
    need(s["runtimeClassName"] == "nvidia" and len(s["containers"]) == 1
         and not any(s.get(k) for k in ("initContainers", "ephemeralContainers", "resourceClaims")),
         "unrecognized_workload")
    c = s["containers"][0]
    r = c["resources"]
    need(c["name"] == "cuda" and c["image"] == v["IMAGE"] and r["limits"][GPU] == "1"
         and r.get("requests", {}).get(GPU, "1") == "1", "application_or_gpu_limit")
    need(len(status["containerStatuses"]) == 1, "container_count")
    st = status["containerStatuses"][0]
    need(st["name"] == "cuda" and v["exact_number"](st["restartCount"], 0)
         and set(st["state"]) == {"running"} and isinstance(st["state"]["running"], dict)
         and v["image_id"](st["imageID"]) and not st.get("lastState", {}).get("terminated"),
         "container_not_live_or_restarted")
    need(re.fullmatch("containerd://[a-f0-9]{64}", st["containerID"]), "container_id")
    return (m["uid"], st["containerID"].split("://")[1], m["namespace"], m["name"], s["nodeName"],
            st["state"]["running"].get("startedAt"), st["imageID"])


def _cri(record, identity, cg):
    uid, cid, namespace, name = identity[:4]
    st, info = record["status"], record["info"]
    if isinstance(info, str):
        info = parse(info)
    need(st["state"] == "CONTAINER_RUNNING" and st["id"] == cid and st["metadata"]["name"] == "cuda"
         and v["exact_number"](st["metadata"].get("attempt", 0), 0) and v["image_id"](st["imageRef"])
         and type(info["pid"]) is int and info["pid"] > 1, "cri_not_live_or_changed")
    for key, value in (("pod.uid", uid), ("pod.name", name), ("pod.namespace", namespace),
                       ("container.name", "cuda")):
        need(st["labels"]["io.kubernetes." + key] == value, "cri_labels")
    rt = info.get("runtimeSpec", {})
    if isinstance(rt, str):
        rt = parse(rt)
    for k, expected in (("sandbox-uid", uid), ("sandbox-name", name), ("sandbox-namespace", namespace),
                        ("container-name", "cuda"), ("container-type", "container")):
        key = "io.kubernetes.cri." + k
        if key in rt.get("annotations", {}):
            need(rt["annotations"][key] == expected, "oci_identity")
    declared = rt.get("linux", {}).get("cgroupsPath")
    leaf(cg, uid, cid, declared)
    return (info["pid"], st.get("startedAt"), st["imageRef"], declared)


def _allocation(cp, uid):
    entries = [e for e in cp["Data"]["PodDeviceEntries"] if e["ResourceName"] == GPU]
    need(len(entries) == 1 and entries[0]["PodUID"] == uid and entries[0]["ContainerName"] == "cuda",
         "stale_or_ambiguous_checkpoint")
    devices = entries[0]["DeviceIDs"]
    need(isinstance(devices, dict) and devices and all(isinstance(x, list) and len(x) == 1
         for x in devices.values()), "ambiguous_allocation")
    ids = {x[0] for x in devices.values()}
    need(len(ids) == 1 and re.fullmatch("GPU-" + v["UUID"], next(iter(ids))), "invalid_gpu_uuid")
    return next(iter(ids))


def _measure(records, expected_uid):
    def text(key):
        return _text(records[key])
    def obj(key):
        return parse(text(key))
    need(all(k in records for k in CORE), "missing_liveness_or_initial_record")
    # The final Pod read can veto a positive checkpoint, including when a name was reused.
    identity = _pod(obj("pod.json"))
    need(expected_uid is None or expected_uid == identity[0], "unexpected_uid")
    need(_pod(obj("pod-end.json")) == identity, "pod_or_container_changed")
    cg, end = text("cgroup"), text("cgroup-end")
    need(cg.splitlines() == end.splitlines(), "leaf_path_or_inode_changed")
    seen = _cri(obj("cri.json"), identity, cg)
    if "cri-end.json" in records:
        need(_cri(obj("cri-end.json"), identity, end) == seen, "cri_identity_changed")
    initial = _allocation(obj("checkpoint"), identity[0])
    if "checkpoint-end" in records:
        need(_allocation(obj("checkpoint-end"), identity[0]) == initial, "allocation_changed")
    for key in ("gpu.uuid", "gpu-end.uuid"):
        if key in records:
            need(text(key).splitlines() == [initial], "host_gpu_mismatch")
    if "pod.log" in records:
        lines = text("pod.log").splitlines()
        need(lines and not any(row.lstrip().startswith("{") for row in lines[1:]), "ambiguous_cuda_record")
        result = parse(lines[0])
        need(result["uuid_sha256"] == v["digest"](initial.encode("ascii")), "cuda_uuid_mismatch")
    missing = [k for k in SECOND if k not in records]
    return dict(status="incomplete" if missing else "consistent", double_read_consistent=not missing,
                missing=missing, pod_and_leaf_pair=True, cri_leaf_compared=seen[3] is not None,
                cuda_uuid_correlated="pod.log" in records)


def verify_pair(records, *, expected_uid=None):
    """Map filenames to UTF-8 bytes or text. Return a sanitized result without identifiers."""
    result = dict(admission=False, attestation_verified=False, current_liveness_proven=False,
                  double_read_consistent=False)
    try:
        result.update(_measure(records, expected_uid))
    except v["Refusal"] as exc:
        result.update(status="rejected", reason=str(exc))
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError):
        result.update(status="rejected", reason="malformed_record")
    return result


def verify_folder(directory, *, expected_uid=None):
    records = {}
    try:
        base = Path(directory)
        for key in FILES:
            p = base / key
            if p.is_symlink():
                raise OSError()
            if p.exists():
                if not p.is_file() or p.stat().st_size > LIMIT:
                    raise OSError()
                records[key] = p.read_bytes()
    except OSError:
        return dict(verify_pair({}), reason="unreadable_evidence")
    return verify_pair(records, expected_uid=expected_uid)


if __name__ == "__main__":
    report = verify_folder(sys.argv[1]) if len(sys.argv) == 2 else verify_pair({})
    print(json.dumps(report, sort_keys=True))
    raise SystemExit({"consistent": 0, "incomplete": 3, "rejected": 2}[report["status"]])
