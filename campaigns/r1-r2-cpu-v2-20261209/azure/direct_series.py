"""Measure the three benign direct operations under the versioned Block 1 amendment."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

from bootstrap_pilot import CAMPAIGN, CONTROL, WORKERS
from qualify_mixed_roles import compare_roles, comparator_rules, signed_rules
from run_protected_resource_windows import CORRECTED, SELECTOR, signed_protection
from run_reference_load import write_json
from verify_file_policy import TOOLS
from verify_tetragon import verify_tetragon
from watch_permission_evidence import collect_permission_evidence

PROTOCOL = CAMPAIGN / "protocol"
def input_manifest():
    return json.loads((PROTOCOL / "direct-inputs.json").read_text())


def freeze_inputs(commit):
    root = CAMPAIGN.parent.parent
    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args], text=True).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or git("rev-parse","HEAD") != commit:
        raise ValueError("The complete frozen commit must match the checkout")
    if git("status","--porcelain","--untracked-files=no"):
        raise ValueError("Tracked files differ from the frozen source")
    for path in (PROTOCOL / "block1-direct-amendment.md", PROTOCOL / "direct-inputs.json", Path(__file__).resolve()):
        git("ls-files","--error-unmatch",str(path))
    manifest = input_manifest()
    binary = manifest["binary_sha256"]
    order = [{"pair":p,"conditions":list(condition_order(p))} for p in range(1,11)]
    if manifest["pair_order"] != order:
        raise ValueError("Scheduled order differs from the direct release")
    if manifest["runtimeguard_agent"] != json.loads((CORRECTED/"agent-image-input.json").read_text()):
        raise ValueError("Protected agent input differs from the direct release")
    if set(binary) != {"mint-test-decision","collect-evidence","verify-evidence","g1-runner"}:
        raise ValueError("The release must identify all four local helpers")
    if any(hashlib.sha256((TOOLS / ("r1r2-"+k)).read_bytes()).hexdigest() != v for k,v in binary.items()):
        raise ValueError("A local helper differs from the direct release")
    return {"protocol":"block1-direct-amendment","frozen_commit":commit,"binary_sha256":binary,
            "inputs_sha256":hashlib.sha256((PROTOCOL/"direct-inputs.json").read_bytes()).hexdigest(),
            "amendment_sha256":hashlib.sha256((PROTOCOL / "block1-direct-amendment.md").read_bytes()).hexdigest()}


def condition_order(pair):
    return ("tetragon", "runtimeguard") if pair % 2 else ("runtimeguard", "tetragon")


def check_nodes(bootstrap):
    inputs = input_manifest()
    document = json.loads(bootstrap.kubectl("effective-nodes", "get nodes -o json"))
    observed = {}
    for node in document["items"]:
        name = node["metadata"]["name"]
        info = node["status"]["nodeInfo"]
        observed[name] = (info["kernelVersion"], info["kubeletVersion"], info["containerRuntimeVersion"], info["osImage"])
    target = {n: (inputs["control_plane_kernel"] if n == CONTROL else inputs["worker_kernel"], inputs["kubelet"],
                  "containerd://"+inputs["containerd"], "Ubuntu 22.04.5 LTS") for n in (CONTROL, *WORKERS)}
    if observed != target:
        raise ValueError("Node versions differ from the functional qualification")


def check_tetragon_images(directory):
    expected = set(input_manifest()["tetragon_runtime_image_ids"])
    pods = json.loads(json.loads((directory/"tetragon-pods.json").read_text())["stdout"])["items"]
    observed = {c["imageID"] for p in pods for c in p["status"].get("containerStatuses", [])}
    if observed != expected:
        raise ValueError("Tetragon container images differ from the qualified images")


def check_runtime_images(bootstrap):
    manager = input_manifest()["operator_image_id"]
    pods = json.loads(bootstrap.kubectl("active-manager-pods",
                     "-n runtime-guard-operator-system get pods -o json"))["items"]
    if {c["imageID"] for p in pods for c in p["status"].get("containerStatuses", [])
            if c["name"] == "manager" and c["ready"]} != {manager}:
        raise ValueError("Manager is not ready with its qualified container image")


def register_fixtures(fixtures, seen):
    reference = {input_manifest()["fixture_image_id"]}
    uids = {r["uid"] for r in fixtures}
    if len(uids) != 4 or uids & seen or {r["image_id"] for r in fixtures} != reference:
        raise ValueError("Repeated Pod identity or unqualified fixture image")
    seen.update(uids)


def check_applied_maps(arm, fixtures):
    """Read the specific maps used by the active LSM links after policy application."""
    tool = "sudo -n /usr/sbin/bpftool -j"
    for worker in WORKERS:
        def archived(label):
            return json.loads(json.loads((arm.out / f"{worker}-bpf-{label}.json").read_text())["stdout"])
        linked = {link["prog_id"] for link in archived("links") if link.get("attach_type") == "lsm_mac"}
        map_ids = {i for program in archived("programs") if program["id"] in linked
                   and program.get("name") in {"lsm_exec","lsm_file_open","lsm_connect"} for i in program["map_ids"]}
        listed = json.loads(arm.record(worker+"-active-maps",arm.ssh(worker,tool+" map show",timeout=15)))
        maps = {m["name"]:m for m in listed if m["id"] in map_ids}
        if maps["events"]["type"] != "ringbuf" or maps["events"]["max_entries"] != 1048576:
            raise RuntimeError(f"{worker}: event ring differs from the direct qualification")
        for name in ("exec_rules","file_rules","net_rules"):
            arm.record(worker+"-"+name,arm.ssh(worker,f"{tool} map dump id {int(maps[name]['id'])}",timeout=15))
        for fixture in fixtures:
            if fixture["worker"] != worker:
                continue
            key = int(fixture["cgroup_id"]).to_bytes(8,"little").hex(" ")
            query = f"{tool} map lookup id {int(maps['cgroup_configs']['id'])} key hex {key}"
            config = json.loads(arm.record(fixture["name"]+"-active-cgroup",arm.ssh(worker,query,timeout=15)))
            value = config["value"]
            if isinstance(value,dict):
                modes = (value["enforcement_mode"],value["benchmark_mode"])
            else:
                data = [int(x,0) if isinstance(x,str) else x for x in value]
                modes = (data[0],data[5])
            if modes != (1,0):
                raise RuntimeError(f"{fixture['name']}: enforcing production mode was not active")


def runtime_condition(arm, snapshot, signer, verify_fixtures):
    leftovers = json.loads(arm.kubectl("tetragon-isolation", f"-n kube-system get pods,daemonsets -l {SELECTOR} -o json"))
    if leftovers["items"]:
        raise RuntimeError("Tetragon still present when starting RuntimeGuard")
    pub = CORRECTED/"transition-agent-public-key.hex"
    (arm.out/pub.name).write_bytes(pub.read_bytes())
    with signed_protection(arm,snapshot,signer) as (suffix, private_key):
        check_runtime_images(arm)
        ns = f"runtimeguard-mixed-{suffix}"
        arm.kubectl("mixed-role-namespace", f"create namespace {ns}")
        try:
            with collect_permission_evidence(arm, ns, "", duration_seconds=440,
                                             unit_prefix=f"runtimeguard-rg-proof-{suffix}", verifier_public_key=pub,
                                             retain_incomplete_appraisal=True):
                def configure(fixtures):
                    signed_rules(arm,ns,fixtures,private_key)
                    check_applied_maps(arm,fixtures)
                result = compare_roles(arm, ns, configure, verify_fixtures=verify_fixtures)
                # Retain exactly the same post-observation window regardless of verdict.
                time.sleep(65)
                return result
        finally:
            arm.kubectl("mixed-role-namespace-cleanup", f"delete namespace {ns} --timeout=70s", timeout=78)


def run_series(bootstrap, snapshot, signer, tetragon_manifest, release, first_pair):
    if hashlib.sha256(tetragon_manifest).hexdigest() != input_manifest()["tetragon_rendered_manifest_sha256"]:
        raise ValueError("The effective comparator rendering differs from the direct release")
    pairs = list(range(first_pair,11))
    write_json(bootstrap.out,"direct-release",{**release,"scheduled_pairs":pairs,
                "order":[condition_order(p) for p in pairs]})
    check_nodes(bootstrap)
    seen = set()
    outcomes = []
    for pair in pairs:
        trial = bootstrap.out/f"trial-{pair:02d}"
        trial.mkdir()
        for tool in condition_order(pair):
            arm = type(bootstrap)(bootstrap.config, trial/tool)
            print(f"Direct pair {pair}/10: {tool}",flush=True)
            row = {"pair":pair,"tool":tool,"started_utc":datetime.now(timezone.utc).isoformat(),"status":"started"}
            write_json(arm.out,"condition",row)
            try:
                def verify_fixtures(fixtures):
                    register_fixtures(fixtures,seen)
                if tool == "tetragon":
                    def measure(active, namespace, agents):
                        check_tetragon_images(active.out)
                        return compare_roles(active, namespace, lambda _: comparator_rules(active,namespace,agents),
                                             verify_fixtures=verify_fixtures)
                    result = verify_tetragon(arm,tetragon_manifest,check=measure)
                else:
                    result = runtime_condition(arm,snapshot,signer,verify_fixtures)
                    journal = (arm.out / "transition-verifier.jsonl").read_text().splitlines()
                    row["receipt_appraisal"] = json.loads(journal[-1])
                row.update(status="observed", matched_expected_effects=result["verified"])
            except Exception as exc:
                row.update(status="interrupted", error=f"{type(exc).__name__}: {exc}")
                raise
            finally:
                row["finished_utc"] = datetime.now(timezone.utc).isoformat()
                write_json(arm.out,"condition",row)
                outcomes.append(row)
                write_json(bootstrap.out,"series-progress",outcomes)
    return {"protocol":"block1-direct-amendment","observed_conditions":len(outcomes),"distinct_pod_uids":len(seen)}
