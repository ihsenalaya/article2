"""Offline consistency checks on verifier-owned private K3s records. No host operations."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib

from h0 import IMAGE, check

def assess(record, expected, config):
    """Check normalized observations. The caller must independently authenticate all three inputs."""
    check(record["versions"]==expected["versions"],"component drift")
    versions=expected["versions"]
    for k in ("kernel","k3s","containerd","toolkit","plugin","driver","vbios","firmware"):
        check(isinstance(versions[k],str) and versions[k] and versions[k] not in ("unknown","latest"),"missing component version")
    check(record["module_disk"]==record["module_loaded"]==record["smi_driver"]==versions["driver"],"driver mismatch")
    check(all(record[k] is True for k in ("module_signature_trusted","secure_boot","guest_snp","vtpm",
          "gpu_cc_on","gpu_ready","btf","cgroup_v2","no_concurrent_driver","network_before","network_after",
          "hook_failure_blocks","agent_loss_blocks","provisional_deny")),"missing host evidence")
    check(all("bpf" in record[k].strip().split(",") for k in ("lsm_host","lsm_agent")),"BPF-LSM inactive")
    check(record["node"]==expected["node"] and record["boot"]==expected["boot"] and
          record["uid"]==expected["uid"] and record["leaf"]==expected["leaf"] and
          type(record["leaf"]) is int and record["leaf"]>0,"identity drift")
    check(record["allocated_gpu"]==record["pod_gpu"]==record["attested_gpu"]==expected["gpu"]
          and expected["gpu"] and record["assignment_verified"] is True,"GPU allocation mismatch")
    check(record["pod_image"]==IMAGE and record["image_id"]==IMAGE.split("@")[1],"workload drift")
    check(record["gpu_limit"]==1 and type(record["gpu_limit"]) is int,"GPU count")
    check(record["pod_runtime"]==record["runtime_class_handler"]==record["decision_runtime"]=="nvidia","handler mismatch")
    check(record["runtime_class_name"]=="nvidia","unexpected RuntimeClass")
    check(hashlib.sha256(config).hexdigest()==expected["rendered_sha256"],"unexpected rendered containerd config")
    parsed=tomllib.loads(config.decode())
    version=parsed.get("version")
    check(version in (2,3) and type(version) is int,"unsupported config schema")
    plugin={2:"io.containerd.grpc.v1.cri",3:"io.containerd.cri.v1.runtime"}[version]
    runtime=parsed["plugins"][plugin]["containerd"]["runtimes"]["nvidia"]
    check(runtime["runtime_type"]=="io.containerd.runc.v2","runtime type")
    binary=runtime["options"]["BinaryName"]
    check(binary==expected["runtime_binary"] and binary.startswith("/") and ".." not in binary.split("/"),"unexpected runtime")
    for field in ("runtime_sha256","hook_sha256","agent_image_sha256","plugin_image_sha256"):
        check(re.fullmatch(r"[a-f0-9]{64}",expected[field]) and record[field]==expected[field],"digest drift")
    check(record["nvidia_injected"] is True and record["oci_hook_mandatory"] is True,"incomplete runtime chain")
    # Only worker CLOCK_MONOTONIC, same boot. No controller time is used.
    events=record["startup_ns"]
    order=[events[k] for k in ("provisional","d_checked","p_verified","effective","released","app_exec","device_open")]
    check(record["clock"]=="CLOCK_MONOTONIC" and all(type(n) is int and n>0 for n in order)
          and all(a<b for a,b in zip(order,order[1:])),"ambiguous or premature access")
    return dict(observations_consistent=True,config_schema=version,hardware_verified=False,may_start=False)

if __name__=="__main__":
    from preflight import strict_load
    cli=argparse.ArgumentParser()
    cli.add_argument("observations",type=Path)
    cli.add_argument("expected",type=Path)
    cli.add_argument("rendered_toml",type=Path)
    a=cli.parse_args()
    print(json.dumps(assess(strict_load(a.observations.read_bytes()),strict_load(a.expected.read_bytes()),a.rendered_toml.read_bytes())))
