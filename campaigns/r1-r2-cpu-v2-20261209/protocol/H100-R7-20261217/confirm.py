"""Cross-check counts, identifiers and limits in the public, redacted record."""
import json
from datetime import datetime

def need(ok):
    if not ok:
        raise ValueError("inconsistent R7 evidence")

def check(base):
    def get(f):
        return json.loads((base/f).read_bytes())
    original=get("first-check.json")
    boot=(base/"pods/readiness.log").read_text()
    need("7.0.0-1019-azure-fde" in boot and "BOOT-CHECK-PASS" in (base/"pods/boot.log").read_text())
    need(get("pods/nvme-2.json")["controllers"]==[] and get("pods/nvme-2.json")["pci_nvme"]==0)
    mig=get("preflight/mig-confirm.json")
    need(mig["current"]==mig["pending"]=="[N/A]" and mig["detail_agrees"] and mig["visible_instances"]==0)
    need(all(mig[x]["result"]=="unsupported" for x in ("profile_inventory","gpu_instances","compute_instances")))
    native=get("pods/allocations.json")
    need(len(native["pods"])==2 and native["distinct_uids_containers_and_leaves"] and native["last_disk_entry_persisted"])
    paired=get("preflight/paired.json")
    need(len(paired["initial"])==2)
    for record,result in zip(native["pods"],paired["initial"]):
        need(record["verified"]==result["arithmetic"] and record["created"]==result["created"])
        need(result["pair"]["status"]=="incomplete" and len(result["pair"]["missing"])==3)
    extra=paired["extended"]
    need(extra["pair"]["double_read_consistent"] and extra["pair"]["status"]=="consistent")
    for run in paired["initial"]+[extra]:
        v=run["arithmetic"]
        need(v["consistent"] and v["checkpoint_uuid_matches_host_and_cuda"] and v["host_leaf_matches"])
        need(v["matched"]==v["expected"]==256 and v["synchronized"] and not v["admission"])
        need(not v["attestation_verified"] and not v["runtimeguard_enforcement_verified"])
    need(not extra["cleanup_within_70s"] and extra["namespace_absent_at_late_check"])
    need(extra["namespace_removal_observations"][-1]["namespace_count"]==0)
    need(all(r["gpu_process_count"]==0 for r in extra["namespace_removal_observations"]))
    print("OK three Pod diagnostics, one complete paired read, two partial paired reads, one cleanup timeout and eventual absence")
    inventory=get("preflight/cache.json")
    stack=json.loads((base/"preflight/bundle.summary").read_text().splitlines()[0])
    need(stack["stack"]==original["image_inventory"] and stack["model"]["complete"] and not stack["may_start"])
    need(inventory["image"]["manifest"]==stack["stack"]["image"].split("sha256:")[1])
    need(inventory["image"]["verified"] and inventory["image"]["layers"]==40)
    expected={f["name"]:(f["sha256"],f["size"]) for f in get("model-stream.json")["files"]}
    for check,cached in [("model-fetch",False),("model-recheck",True)]:
        records=[json.loads(line) for line in (base/("preflight/"+check+".jsonl")).read_text().splitlines()]
        files=[x for x in records if x.get("verified")]
        need(len(files)==12 and all(x["cached"]==cached for x in files))
        need({x["file"]:(x["sha256"],x["bytes"]) for x in files}==expected)
        need(records[-1]==inventory["model"])
    print("OK cached OCI inventory and Qwen files against independently streamed inputs")
    reports=set()
    for suffix,prefix in (("","pods/spdm-verified"),("-second","gpu-direct-summary")):
        result=get("nras/response"+suffix+".json")
        before=(base/("nras/before"+suffix+".txt")).read_text().strip()
        after=get("nras/after"+suffix+".json")
        digest=get(prefix+".json")["report_sha256"]
        need(digest==result["source_report_sha256"] and digest not in reports)
        reports.add(digest)
        need(result["signed_profile"]==result["device_profile"]=="4.0" and result["token_count"]==2)
        need(result["challenge_echo_match"] and result["device_digest_match"] and result["signatures_valid_at_receipt"])
        need(result["verdict"] and result["result_code"]==0 and not result["fresh_hardware_session"])
        need(before=="wrong aggregate verdict or device token digest")
        need(after["profile_consistent_at_receipt"] and not any(after[k] for k in ("hardware_verified","may_start","may_release")))
        need(set(after["rejected"])=={"wrong_challenge","stale_after_61_seconds","damaged_overall_signature","damaged_device_signature"})
    s=get("sessions.json")
    need(s["h0_inference"]==s["e10_trials"]==0 and len(s["intervals"])==5)
    elapsed=0
    prev=None
    for i in s["intervals"]:
        start,end=[datetime.fromisoformat(i[k].replace("Z","+00:00")) for k in ("start","confirmed_deallocated")]
        need(i["state"]=="PowerState/deallocated" and end>start and (prev is None or start>prev))
        need(abs((end-start).total_seconds()-i["seconds"])<1)
        elapsed+=i["seconds"]
        prev=end
    need(abs(elapsed-s["request_to_off_seconds"])<0.01 and round(elapsed*s["retail_compute_usd_per_hour"]/3600,4)==s["estimated_compute_usd"])
    print("OK two historical NRAS responses, five non-overlapping usage intervals, no model runs or key grants claimed")
