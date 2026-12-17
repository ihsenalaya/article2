"""Network-free checks of the public record. No hardware commands or VM access."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys

here = Path(__file__).resolve().parent
campaign = here.parents[1]
repo = here.parents[3]
data = campaign/"experiments/HCPU"/here.name
review = campaign/"review/HCPU"/here.name

def need(ok, what):
    if not ok:
        raise ValueError(what)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read(name):
    return json.loads((data/name).read_bytes())

def checksums():
    count = 0
    historical = "be42cac4a3f6973d46a682cb88497350d7465c9c"
    for manifest, base in [(campaign/"review/HCPU/HCPU-R1-20261217/SHA256SUMS",campaign),
                           (here.parent/"HCPU-Trust-20261217/evidence/SHA256SUMS",None),
                           *((here.parent/f"H100-R{n}-20261217/SHA256SUMS",None) for n in range(3,7)),
                           (review/"SHA256SUMS",repo)]:
        seen = set()
        for line in manifest.read_text(encoding="utf-8").splitlines():
            want, name = line.split("  ",1)
            need(name not in seen, "duplicate " + name)
            seen.add(name)
            folder = base or (repo if name.startswith(("campaigns/","ebpf-agent/","operator/")) else manifest.parent)
            path = (folder/name).resolve()
            need(path.is_relative_to(repo), name)
            if manifest.parent.name == "H100-R4-20261217" and name == "ebpf-agent/internal/policy/gpu.go":
                raw = subprocess.check_output(["git","show",historical+":"+name],cwd=repo)
            else:
                raw = path.read_bytes()
            need(sha(raw)==want, name)
            count += 1
        print("OK", manifest.relative_to(repo),len(seen))
    print("Verified",count,"manifest entries, including the R4 source at its historical commit")

def inputs():
    first = read("first-check.json")
    image, model = read("image.json"),read("model-stream.json")
    inv = first["image_inventory"]
    need(inv["complete"] and inv["inventory_sha256"]==sha(json.dumps(image,sort_keys=True,separators=(",",":")).encode()),"image inventory")
    oci = (here.parent/"H100-R3-20261217/evidence/manifest.json").read_bytes()
    need(inv["image"]==image["image"]=="vllm/vllm-openai@sha256:"+sha(oci),"OCI identity")
    need([(x["sha256"],x["size"]) for x in image["layers"]]==
         [(x["digest"].split(":")[1],x["size"]) for x in json.loads(oci)["layers"]],"OCI layers")
    need(len(image["layers"])==40 and sum(x["size"] for x in image["layers"])==10036518499,"OCI size")
    need(inv["packages"]["vllm"]=="0.34.0" and all(image["packages"][k]==[v] for k,v in inv["packages"].items()),"packages")
    pinned = json.loads((here/"stage/inputs.json").read_bytes())["model"]
    actual = {x["name"]:x for x in model["files"]}
    need(model["complete"] and model["revision"]==pinned["revision"]==first["weights_streamed"]["revision"],"model")
    need(len(actual)==len(model["files"])==len(pinned["files"])==12 and sum(x["size"] for x in actual.values())==15242799511,"model size")
    for item in pinned["files"]:
        record = actual[item["name"]]
        need(item["size"]==record["size"] and ("sha256" not in item or record["sha256"]==item["sha256"]),item["name"])
    print("OK recorded image inventory, 40 layers and 12 model records including four shard hashes")

def hardware():
    first, last = read("first-check.json"),read("status.json")
    need(first["confirmed_deallocation"]["state"]==last["final_power"]=="PowerState/deallocated","power metadata")
    old = first["hardware"]
    need("bpf" not in old["observed"]["lsm"] and old["observed"]["kernel"]=="7.0.0-1016-azure-fde","initial boot")
    need(old["observed"]["module_loaded"]==last["host"]["driver"]=="595.91.07","driver")
    # Two redacted fields deliberately evaluate false. Compare just the readiness predicate.
    sys.path.insert(0,str(here/"host_v2"))
    import original_probe,host_probe
    cases = read("readiness-replay.json")
    sample = dict(old["observed"],boot_id="",cmdline_sha256="")
    need(sample["ready"]==cases["raw_ready"] and len(cases["replayed_cases"])==9,"readiness input")
    for probe, key in ((original_probe,"before"),(host_probe,"after")):
        actual = probe.evaluate(sample)
        need(actual["host_review"]==["boot_observation"]+cases[key] and
             not actual["may_start"] and not actual["may_release"],"redactions and readiness")
    for value, expected in cases["replayed_cases"].items():
        failed = host_probe.evaluate(dict(sample,ready=value))["host_review"]
        need(("gpu_ready_observed" not in failed) is expected,"readiness case")
    subprocess.run([sys.executable,"-B",str(here/"verify_run.py"),str(data)],check=True)
    rendered = sha((here/"k3s-r7/k3s-toml").read_bytes())
    need(rendered in (data/"k3s-final.log").read_text() and not last["k3s"]["model_admission_qualified"],"K3s scope")
    maa, signed, nvat = read("attest-result.json"),read("gpu-direct-summary.json"),read("nvat.json")
    need(maa["signature_verified_from_outside"] and maa["vm_id_match"] and maa["cpu"]=="sevsnpvm"
         and not maa["allow_inference"] and not maa["hardware_to_pod_binding"],"MAA summary")
    need(signed["signed_nonce"] and signed["external_signature"] and signed["mutations_rejected"]==2
         and signed["report_sha256"]==nvat["report_sha256"],"SPDM summary")
    need(nvat["result_code"]==0 and nvat["measres"]=="success" and not nvat["remote_token"]
         and not nvat["pod_binding"] and [m["code"] for m in nvat["mutations"]]==[504,508],"NVAT summary")
    need(set(nvat["chains"])=={"attestation-report","driver-rim","vbios-rim"},"chain coverage")
    for item in nvat["chains"].values():
        need(item["status"]=="valid" and item["ocsp-status"]=="good" and item["ocsp-response-valid"]
             and item["ocsp-nonce-matches"] and item["signature-verified"],"chain summary")
    print("OK public summaries. Rechecking signatures requires protected records. H0 inference 0, E10 0.")

if __name__ == "__main__":
    checksums()
    inputs()
    hardware()
    from confirm import check
    check(data)
