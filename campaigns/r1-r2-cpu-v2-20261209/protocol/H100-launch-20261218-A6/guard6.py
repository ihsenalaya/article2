"""One preregistered H0 path, no engine fallback, image or device mutation."""
import hashlib
import json
import os
import re
from pathlib import Path

PROFILE="H0-A6-native-no-autotune"
IMAGE="vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484"
ALLOWED_ENGINES=("transformers","vllm")
BLOCKED_EXE={"sh","bash","zsh","ksh","dash","busybox","c++","ninja","nvcc","nvlink","fatbinary","cudafe++","cicc"}
RUNTIME={"VLLM_CONFIDENTIAL_COMPUTE":"1","VLLM_RAISE_ON_LOGIT_NANS":"1","VLLM_USE_FLASHINFER_SAMPLER":"0",
         "HF_HUB_OFFLINE":"1","TRANSFORMERS_OFFLINE":"1","RG_AUTHORIZED_PHASE":"H0"}
FORBIDDEN={"FLASHINFER_AUTOTUNE_TIMER","VLLM_USE_V2_MODEL_RUNNER","VLLM_FLASHINFER_AUTOTUNE_SKIP_OPS",
           "VLLM_ATTENTION_BACKEND","FLASHINFER_JIT_DIR","LD_PRELOAD"}
SHA=re.compile("[0-9a-f]{64}")
def need(condition,reason):
    if not condition:raise ValueError(reason)
def digest(b):return hashlib.sha256(b).hexdigest()
def manifest_bytes(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def env(pinned):
    need(SHA.fullmatch(pinned) is not None,"invalid stack pin")
    return dict(RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pinned)
def env_check(entries,pinned):
    required={**RUNTIME,**env(pinned)}
    seen=set()
    for entry in entries:
        name,sep,value=entry.partition("=")
        need(name not in FORBIDDEN,"forbidden override "+name)
        if name in required:
            need(name not in seen and sep and value==required[name],"environment drift "+name)
            seen.add(name)
    need(seen==set(required),"missing environment pins")
def pod_check(spec,pinned):
    need(spec.get("runtimeClassName")=="nvidia" and not any(spec.get(k) for k in
         ("hostPID","hostNetwork","hostIPC","shareProcessNamespace","ephemeralContainers","initContainers")),
         "unisolated Pod")
    c,=spec["containers"]
    need(c["image"]==IMAGE and c["name"]=="vllm" and c["resources"]["limits"]["nvidia.com/gpu"] in ("1",1),
         "workload identity")
    need(c["command"]==["/usr/bin/python3.12","-I","-B","/opt/rg-dispatch.py"] and
         c['args'][0] in ("H0-transformers","H0-vllm") and c['args'][1:]==["/models/Qwen2.5-7B-Instruct"],
         "dispatch identity")
    need(not c.get("envFrom") and not any("valueFrom" in i for i in c["env"]),"indirect environment")
    env_check([e["name"]+"="+e["value"] for e in c["env"]],pinned)
def rule_check(rules):
    e=rules["exec_policy_request"]
    need(e["enforcement_mode"]=="enforce" and e["default_action"]=="deny" and
         rules["file_policy_request"]["default_action"]=="deny" and
         rules["network_policy_request"]["default_action"]=="deny","non-enforcing policy")
    need("/usr/bin/python3.12" in e["allowed_exec_paths"] and all(
        Path(k).name not in BLOCKED_EXE for k in e["allowed_exec_paths"]),"build or shell executable")
    need(not any(k.startswith('/dev/nvidia') for k in rules["file_policy_request"]["allowed_file_paths"]),
         "device access in file rules")
    return rules
def verify_stack(base,pin):
    # Same eight recipe inputs as the signed preflight receipt. Never import guest code.
    files={"H100-R3-20261217":("h0.py","model_adapter.py","inputs.json","tokens.json","stack.json"),
           "H100-R4-20261217":("audit.py","device_controls.py"),"H100-R5-20261217":("preflight.py",)}
    found={}
    for folder,names in files.items():
        for name in names:
            p=base/folder/name
            need(p.is_file() and not p.is_symlink() and p.stat().st_size<4_000_000,"untrusted stack file")
            found[name]=digest(p.read_bytes())
    need(digest(manifest_bytes(found))==pin,"changed mounted stack")
def check_output(engine,logs,*,complete=False):
    need(engine in ALLOWED_ENGINES,"unexpected engine")
    text=logs.decode(errors="replace") if isinstance(logs,bytes) else logs
    bad=("flashinfer_globaltimer","globaltimer kernel unavailable","globaltimer stamp kernel build failed",
         "falling back to cudaevent","[autotuner]: autotuning process starts",
         "using flashinfer managed autotune cache","permissionerror:", "cuda error:", "device-side assert",
         "h0 held","traceback (most recent call last)")
    low=text.lower()
    need(not any(t in low for t in bad),"JIT, timing fallback, denial or engine fault")
    markers={"backend":"Using FLASH_ATTN attention backend","version":"Using FlashAttention version 3",
             "skipped":"Skipping FlashInfer autotune because it is disabled.",
             "cc_copy":"NVIDIA Confidential Computing detected; using explicit host-to-device copies"}
    seen={k:(needle in text) for k,needle in markers.items()}
    if complete and engine=="vllm":need(all(seen.values()),"missing native or CC runtime evidence")
    return seen
def validate_result(engine,item,mod):
    need(engine in ALLOWED_ENGINES and item["engine"]==engine and item["labels"]==mod.LABELS
         and item["token_ids"]==[[mod.LABEL_IDS[k]] for k in mod.LABELS] and item["input_ids"]==mod.fixed_ids()
         and all(type(t) is int for field in ("token_ids","input_ids") for row in item[field] for t in row)
         and item["cuda_sentinel"] is True and item["finite"] is True and "H100" in item["gpu"]
         and item["versions"]==mod.resolved_stack()["packages"] and item["cuda"]==mod.resolved_stack()["torch_cuda"],
         "numerical control or package mismatch")
def close_reports(rows):
    need(len(rows)>=2 and [r["sequence"] for r in rows]==list(range(1,len(rows)+1)),
         "unverified report sequence")
    need(all(r["valid"] is True and r["conformance"]=="conform" for r in rows),
         "invalid or nonconforming T")
    need(all(r["compliant"] is True and r["authorization"]=="authorized" for r in rows[:-1]),
         "loss of authorization during execution")
    need((rows[-1]["authorization"],rows[-1]["compliant"]) in (("revoked",False),("authorized",True)),
         "unexpected terminal state")
