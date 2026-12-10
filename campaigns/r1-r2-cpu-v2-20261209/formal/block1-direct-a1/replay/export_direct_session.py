#!/usr/bin/env python3
"""Stage a fresh, reviewed-by-allowlist Block 1 export. No networking or publishing."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

ROOT_NAMES = {"session.json", "start-inventory.jsonl", "deallocation.jsonl"}
RECOVERY_RECEIPTS = {"isolation.json", "finalization.json"}
QUAL_RECOVERY = {"direct-session-recovery.json", "recovered-series-summary.json"}
QUAL_NAMES = {"direct-release.json", "series-progress.json", "effective-nodes.json"}
ARM_NAMES = {
    "condition.json", "mixed-role-manifest.json", "mixed-role-workloads.json", "mixed-role-summary.json",
    "mixed-role-observations.json", "transition-policy-watch.jsonl", "transition-evidence-watch.jsonl",
    "transition-verifier.jsonl", "transition-agent-public-key.hex", "transition-image-input.json",
    "transition-image-running.json", "mixed-role-error.json", "active-manager-pods.json", "tetragon-pods.json",
    "tetragon-isolation.json", "transition-verifier-final-state.json",
    "comparison-campaign-trust-profile.json","comparison-original-trust-retained.json",
}
TRIAL = re.compile(r"trial-(?:0[1-9]|10)")
ARM_PATTERNS = [
    r"transition-image-inventory-runtimeguard-worker-[ab]\.json",
    r"listener-(?:allow|deny)-(?:ready|live|final)\.json",
    r"mixed-[ab]-[12]-(?:pod|host-cgroup|active-cgroup|applied-policy|enforcement-ready|approve|signed)\.json",
    r"mixed-[ab]-[12]-(?:after|before)-(?:attempts|(?:exec|file|read-exit|read-stderr)-(?:allow|deny))\.json",
    r"mixed-direct-role-[ab]-(?:manifest|create)\.json",
    r"runtimeguard-worker-[ab]-(?:bpf-links|bpf-programs|active-maps|exec_rules|file_rules|net_rules|comparator-isolation|(?:before|after)-clock|mixed-direct-role-[ab]-[0-9]+)\.json",
]
ARM_PATTERN = re.compile("|".join("(?:"+p+")" for p in ARM_PATTERNS))
QUAL_PATTERN = re.compile(r"(?:qualification-(?:before-archive-)?nodes(?:-attempt-[0-9]+)?|(?:remaining|isolated|stop|restore)-runtimeguard-(?:agent|operator)|runtimeguard-worker-[ab]-(?:verify-bpf|archived-kernel))\.json")
BAD_KEY = re.compile(r"^(?:(?:.*[_-])?private[_-]?key(?:[_-]?hex)?|password|passphrase|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|registration[_-]?token|bearer[_-]?token|placement[_-]?token|client-key-data|client-certificate-data|certificate-authority-data|\.dockerconfigjson|storageAccountKey|connectionString)$",re.I)
BAD_TEXT = re.compile(r"(?:^|\s)(?:export\s+)?(?:AZURE_CLIENT_SECRET|[A-Za-z0-9_]*(?:PASSWORD|ACCESS_TOKEN|REFRESH_TOKEN|API_KEY|PRIVATE_KEY))\s*=\s*[^$\s]{8,}|-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|OPENSSH PRIVATE KEY)-----|\bBearer\s+[A-Za-z0-9_./+\-=]{12,}|\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]+|(?:DefaultEndpointsProtocol|SharedAccessSignature|AccountKey|client_secret|PRIVATE_KEY_HEX)\s*=\s*[^\s$]{8,}|[?&]sig=[A-Za-z0-9_%+/=\-]{12,}|\b(?:ghp_|github_pat_|sk-proj-)[A-Za-z0-9_\-]{12,}|/subscriptions/[a-f0-9-]{36}|\bssh-(?:ed25519|rsa)\s+[A-Za-z0-9+/=]{32,}",re.I)

def digest(b): return hashlib.sha256(b).hexdigest()

def allowed(relative):
    parts = relative.parts
    if len(parts)==1: return parts[0] in ROOT_NAMES
    if len(parts)==2 and parts[0]=="recovery": return parts[1] in RECOVERY_RECEIPTS
    if tuple(parts)==("qualification","trial-02","runtimeguard","pre-recovery-condition.json"): return True
    if len(parts)==4 and tuple(parts[:3])==("qualification","trial-06","runtimeguard") and re.fullmatch(r"mixed-[ab]-[12]-after-done\.json",parts[3]): return True
    if len(parts)==2 and parts[0]=="qualification" and parts[1] in QUAL_RECOVERY: return True
    if parts[0]!="qualification": return False
    if len(parts)==2: return parts[1] in QUAL_NAMES or QUAL_PATTERN.fullmatch(parts[1])
    return len(parts)==4 and TRIAL.fullmatch(parts[1]) and parts[2] in {"tetragon","runtimeguard"} and (parts[3] in ARM_NAMES or ARM_PATTERN.fullmatch(parts[3]))

def safe_tree(value):
    if isinstance(value, dict):
        if value.get("kind") == "Secret" or (value.get("kind")=="Config" and ("clusters" in value or "users" in value)):
            raise ValueError("credential object")
        if BAD_KEY.fullmatch(str(value.get("name",""))) and value.get("value"):
            raise ValueError("credential environment value")
        for key,sub in value.items():
            if BAD_KEY.fullmatch(key) and sub not in ("",None,{},[]):
                raise ValueError("populated credential field")
            safe_tree(sub)
    elif isinstance(value,list):
        for sub in value: safe_tree(sub)
    elif isinstance(value,str):
        if BAD_TEXT.search(value):
            raise ValueError("credential-shaped or private infrastructure text")
        text=value.lstrip()
        if text.startswith(("{","[")):
            try: obj=json.loads(value)
            except ValueError:
                for line in text.splitlines():
                    if line.lstrip().startswith(("{", "[")):
                        try: obj=json.loads(line)
                        except ValueError: continue
                        safe_tree(obj)
            else: safe_tree(obj)

def command_projection(path, doc):
    """Project only cluster-wide resource inventories; preserve per-fixture and signed journals byte-for-byte."""
    if not isinstance(doc,dict) or not isinstance(doc.get("stdout"),str):
        return None
    stdout=doc["stdout"].strip()
    if not stdout.startswith("{"): return None
    try: content=json.loads(stdout)
    except ValueError: return None
    if content.get("kind") not in {"NodeList","PodList","List","Node","Pod"}: return None
    if re.fullmatch(r"mixed-[ab]-[12]-pod\.json",path.name): return None
    objects=content.get("items",[content])
    reduced=[]
    for o in objects:
        meta=o.get("metadata",{})
        base={"kind":o.get("kind"),"metadata":{a:meta[a] for a in ("name","namespace","uid","labels") if a in meta}}
        st=o.get("status",{})
        if o.get("kind")=="Node" or content.get("kind")=="NodeList":
            info=st.get("nodeInfo",{})
            base["status"]={"nodeInfo":{a:info[a] for a in ("kernelVersion","kubeletVersion","containerRuntimeVersion","osImage","architecture") if a in info}}
        else:
            base["spec"]={"nodeName":o.get("spec",{}).get("nodeName")}
            base["status"]={key:[{k:c[k] for k in ("name","image","imageID","ready") if k in c} for c in st.get(key,[])] for key in ("containerStatuses","initContainerStatuses")}
        reduced.append(base)
    docs={"kind":content.get("kind"),"items":reduced} if "items" in content else reduced[0]
    return {"exit_code":doc["exit_code"],"stdout":json.dumps(docs)+"\n","stderr":doc.get("stderr","")}

def recovery_receipt(relative, doc):
    """Expose typed lifecycle facts. Free-form errors and SSH details stay in the private source."""
    is_recovery_receipt = len(relative.parts)==2 and relative.parts[0]=="recovery" and relative.name in RECOVERY_RECEIPTS
    is_session = relative.parts==("session.json",) and isinstance(doc,dict) and doc.get("phase")=="finalize"
    if not (is_recovery_receipt or is_session):
        return None
    if not isinstance(doc,dict) or doc.get("phase") not in {"isolate","finalize"}:
        raise ValueError("unexpected recovery receipt")
    keep={}
    for key in ("phase","tool","pair","started_utc","finished_utc","isolated","verified_host_access","formal",
                "runtimeguard_restored","temporary_access_removed","deallocation_exit","control_plane_boot_preserved"):
        if key not in doc: continue
        value=doc[key]
        if key in {"started_utc","finished_utc"}:
            valid=isinstance(value,str) and re.fullmatch(r"[0-9T:Z.\-+]{19,40}",value)
        elif key=="phase": valid=value in {"isolate","finalize"}
        elif key=="tool": valid=value=="runtimeguard"
        elif key in ("pair","verified_host_access","deallocation_exit"):
            valid=value is None or type(value) is int
        else: valid=isinstance(value,bool)
        if not valid: raise ValueError("unexpected recovery field type")
        keep[key]=value
    if doc.get("error") or doc.get("errors"):
        keep["error_count"]=int(bool(doc.get("error")))+len(doc.get("errors",[]))
    elif "errors" in doc and doc["errors"]==[]:
        keep["errors"]=[]
    if is_session and "direct_series" in doc:
        keep["direct_series_summary"]="qualification/recovered-series-summary.json"
    return keep if keep!=doc else None


def check_recovery_record(relative, doc):
    """Check recovery-specific provenance against the coordinator schema before copying its original bytes."""
    if relative.as_posix()=="qualification/trial-02/runtimeguard/pre-recovery-condition.json":
        if (set(doc)!={"pair","tool","started_utc","status"} or doc["pair"]!=2 or doc["tool"]!="runtimeguard" or
                doc["status"]!="started" or not re.fullmatch(r"[0-9T:Z.\-+]{19,40}",doc["started_utc"])):
            raise ValueError("unexpected pre-recovery condition")
        return
    if len(relative.parts)!=2 or relative.parts[0]!="qualification" or relative.name not in QUAL_RECOVERY: return
    if not isinstance(doc,dict): raise ValueError("recovery marker must be an object")
    if relative.name=="recovered-series-summary.json":
        expected={"protocol","observed_conditions","distinct_pod_uids","frozen_commit","resumed_after_pair2_runtimeguard_collection",
                  "scheduled_conditions","session_complete","release_preserved"}
        if (set(doc)!=expected or doc["protocol"]!="block1-direct-amendment" or not re.fullmatch("[0-9a-f]{40}",doc["frozen_commit"])
                or any(type(doc[k]) is not int for k in ("observed_conditions","distinct_pod_uids","scheduled_conditions"))
                or any(type(doc[k]) is not bool for k in ("resumed_after_pair2_runtimeguard_collection","session_complete","release_preserved"))):
            raise ValueError("unexpected recovered-series summary")
        return
    required={"frozen_commit","adapter_sha256","isolation_driver_sha256","original_condition","original_condition_sha256",
              "original_status","release_sha256","preexisting_artifacts_sha256","verification","events"}
    optional={"isolation_receipt_sha256","isolation_finished_utc","read_only_recheck_sha256","finalization_receipt_sha256"}
    if (not required<=set(doc)<=required|optional or doc["original_condition"]!="trial-02/runtimeguard/pre-recovery-condition.json"
            or doc["original_status"]!="started" or not re.fullmatch("[0-9a-f]{40}",doc["frozen_commit"])):
        raise ValueError("unexpected direct recovery provenance")
    for key in ("adapter_sha256","isolation_driver_sha256","original_condition_sha256","release_sha256",
                "isolation_receipt_sha256","finalization_receipt_sha256"):
        if key in doc and not re.fullmatch("[0-9a-f]{64}",doc[key]): raise ValueError("invalid recovery digest")
    for key in ("preexisting_artifacts_sha256","read_only_recheck_sha256"):
        for name,value in doc.get(key,{}).items():
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,159}",name) or not re.fullmatch("[0-9a-f]{64}",value):
                raise ValueError("invalid relative artifact digest record")
    ts=r"[0-9T:Z.\-+]{19,40}"
    if "isolation_finished_utc" in doc and not re.fullmatch(ts,doc["isolation_finished_utc"]):
        raise ValueError("invalid isolation timestamp")
    stages={"validated_archived_runtimeguard_observations","existing_isolation_receipt_accepted","isolation_verified",
            "runtimeguard_condition_closed","all_assigned_conditions_closed","finalization_started","finalization_returned"}
    for e in doc["events"]:
        if set(e)!={"stage","utc"} or e["stage"] not in stages or not re.fullmatch(ts,e["utc"]):
            raise ValueError("invalid recovery event")
    def check(value):
        if isinstance(value,dict):
            for key,sub in value.items():
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}",key): raise ValueError("unexpected verification key")
                check(sub)
        elif isinstance(value,list):
            for sub in value: check(sub)
        elif isinstance(value,str):
            if (value not in {"journal_summary","policy","evidence"} and not re.fullmatch(ts,value)
                    and not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",value)):
                raise ValueError("unexpected text in verification record")
        elif value is not None and not isinstance(value,(bool,float,int)):
            raise ValueError("unexpected verification value")
    check(doc["verification"])


def incomplete_probe_diagnostic(relative, doc):
    if (len(relative.parts)!=4 or relative.parts[:3]!=("qualification","trial-06","runtimeguard") or
            not re.fullmatch(r"mixed-[ab]-[12]-after-done\.json",relative.name)):
        return None
    if not isinstance(doc,dict) or type(doc.get("exit_code")) is not int:
        raise ValueError("unexpected probe completion record")
    err=doc.get("stderr","")
    # Keep vetted kubelet/runtime diagnostic shapes; additional arbitrary command output is private by default.
    recognized=(not err or err.strip()=='error: Internal error occurred: unable to upgrade connection: container not found ("fixture")' or
        re.fullmatch(r'error: Internal error occurred: Internal error occurred: error executing command in container: failed to exec in container: failed to start exec "[a-fA-F0-9]{32,128}": OCI runtime exec failed: exec failed: unable to start container process: open /proc/sys/kernel/cap_last_cap: operation not permitted',err.strip()))
    if recognized and not doc.get("stdout") and set(doc)=={"exit_code","stdout","stderr"}:
        return None
    if "cap_last_cap" in err and "operation not permitted" in err:
        category="OCI runtime exec failed: unable to start container process; cap_last_cap access denied."
    elif "container not found" in err:
        category="Container not found during completion check."
    elif err: category="Completion check returned an unrecognized runtime diagnostic; original retained privately."
    else: category=""
    return {"exit_code":doc["exit_code"],"stdout":"","stderr":category}


def secret_needles(paths):
    needles=set()
    for path in paths:
        raw=path.read_bytes().strip()
        if not raw: raise ValueError("empty secret reference")
        needles.add(raw)
        if b"PRIVATE KEY-----" in raw:
            needles.update(line.strip() for line in raw.splitlines() if not line.startswith(b"-") and len(line.strip())>=32)
        else:
            data=json.loads(raw)
            found=[v.encode() for k,v in data.items() if isinstance(v,str) and BAD_KEY.fullmatch(k) and len(v)>=16]
            if not found: raise ValueError("no private credential value recognized in supplied reference")
            needles.update(found)
            for x in found:
                if len(x) in (64,128) and re.fullmatch(rb"[0-9a-fA-F]+",x):
                    # Ed25519 seed and common textual encodings of the supplied private key.
                    for private_part in (x,x[:64]):
                        raw_key=bytes.fromhex(private_part.decode())
                        needles.update((private_part.lower(),private_part.upper(),base64.b64encode(raw_key),
                                        base64.urlsafe_b64encode(raw_key).rstrip(b"=")))
    return needles

def stage(session,out,references):
    source=session.resolve(strict=True)
    target=out.resolve()
    if session.is_symlink() or target.exists() or source==target or source in target.parents or target in source.parents:
        raise ValueError("use a new independent output directory")
    needles=secret_needles(references)
    tmp=Path(tempfile.mkdtemp(prefix=".b1-export-",dir=target.parent))
    inventory=[]
    try:
        # Never open arbitrary files, links, directories or device nodes in the private tree.
        for directory, dirs, names in os.walk(source,followlinks=False):
            folder=Path(directory)
            depth=len(folder.relative_to(source).parts)
            if depth==0: dirs[:]=[d for d in dirs if d in {"qualification","recovery"}]
            elif depth==1: dirs[:]=[d for d in dirs if folder.name=="qualification" and TRIAL.fullmatch(d)]
            elif depth==2: dirs[:]=[d for d in dirs if d in ("tetragon","runtimeguard")]
            else: dirs.clear()
            if any((folder/d).is_symlink() for d in dirs): raise ValueError("unexpected symlink in scientific run")
            for name in sorted(names):
                path=folder/name
                rel=path.relative_to(source)
                if not allowed(rel): continue
                if not stat.S_ISREG(path.lstat().st_mode): raise ValueError(f"{rel}: non-regular input")
                raw=path.read_bytes()
                is_lifecycle_receipt=rel.parts==("session.json",) or (len(rel.parts)==2 and rel.parts[0]=="recovery")
                is_probe_diagnostic=rel.parts[:3]==("qualification","trial-06","runtimeguard") and rel.name.endswith("-after-done.json")
                if not (is_lifecycle_receipt or is_probe_diagnostic) and any(n in raw for n in needles):
                    raise ValueError(f"{rel}: contains a supplied private value")
                published=raw
                projected=False
                try:
                    if name.endswith(".json"):
                        obj=json.loads(raw)
                        check_recovery_record(rel,obj)
                        projection=incomplete_probe_diagnostic(rel,obj)
                        if projection is None: projection=recovery_receipt(rel,obj)
                        if projection is None:
                            projection=command_projection(path,obj)
                        if projection is not None:
                            obj=projection
                            published=(json.dumps(obj,indent=2)+"\n").encode()
                            projected=True
                        safe_tree(obj)
                    elif name.endswith(".jsonl"):
                        for line in raw.splitlines(): safe_tree(json.loads(line))
                    elif name.endswith(".hex"):
                        if not re.fullmatch(rb"[0-9a-f]{64}",raw.strip()): raise ValueError("invalid public key")
                    if any(n in published for n in needles): raise ValueError("contains a supplied private value")
                    if BAD_TEXT.search(published.decode()): raise ValueError("private or credential-shaped text")
                except Exception as exc:
                    raise ValueError(f"{rel}: review required ({type(exc).__name__})") from None
                dest=tmp/rel
                dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(published)
                inventory.append({"path":rel.as_posix(),"bytes":len(published),"sha256":digest(published),
                                  "source_sha256":digest(raw),"projected_inventory":projected})
        if not inventory: raise ValueError("no recognized campaign records")
        inventory.sort(key=lambda i:i["path"])
        (tmp/"export-manifest.json").write_text(json.dumps({"format":1,"allowlist":"Block 1 direct",
            "exporter_sha256":digest(Path(__file__).read_bytes()),"files":inventory},indent=2)+"\n")
        (tmp/"SHA256SUMS").write_text("".join(f"{e['sha256']}  {e['path']}\n" for e in inventory)+
                                      digest((tmp/"export-manifest.json").read_bytes())+"  export-manifest.json\n")
        if target.exists(): raise ValueError("output appeared during export")
        tmp.rename(target)
    except BaseException:
        shutil.rmtree(tmp,ignore_errors=True)
        raise
    print(f"Staged {len(inventory)} checksummed records ({sum(i['projected_inventory'] for i in inventory)} reduced infrastructure inventories).")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--session",required=True,type=Path)
    p.add_argument("--out",required=True,type=Path)
    p.add_argument("--secret-file",type=Path,action="append",required=True,help="Restricted campaign SSH key or signer JSON; used only for local content matching")
    a=p.parse_args()
    stage(a.session,a.out,a.secret_file)
