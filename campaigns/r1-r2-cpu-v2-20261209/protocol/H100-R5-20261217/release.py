"""Produce a separate offline H0 input directory only from a freshly verified scan and complete model."""
import argparse,hashlib,json,re,shutil,sys
from pathlib import Path
from preflight import BASE,HERE,R4,h0,strict_load,require
import image_scan

def hashfile(path,entry):
    if path.is_symlink() or not path.is_file():return "absent"
    st=path.stat()
    if st.st_size!=entry["size"]:return "size mismatch"
    h=hashlib.sha256() if "sha256" in entry else hashlib.sha1(b"blob "+str(st.st_size).encode()+b"\0")
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024**2),b""):h.update(chunk)
    now=path.stat()
    require((now.st_ino,now.st_size,now.st_mtime_ns)==(st.st_ino,st.st_size,st.st_mtime_ns),"file changed")
    return "verified" if h.hexdigest()==entry.get("sha256",entry["git_blob"]) else "digest mismatch"

def inspect_model(path):
    require(path.is_dir() and not path.is_symlink(),"unknown model root")
    records=h0.MODEL["files"]
    require(len({x["name"] for x in records})==len(records) and all(Path(x["name"]).name==x["name"] for x in records),"model manifest")
    observations={x["name"]:hashfile(path/x["name"],x) for x in records}
    expected=set(observations)
    extra=sorted(p.name for p in path.iterdir() if p.name not in expected)
    ok=sum(status=="verified" for key,status in observations.items() if key.endswith(".safetensors"))
    return dict(observations=observations,other_files=len(extra),weight_files_verified=ok,
            complete=ok==4 and not extra and set(observations.values())=={"verified"})

def lock(scan):
    reference=strict_load((BASE/"evidence/digests.json").read_bytes())
    raw=(BASE/"evidence/manifest.json").read_bytes()
    require("sha256:"+hashlib.sha256(raw).hexdigest()==image_scan.MANIFEST,"wrong OCI manifest")
    layers=[dict(sha256=x["digest"][7:],size=x["size"]) for x in strict_load(raw)["layers"]]
    require(scan["layers"]==layers and all(scan[k]==reference[k] for k in
            ("config","image","source","env","entrypoint","embedded")),"unrecognized frozen image")
    versions={}
    for name in ("vllm","torch","tokenizers","transformers","flashinfer-python"):
        value=scan.get("packages",{}).get(name,[])
        require(type(value) is list and len(value)==1 and
                re.fullmatch(r"[0-9]+(?:\.[0-9]+)+(?:[a-zA-Z0-9.+-]*)",value[0]),"unresolved "+name)
        versions[name]=value[0]
    require(versions["vllm"]=="0.34.0" and versions["torch"].split("+")[0]=="2.14.0","build mismatch")
    sources=scan["sources"]
    build=[dict(m["build"]) for n,m in sources.items() if n.endswith("/torch/version.py")]
    require(len(build)==1 and build[0]["cuda"]=="13.0" and
            build[0]["__version__"].split("+")[0]==versions["torch"].split("+")[0],"unresolved torch CUDA")
    symbols={sym for m in sources.values() for sym in m["symbols"]}
    require({"VLLM_CONFIDENTIAL_COMPUTE","VLLM_RAISE_ON_LOGIT_NANS","is_confidential_compute"}<=symbols,
            "missing CC path")
    return dict(image=h0.IMAGE,complete=True,torch_cuda="13.0",packages=versions,
        inventory_sha256=hashlib.sha256(json.dumps(scan,sort_keys=True,separators=(",",":")).encode()).hexdigest())

def bundle(model,output):
    require(not output.exists() and output.is_absolute() and not output.is_relative_to(HERE.parents[3]),
            "fresh private output required")
    report=inspect_model(model)
    require(report["complete"],"incomplete model")
    output.mkdir(mode=0o700,parents=True)
    # A new empty work directory prevents an older unverified cache from supplying the package inventory.
    private=output/"inventory.json"
    image_scan.run(output/"layers",private)
    locked=lock(strict_load(private.read_bytes()))
    dest=output/HERE.name
    target=dest/"verified-inputs"
    target.mkdir(parents=True)
    for name in ("h0.py","model_adapter.py","inputs.json","tokens.json"):
        shutil.copyfile(BASE/name,target/name)
    shutil.copyfile(HERE/"preflight.py",dest/"preflight.py")
    companion=output/R4.name
    companion.mkdir()
    for name in ("audit.py","device_controls.py"):shutil.copyfile(R4/name,companion/name)
    original=output/BASE.name
    original.mkdir()
    for name in ("inputs.json","stack.json"):shutil.copyfile(BASE/name,original/name)
    (output/"model-check.json").write_text(json.dumps(report,indent=2))
    (target/"stack.json").write_text(json.dumps(locked,sort_keys=True,indent=2)+"\n")
    print("Staged private software inputs. No hardware authorization.")

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("model",type=Path)
    cli.add_argument("--full-scan-and-stage",type=Path)
    opt=cli.parse_args()
    if opt.full_scan_and_stage:
        bundle(opt.model.resolve(),opt.full_scan_and_stage.resolve())
    else:
        report=inspect_model(opt.model)
        print(json.dumps(report,indent=2))
        sys.exit(0 if report["complete"] else 2)
