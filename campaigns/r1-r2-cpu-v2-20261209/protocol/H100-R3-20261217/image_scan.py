"""Stream the pinned public OCI image without extraction or running image code."""
import argparse, concurrent.futures, hashlib, gzip, json, re, tarfile, time
from pathlib import Path
from urllib.request import Request, urlopen

NAME = "vllm/vllm-openai"
ROOT = "https://registry-1.docker.io/v2/" + NAME + "/"
MANIFEST = "sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484"
CONFIG = "sha256:0372147e2b3daa1baa5c6aa9b90ae5de2f926e25742650f91fa24dbca9cc645a"
ACCEPT = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
def check(ok, error):
    if not ok:
        raise ValueError(error)

def remote(where, digest):
    check(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "digest syntax")
    with urlopen("https://auth.docker.io/token?service=registry.docker.io&scope=repository:"+NAME+":pull",timeout=30) as resp:
        token = json.load(resp)["token"]
    req = Request(ROOT+where+"/"+digest, headers={"Accept":ACCEPT})
    req.add_unredirected_header("Authorization", "Bearer "+token)
    return urlopen(req, timeout=90)

def metadata(where, digest):
    with remote(where, digest) as f:
        data = f.read(4_000_000)
    check("sha256:"+hashlib.sha256(data).hexdigest()==digest,"metadata integrity")
    return json.loads(data)

class Measured:
    def __init__(self,f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0
    def read(self,n):
        b = self.f.read(n)
        self.h.update(b)
        previous=self.n
        self.n += len(b)
        if self.n//(512*2**20) > previous//(512*2**20):
            print("reading", self.n,flush=True)
        return b

def scan(f, layer):
    stream = Measured(f)
    found = {}
    whiteouts = []
    embedded = {}
    with gzip.GzipFile(fileobj=stream,mode="rb") as decoded, tarfile.open(fileobj=decoded,mode="r|",bufsize=2**15) as tar:
        for obj in tar:
            tar.members.clear()  # bounded memory even on large package trees
            path=obj.name.removeprefix("./")
            if "/.wh." in path or path.startswith(".wh."):
                whiteouts.append(path)
            if path in ("vllm-workspace/torch_lib_versions.txt","tmp/vllm-wheel.sha256","tmp/triton-source-wheel.sha256") and obj.isfile():
                check(obj.size < 4096,"unexpected version file")
                embedded[path]=tar.extractfile(obj).read().decode("ascii")
            if not obj.isfile() or not ({"site-packages","dist-packages"} & set(path.split("/"))):
                continue
            if path.endswith(".dist-info/METADATA"):
                name = path.split("/")[-2][:-10]
                if "-" in name:
                    key, ver = name.rsplit("-",1)
                    found[path] = [key.lower().replace("_","-"),ver]
            if path.endswith(("/vllm/platforms/cuda.py","/vllm/v1/worker/gpu/buffer_utils.py",
                              "/vllm/envs.py","/vllm/utils/platform_utils.py","/torch/version.py")):
                check(obj.size < 2**21,"oversized source")
                data=tar.extractfile(obj).read()
                flags=[s for s in ("VLLM_CONFIDENTIAL_COMPUTE","VLLM_RAISE_ON_LOGIT_NANS",
                       "VLLM_USE_FLASHINFER_SAMPLER","is_confidential_compute","VLLM_USE_V2_MODEL_RUNNER") if s.encode() in data]
                found[path]={"sha256":hashlib.sha256(data).hexdigest(),"symbols":flags}
                if path.endswith("torch/version.py"):
                    found[path]["build"]=re.findall(r"""(?m)^(__version__|cuda).*?=\s*['"]([^'"]+)['"]""",data.decode())
    while stream.read(1024*1024):
        pass
    check(stream.n==layer["size"] and "sha256:"+stream.h.hexdigest()==layer["digest"],"layer integrity")
    return dict(scanner=2,embedded=embedded,layer=layer["digest"],bytes=stream.n,entries=found,whiteouts=whiteouts)

def run(work, output):
    if __import__("os").name=="nt":
        from stage_model import memory_guard
        memory_guard()
    cfg=metadata("blobs",CONFIG)
    manifest=metadata("manifests",MANIFEST)
    check(manifest["config"]["digest"]==CONFIG and cfg["architecture"]=="amd64" and cfg["os"]=="linux","image platform")
    work.mkdir(parents=True,exist_ok=True)
    def inspect(pair):
        i,l=pair
        p=work/(l["digest"][7:]+".json")
        if p.exists() and json.loads(p.read_bytes()).get("scanner")==2:
            cached=json.loads(p.read_bytes())
            check(cached['layer']==l['digest'] and cached['bytes']==l['size'],"work mismatch")
            return cached
        for retry in range(3):
            try:
                print("begin",i,l["size"],flush=True)
                with remote("blobs",l["digest"]) as f:
                    data=scan(f,l)
                p.with_suffix('.tmp').write_text(json.dumps(data,sort_keys=True),encoding='utf8')
                p.with_suffix('.tmp').replace(p)
                print("verified",i,l["size"],len(data["entries"]),flush=True)
                return data
            except Exception as e:
                print("retry",i,type(e).__name__,getattr(e,"code",""),flush=True)
                if retry==2:
                    raise RuntimeError("layer unavailable "+str(i)) from None
                time.sleep(2**retry)
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        rows=list(pool.map(inspect,enumerate(manifest['layers'])))
    entries={}
    for row in rows:
        for path in row['whiteouts']:
            parent,_,wh=path.rpartition('/')
            leaf=wh.removeprefix(".wh.")
            target=(parent+"/" if parent else "")+("" if leaf==".wh..opq" else leaf)
            entries={p:x for p,x in entries.items() if not (p==target or p.startswith(target.rstrip('/')+'/'))}
        entries.update(row['entries'])
    pkgs={}
    for filename,val in entries.items():
        if isinstance(val,list):
            pkgs.setdefault(val[0],set()).add(val[1])
    check(all(len(pkgs.get(k,set()))==1 for k in ("vllm","torch","transformers","tokenizers","flashinfer-python")), "incomplete package inventory")
    profile=dict(embedded={k:v for r in rows for k,v in r['embedded'].items()},image=NAME+"@"+MANIFEST,config=CONFIG,source=cfg["config"]["Labels"]["org.opencontainers.image.revision"],
                 entrypoint=cfg["config"]["Entrypoint"],env=[x for x in cfg["config"]["Env"] if x.startswith(("CUDA_VERSION=","NV_CUDA_CUDART_VERSION="))],
                 layers=[dict(sha256=x["layer"][7:],size=x["bytes"]) for x in rows],
                 packages={k:sorted(v) for k,v in pkgs.items()},sources={k:v for k,v in entries.items() if isinstance(v,dict)})
    output.write_bytes((json.dumps(profile,indent=2,sort_keys=True)+"\n").encode())
    print(len(rows), "layers verified",sum(x["bytes"] for x in rows),"bytes",len(pkgs),"package names")
if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("work",type=Path,help="new private directory for initial scan, same directory for interrupted scan only")
    cli.add_argument("out",type=Path)
    opt=cli.parse_args()
    run(opt.work,opt.out)
