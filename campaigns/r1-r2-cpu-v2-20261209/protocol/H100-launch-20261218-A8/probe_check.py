"""Offline branch experiment on the private, pinned dependency source archive."""
import ast, functools, hashlib, json, os, re, sys, tarfile
from pathlib import Path
from types import SimpleNamespace as NS

ARCHIVE="d1ecfc32e7eccf4de298a4d4d65551bab84d715dc94c32056992f5d3a8d92af2"
PINS={
    "vllm/envs.py":"c0adcef9664b3777ca9f76888f6dfcf842cdab8e63e47a8f4f8f200800087b47",
    "vllm/utils/deep_gemm.py":"d4ca6e384373ba194cc5be069f4f90392d2d2ab34ec41868a60f10936f1a10cd",
    "vllm/model_executor/warmup/kernel_warmup.py":"feb9c9c978fd44d91ada1058c91ed9403dd3f4bf3eb343bb83f3e5d62aede68d",
    "vllm/platforms/cuda.py":"88507ba44e023609e21796df4136750b76356603385204040e709b6707cc519b",
    "vllm/utils/import_utils.py":"e089befee7eda0a5a8cf469cd86aef55345315068c35e8c45bdef568ab2edf68"}
SWITCH="VLLM_USE_DEEP_GEMM"
NVCC="/usr/local/cuda/bin/nvcc"

def check(b):
    if not b: raise ValueError("unverified dependency or branch")
def sources(path):
    check(hashlib.sha256(path.read_bytes()).hexdigest()==ARCHIVE)
    with tarfile.open(path) as a:
        found={}
        for m in a:
            if m.name in PINS:
                check(m.isfile() and m.size<2_000_000 and m.name not in found)
                raw=a.extractfile(m).read()
                check(hashlib.sha256(raw).hexdigest()==PINS[m.name])
                found[m.name]=ast.parse(raw.decode())
        check(found.keys()==PINS.keys())
    return found

def branch(files,value,warmup):
    flags={} if value is None else {SWITCH:value}
    env=files['vllm/envs.py']
    setting,=[x for d in ast.walk(env) if isinstance(d,ast.Dict)
              for k,x in zip(d.keys,d.values) if isinstance(k,ast.Constant)
              and k.value==SWITCH and isinstance(x,ast.Lambda)]
    use=eval(compile(ast.Expression(setting),'<env>','eval'),{'os':NS(getenv=flags.get)})()
    hits=[]
    def denied(args,**kw):
        hits.append(args)
        raise PermissionError("simulation")
    scope=dict(functools=functools,re=re,envs=NS(VLLM_USE_DEEP_GEMM=use,VLLM_DEEP_GEMM_WARMUP=warmup),
               current_platform=NS(support_deep_gemm=lambda:True),
               has_deep_gemm=lambda:True,_deep_gemm_nvcc_path=lambda:NVCC,
               subprocess=NS(run=denied,SubprocessError=RuntimeError))
    functions=[x for x in files["vllm/utils/deep_gemm.py"].body if isinstance(x,ast.FunctionDef)
               and x.name in ("is_deep_gemm_supported","_nvcc_version")]
    check(len(functions)==2)
    exec(compile(ast.Module(functions,type_ignores=[]),'<pinned-check>','exec'),scope)
    expr,=[x.value for x in ast.walk(files["vllm/model_executor/warmup/kernel_warmup.py"])
           if isinstance(x,ast.Assign) and any(isinstance(k,ast.Name)
           and k.id=='do_deep_gemm_warmup' for k in x.targets)]
    taken=eval(compile(ast.Expression(expr),'<warmup>','eval'),scope)
    check(hits==([[NVCC,'--version']] if value!='0' else []))
    check(taken==(value!='0' and warmup!='skip'))
    return dict(flag=value,warmup=warmup,probe=hits,enter_warmup=taken)

def replay(path):
    files=sources(path)
    return dict(simulation=True,hardware=False,archive_sha256=ARCHIVE,files=PINS,
                cases=[branch(files,v,w) for v,w in [(None,'full'),(None,'skip'),('0','full'),('0','skip')]])

if __name__=="__main__":
    print(json.dumps(replay(Path(sys.argv[1])),indent=2,sort_keys=True))
