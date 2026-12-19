"""Reproduce the exact A5/N10 H100 BPF profile in an isolated source tree."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
A3 = HERE.parent/"H100-activation-20261218-A3"
A5 = HERE.parent/"H100-launch-20261218-A5"
CPU = "b716a0baa253ad8af34108d7651acecd3a40b9ff106dd2c05a939a9c709ace83"
ABI = "ae0223cca798f5af6591debda22375dedcc6c350622002fdb53e4b63276f6b73"
TARGET = "92563eeae21846711465685418680f362e90de990c09f95e4655c6a05fc5498f"
SOURCE = "2ee1609414c8b9279ee1827639d3cf4c54603d2f496be3f479a220835ba835fa"
TREE = "11cc0a6c5502c774d08da0801c95bda0587e35747b8a2642970429d17673153a"
HEADER = "1963836a5621562d300046fc2f4b3b486c56c59bd98ae6722d549ac5767865c8"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generate(root):
    headers = Path(os.environ["HEADERS"]).resolve()
    lib = Path(os.environ["LIBBPF"]).resolve()
    need(sha(headers/"vmlinux.h")==HEADER,"wrong kernel header")
    need(sha(A5/"trees.h")==TREE,"tree helper drift")
    obj = root/"generated"
    env = dict(os.environ,DEST=str(obj),LIBBPF=str(lib),HEADERS=str(headers))
    subprocess.run(["bash",A3/"build_bpf.sh"],env=env,check=True)
    target = obj/"agent_x86_bpfel.o"
    need(sha(target)==ABI,"the target needs the four-argument LSM hook")
    src = obj/"agent.bpf.c"
    raw = src.read_text()
    i = raw.index('SEC("lsm/file_open")')
    old = "resolve_path_decision(&file_rules, cgroup_id, path, len, default_allow)"
    need(raw[i:].count(old)==1,"file rule dispatch drift")
    seed = 14695981039346656037
    for b in b"/.rg-h0-tree-v1":
        seed = (seed ^ b)*1099511628211 % (1<<64)
    helper = (A5/"trees.h").read_text().replace("TREE_SEED",hex(seed)+"ULL")
    src.write_text(raw[:i]+helper+"\n"+raw[i:].replace(old,"h0_file(file, cgroup_id, path, len, default_allow)"))
    need(sha(src)==SOURCE,"unexpected target program")
    subprocess.run(["clang","-target","bpfel","-mcpu=v1","-I"+str(lib),"-I.","-Iheaders",
                    "-D__TARGET_ARCH_x86","-O2","-g","-fdebug-prefix-map="+str(obj)+"=.",
                    "-c","agent.bpf.c","-o",target],cwd=obj,check=True)
    subprocess.run(["llvm-strip","-g",target],check=True)
    need(sha(target)==TARGET,"H100 object drift")
    return target


def build(dest):
    need(not dest.exists() and not dest.is_relative_to(REPO),"use a fresh directory outside the repository")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root = Path(tmp)
        target = generate(root)
        for folder in ("operator","ebpf-agent",HERE.relative_to(REPO)):
            shutil.copytree(REPO/folder,root/folder,ignore=shutil.ignore_patterns("__pycache__", ".git"))
        embedded = root/"ebpf-agent/internal/bpfobjs/agent_x86_bpfel.o"
        need(sha(embedded)==CPU,"original object drift")
        original = embedded.read_bytes()
        shutil.copyfile(target,embedded)
        env = dict(os.environ,CGO_ENABLED="0",GOTOOLCHAIN="local",GOWORK="off",GOPROXY="off")
        subprocess.run(["go","test","-count=1","-p=2","./cmd/agent","./internal/loader",
                        "./internal/gpugate","./internal/trustverify","./internal/policy","./pkg/tpmtrust"],
                       cwd=root/"ebpf-agent",check=True,env=env)
        subprocess.run(["bash",root/HERE.relative_to(REPO)/"build_p2.sh",dest],check=True,env=env)
        agent = dest/"bin/agent"
        need(agent.read_bytes().count(target.read_bytes())==1 and original not in agent.read_bytes(),
             "wrong object in executable")
        proof = dict(sha256=TARGET,source=SOURCE,abi=ABI,header=HEADER,helper=TREE,
                     generic_sha256=CPU,agent_sha256=sha(agent),
                     compiler_sha256=sha(Path(shutil.which("clang"))),
                     strip_sha256=sha(Path(shutil.which("llvm-strip"))))
        if (dest/"oci").is_dir():
            manifest=json.loads((dest/"oci/images.json").read_bytes())["agent"]
            need(manifest["binary_sha256"]==sha(agent) and
                 manifest["archive_sha256"]==sha(dest/"oci/agent.oci.tar"),"image readback failed")
            proof["image"]=manifest["image"]
        (dest/"target.json").write_text(json.dumps(proof,indent=2,sort_keys=True)+"\n")


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("output",type=Path)
    build(parser.parse_args().output.resolve())
