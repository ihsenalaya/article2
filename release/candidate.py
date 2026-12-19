"""Rebuild candidate eBPF profiles in scratch space. No deployment or registry writes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from build import ROOT, OBJ, build_image, digest

HEADER = "1963836a5621562d300046fc2f4b3b486c56c59bd98ae6722d549ac5767865c8"
TREE = "11cc0a6c5502c774d08da0801c95bda0587e35747b8a2642970429d17673153a"
HELPER = ROOT / "campaigns/r1-r2-cpu-v2-20261209/protocol/H100-launch-20261218-A5/trees.h"
CPU_ABI = "lsm_bpf_lock, int cmd, union bpf_attr *attr, unsigned int size, int ret)"
H100_ABI = CPU_ABI.replace("int ret)", "bool kernel, int ret)")
PATH_LOOKUP = """    struct path_rule_key k = { .cgroup_id = id, .path_hash = hash_path(path, len) };
    struct rule_action *by_path = bpf_map_lookup_elem(&file_rules, &k);
    if (by_path && !by_path->allow)
        return 0;
    __u8 result = by_path ? 1 : fallback;"""
TREE_LOOKUP = """    /* 2 means no exact rule or signed tree marker. Keep explicit
     * denials distinct from the default, then apply the inode rule. */
    __u8 match = h0_file(file, id, path, len, 2);
    if (match == 0)
        return 0;
    __u8 result = match == 1 ? 1 : fallback;"""


def need(ok, message):
    if not ok:
        raise ValueError(message)


def h100_source(cpu):
    helper = HELPER.read_text()
    need(hashlib.sha256(helper.encode()).hexdigest() == TREE, "unexpected A5 tree helper")
    seed = 14695981039346656037
    for byte in b"/.rg-h0-tree-v1":
        seed = (seed ^ byte) * 1099511628211 % (1 << 64)
    helper = helper.replace("TREE_SEED", hex(seed) + "ULL")
    marker = "static __always_inline __u8 file_decision("
    need(cpu.count(CPU_ABI) == cpu.count(marker) == cpu.count(PATH_LOOKUP) == 1,
         "unexpected hook or file decision source")
    need(cpu.index(marker) < cpu.index(PATH_LOOKUP) < cpu.index('SEC("lsm/file_open")'),
         "file rule dispatch outside file_decision")
    return (cpu.replace(CPU_ABI, H100_ABI).replace(marker, helper + "\n" + marker)
            .replace(PATH_LOOKUP, TREE_LOOKUP))


def check_tools():
    need(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux amd64 required")
    os.environ.update(CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1",
                      GOWORK="off", GOTOOLCHAIN="local", GOFLAGS="-mod=readonly")
    lib = Path(os.environ["LIBBPF"]).resolve()
    need((lib / "bpf/bpf_helpers.h").is_file(), "LIBBPF needs bpf/bpf_helpers.h")
    os.environ["CPATH"] = str(lib)
    for cmd, expected in ((["go", "env", "GOVERSION"], "go1.27.5"),
                          (["clang", "--version"], "clang version 14.0.0"),
                          (["llvm-strip", "--version"], "LLVM version 14.0.0")):
        need(expected in subprocess.check_output(cmd, text=True), f"expected {expected}")


def generate(agent, name):
    package = agent / OBJ.parent
    obj, bindings = agent / OBJ, agent / OBJ.with_suffix(".go")
    obj.unlink(missing_ok=True)
    bindings.unlink(missing_ok=True)
    subprocess.run(["go", "generate", "."], cwd=package, check=True)
    dest = agent.parent / "profiles" / name
    dest.mkdir(parents=True)
    for path in (obj, bindings, agent / "bpf/agent.bpf.c"):
        shutil.copyfile(path, dest / path.name)
    return {path.name: digest(path) for path in sorted(dest.iterdir())}


def prepare(work, h100):
    headers = Path(os.environ["HEADERS"]).resolve()
    need(digest(headers / "vmlinux.h") == HEADER, "unexpected vmlinux.h")
    for folder in ("operator", "ebpf-agent"):
        shutil.copytree(ROOT / folder, work / folder,
                        ignore=shutil.ignore_patterns("bin", ".git", "vmlinux.h", "*.env", "*.key"))
    agent = work / "ebpf-agent"
    bpf = agent / "bpf"
    (bpf / "headers").mkdir(exist_ok=True)
    shutil.copyfile(headers / "vmlinux.h", bpf / "headers/vmlinux.h")
    for path in (bpf / "agent.bpf.c", bpf / "common.h"):
        path.write_text(path.read_text())
    need("github.com/cilium/ebpf v0.22.0\n" in (agent / "go.mod").read_text(),
         "unexpected bpf2go dependency")
    result = {"header": HEADER, "common.h": digest(bpf / "common.h"), "cpu": generate(agent, "cpu")}
    if h100:
        src = bpf / "agent.bpf.c"
        src.write_text(h100_source(src.read_text()))
        result.update(tree=TREE, h100=generate(agent, "h100"))
        binding = OBJ.with_suffix(".go").name
        need(result["cpu"][binding] == result["h100"][binding], "incompatible Go bindings")
    return result


def images(work, h100):
    dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal", "--",
                                     "operator", "ebpf-agent", "release", str(HELPER.relative_to(ROOT))],
                                    cwd=ROOT, text=True)
    need(not dirty, "commit candidate inputs before labelling local images")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    version = "candidate-" + revision[:12]
    prefix = "localhost/runtimeguard-"
    build_image(work, "manager", prefix + "operator:" + version, revision, version)
    for profile in (["cpu", "h100"] if h100 else ["cpu"]):
        source = work / "profiles" / profile
        agent = work / "ebpf-agent"
        shutil.copyfile(source / OBJ.name, agent / OBJ)
        shutil.copyfile(source / "agent.bpf.c", agent / "bpf/agent.bpf.c")
        name = prefix + "ebpf-agent:" + version + ("-h100" if profile == "h100" else "")
        build_image(work, "agent", name, revision, version, agent / OBJ)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--h100", action="store_true", help="also compile the H100 profile")
    parser.add_argument("--output", type=Path, help="export objects and sources to a fresh directory")
    parser.add_argument("--images", action="store_true", help="build local candidate images after checks")
    args = parser.parse_args()
    check_tools()
    with tempfile.TemporaryDirectory(prefix="runtimeguard-candidate-") as tmp:
        work = Path(tmp)
        result = prepare(work, args.h100)
        report = json.dumps(result, indent=2, sort_keys=True)
        print(report, flush=True)
        if args.output:
            shutil.copytree(work / "profiles", args.output)
            (args.output / "digests.json").write_text(report + "\n")
        original = ROOT / "ebpf-agent" / OBJ
        need(result["cpu"][OBJ.name] == digest(original), "regenerated CPU object differs from checkout")
        need((work / "profiles" / "cpu" / OBJ.with_suffix(".go").name).read_text()
             == original.with_suffix(".go").read_text(), "regenerated bindings differ from checkout")
        if args.images:
            images(work, args.h100)


if __name__ == "__main__":
    main()
