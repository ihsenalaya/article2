"""Build release images locally. No registry writes or cluster operations."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "campaigns/r1-r2-cpu-v2-20261209/protocol/E10-owner-P1/build_p4.py"
OBJ = Path("internal/bpfobjs/agent_x86_bpfel.o")
SOURCE = "https://github.com/ihsenalaya/article2"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_image(work, component, name, revision, version, obj=None):
    context = work / name.split(":")[1] / component
    context.mkdir(parents=True)
    binary = context / component
    module, package = ("operator", "./cmd") if component == "manager" else ("ebpf-agent", "./cmd/agent")
    subprocess.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath",
                    "-ldflags=-s -w", "-o", binary, package], cwd=work / module, check=True)
    labels = {"org.opencontainers.image.source": SOURCE,
              "org.opencontainers.image.revision": revision,
              "org.opencontainers.image.version": version,
              "org.opencontainers.image.title": name.split(":")[0].split("/")[-1],
              "io.runtimeguard.executable.sha256": digest(binary)}
    if obj:
        if binary.read_bytes().count(obj.read_bytes()) != 1:
            raise RuntimeError("embedded eBPF program mismatch")
        labels["io.runtimeguard.ebpf.sha256"] = digest(obj)
    cmd = ["docker", "buildx", "build", "--load", "--provenance=false", "--platform=linux/amd64",
           "-f", ROOT / "release/Dockerfile", "--target", component, "-t", name]
    for k, v in labels.items():
        cmd += ["--label", k + "=" + v]
    subprocess.run([*cmd, context], check=True)
    subprocess.run(["docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                    name, "--help"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    print(name, digest(binary), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="v2.0.0")
    parser.add_argument("--revision", help="Source commit of the operator and agent")
    parser.add_argument("--registry", default="ghcr.io/ihsenalaya")
    parser.add_argument("--h100", action="store_true", help="Also generate the A5/N10 program with LLVM 14")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("Linux x86_64 is required")
    rev = args.revision or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    os.environ.update(CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1",
                      GOWORK="off", GOTOOLCHAIN="local")
    profile = runpy.run_path(str(PROFILE))
    with tempfile.TemporaryDirectory(prefix="runtimeguard-build-") as tmp:
        work = Path(tmp)
        for folder in ("operator", "ebpf-agent"):
            shutil.copytree(ROOT / folder, work / folder,
                            ignore=shutil.ignore_patterns("bin", ".git", "vmlinux.h", "*.env", "*.key"))
        obj = work / "ebpf-agent" / OBJ
        if digest(obj) != profile["CPU"]:
            raise RuntimeError("Unexpected CPU object")
        gpu = profile["generate"](work) if args.h100 else None
        prefix = args.registry.rstrip("/") + "/runtimeguard-"
        build_image(work, "manager", prefix + "operator:" + args.version, rev, args.version)
        agent = prefix + "ebpf-agent:" + args.version
        build_image(work, "agent", agent, rev, args.version, obj)
        if gpu:
            shutil.copyfile(gpu, obj)
            build_image(work, "agent", agent + "-h100", rev, args.version, obj)


if __name__ == "__main__":
    main()
