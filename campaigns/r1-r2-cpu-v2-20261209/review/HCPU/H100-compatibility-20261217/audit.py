"""Read archived Git blobs, signed Ubuntu metadata and vLLM sources. No VM or GPU API."""
import argparse
import csv
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
OLD = "d0798b7cf22b8343b36e495580c0bf652482cf30"
LAB = "7ae2bedc6a49a6d13f6d5dec236e0d301cca1541"
REV = "c81d9faec156feee9bd0e6b2655ab8cae3e898db"
KEY = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
ABIS = "6.8.0-1075 6.17.0-1015 6.17.0-1018 7.0.0-1016 7.0.0-1019 7.0.0-1020 7.0.0-1023".split()
FULL = {"6.17.0-1015", "7.0.0-1019", "7.0.0-1020", "7.0.0-1023"}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(dest, name, rows):
    with (dest / name).open("w", newline="", encoding="utf-8") as file:
        w = csv.DictWriter(file, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def historical(args):
    def git(*cmd):
        return subprocess.check_output(["git", "-C", str(args.repo), *cmd])

    files = []

    def read(rev, path):
        data = git("show", rev + ":" + path)
        files.append(dict(revision=rev, source=path, sha256=sha(data)))
        return data.decode("utf8", "replace")

    base = "article2_livrables_20260802/02_resultats_bruts/"
    names = git("ls-tree", "-r", "--name-only", OLD, "--", base).decode().splitlines()
    runs = []
    for path in names:
        if "phase9quater" not in path or not re.search("/sanity-T.*[.]json$", path):
            continue
        data = json.loads(read(OLD, path))
        rows = data["results"]
        ids = {x["id"] for x in rows}
        require(len(ids) == len(rows) == data["content_pass_total"] == 5, path)
        passed = sum(x["content_check_pass"] is True for x in rows)
        require(passed == data["content_pass_count"] == 0 and not data["overall_pass"], path)
        runs.append(dict(file=Path(path).name, passed=passed, prompts=len(rows),
                         output_sha256=sha(json.dumps([x["completion"] for x in rows]).encode())))
    require(len(runs) == 8, "archived configurations")
    table(args.out, "august-sanity.csv", runs)
    engines = read(OLD, base + "phase9quater-matrix-20260802T064859Z/vllm-backend-selection.log")
    for value in ("Using V2 Model Runner", "V1 LLM engine (v0.26.0)", "Qwen2.5-7B-Instruct",
                  "dtype=torch.bfloat16", "tensor_parallel_size=1", "quantization=None",
                  "Unknown vLLM environment variable detected: VLLM_ATTENTION_BACKEND"):
        require(value in engines, value)
    require(len({r["output_sha256"] for r in runs}) == 2, "response vectors")
    for name in ("RESULTS.md", "RAPPORT_PHASE9QUATER_RESULTATS.md", "EXPERIMENTS_LOG.md"):
        read(OLD, name)
    root = "research/h100-vllm-rootcause-02/"
    comp = read(LAB, root + "03-first-token-logits/2026-08-09T160551Z_compare-logits.stdout.txt")
    metrics = {k: int(re.search('"' + k + r'":\s*(\d+)', comp)[1])
               for k in ("hf_argmax", "vllm_argmax", "top10_overlap_count")}
    require(list(metrics.values()) == [12095, 50994, 0], "first-token divergence")
    tokens = read(LAB, root + "02-input-equivalence/2026-08-09T160059Z_tokenizer-equivalence.stdout.txt")
    require("input_ids MATCH" in tokens, "input equivalence")
    read(LAB, root + "03-first-token-logits/session1-results.md")
    for path in ("00-environment/compatibility-matrix.md", "07-final-analysis/ROOT-CAUSE.md",
                 "02-memory-tests/pinned-memory-isolation-test.py",
                 "02-memory-tests/2026-08-09T141810Z_pinned-memory-isolation.stdout.txt"):
        debug = read(LAB, "research/h100-vllm-debug/" + path)
        if path.endswith(".stdout.txt"):
            require("0 FAIL out of 75 sub-tests" in debug, "memory tests")
    task = "research/tasks/TASK-16/raw-data/"
    boot = read(LAB, task + "bpf-lsm-investigation.out")
    gpu = read(LAB, task + "second-vm-first-check.out")
    require(all(x in gpu for x in ("CC status: ON", "H100 NVL", "595.71.05")), "August GPU")
    cmd = next(x for x in boot.splitlines() if x.startswith("snapd_recovery_mode="))
    require("CONFIG_BPF_LSM=y" in boot and "lsm=" not in cmd, "historical boot")
    osinfo = read(LAB, task + "os-kernel-lsm.out")
    active = re.search(r"^lockdown,[a-z,]+", osinfo, re.M)[0]
    require("bpf" not in active.split(",") and "6.17.0-1015-azure-fde" in osinfo, "LSM")
    task = "research/tasks/TASK-17/raw-data/"
    policy = read(LAB, task + "runtimesecuritypolicy.yaml")
    conditions = re.findall(r"^\s*type: (\w+)", policy, re.M)
    require("enforcementMode: audit" in policy and "EnforcementReady" not in conditions, "policy")
    smoke = list(csv.DictReader(io.StringIO(read(LAB, task + "smoke-test-results.csv"))))
    require(len(smoke) == 4 and all(x["pass"] == "PASS" for x in smoke), "smoke")
    op = "operator/internal/controller/policy_derivation.go"
    require('EnforcementMode: "audit"' in read(LAB, op), "old derivation")
    read(LAB, "ebpf-agent/internal/lsmdetect/lsmdetect.go")
    for path in (op, "ebpf-agent/cmd/agent/main.go", "ebpf-agent/bpf/agent.bpf.c"):
        read(REV, path)
    for run in ("R2", "R3"):
        path = "campaigns/r1-r2-cpu-v2-20261209/protocol/P00-" + run + "-20261215/checks/h100-before.json"
        require(json.loads(read(REV, path).lstrip("\ufeff")) == [], path)
    table(args.out, "history.csv", files)
    metrics.update(boot_command=cmd, active_lsm=active, audit_conditions=conditions,
                   transformers_smoke_pass=len(smoke), hardware_inspected_now=False)
    (args.out / "observations.json").write_bytes((json.dumps(metrics, indent=2) + "\n").encode())
    print("Git blobs:", len(files), "sanity files:", len(runs), "first-token argmax:", list(metrics.values())[:2])
    return cmd


def obtain(args, url, expected):
    require(url.startswith(("https://files.pythonhosted.org/packages/",
                            "https://mirrors.edge.kernel.org/ubuntu/pool/")), "URL")
    path = args.cache / url.rsplit("/", 1)[1]
    if not path.exists() and args.fetch:
        with urllib.request.urlopen(url, timeout=120) as src:
            data = src.read()
        require(sha(data) == expected, url)
        with path.open("xb") as f:
            f.write(data)
    require(sha(path.read_bytes()) == expected, path)
    return path


def sources(args, meta):
    rows = []
    registry = {r["tag"]: r for r in json.loads((HERE / "registry.json").read_bytes())}
    for ver, ref in json.loads((HERE / "sdists.json").read_bytes()).items():
        src = obtain(args, ref["url"], ref["sha256"])
        data = {}
        wanted = {"docker/Dockerfile", "vllm/envs.py", "vllm/platforms/cuda.py",
                  "vllm/utils/platform_utils.py", "vllm/v1/worker/gpu/buffer_utils.py",
                  "csrc/cuda_view.cu", "csrc/libtorch_stable/cuda_view.cu"}
        with tarfile.open(src, "r|gz") as archive:
            for f in archive:
                path = f.name.removeprefix("vllm-" + ver + "/")
                if path in wanted and f.isfile():
                    data[Path(path).name] = archive.extractfile(f).read().decode()
        cpp, pool = data["cuda_view.cu"], data["buffer_utils.py"]
        detected = "nvmlSystemGetConfComputeState" in data["cuda.py"]
        avoid = "not current_platform.is_confidential_compute()" in data["platform_utils.py"]
        fallback = ("UvaBuffer if is_uva_available() else NonUvaBuffer" in pool
                    and ".copy_(self.cpu" in pool)
        v1 = "VLLM_USE_V2_MODEL_RUNNER" in data["envs.py"]
        fixed = detected and avoid and fallback
        require(fixed == (ver in ("0.34.0", "0.35.0")), ver)
        require("is_pinned" in cpp and "cudaMemcpy(" in cpp, ver)
        if ver == "0.26.0":
            require("dst[:n] = x" in pool and "return buf.uva[:n]" in pool, "old pool")
        deps = {}
        build_matches = None
        if fixed:
            source_hashes = registry["v" + ver]["source_sha256_at_revision"]
            for path, digest in source_hashes.items():
                same = sha(data[Path(path).name].encode()) == digest
                if path == "docker/Dockerfile":
                    build_matches = same
                    require(same == (ver == "0.34.0"), "Dockerfile comparison")
                else:
                    require(same, "source mismatch " + path)
            info = json.loads(meta["vllm-" + ver + ".json"])["info"]
            deps["python"] = info["requires_python"]
            for name in ("torch", "flashinfer-python", "transformers"):
                deps[name] = next(x[len(name):] for x in info["requires_dist"]
                                  if re.match(name + "[=<>]", x))
        docker = data.get("Dockerfile", "")
        def arg(key):
            m = re.search("^ARG " + key + r"=(\S+)", docker, re.M)
            return m[1] if m else ""
        rows.append(dict(vllm=ver, upload=ref["uploaded"], sdist_sha256=ref["sha256"],
                         docker_python=arg("PYTHON_VERSION"), docker_cuda=arg("CUDA_VERSION"),
                         v1_switch=v1, buffer_fallback=fallback, nvml_cc=detected, cc_disables_uva=avoid,
                         cc_path=fixed, same_dockerfile=build_matches,
                         pypi_python=deps.get("python"), torch=deps.get("torch"),
                         flashinfer_python=deps.get("flashinfer-python"), transformers=deps.get("transformers")))
    require(len(rows) == 11, "source count")
    table(args.out, "vllm.csv", rows)
    print("Source dists:", len(rows), "CC path:", [r["vllm"] for r in rows if r["cc_path"]])


def index(args, meta):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp).resolve()
        for filename in ("ubuntu.gpg", "dists_noble-updates_InRelease"):
            (path / filename).write_bytes(meta[filename])
        run = subprocess.run([args.gpgv, "--keyring", "./ubuntu.gpg", "--status-fd", "1",
                              "dists_noble-updates_InRelease"], cwd=path,
                             capture_output=True, check=True)
        require(b"VALIDSIG " + KEY.encode() + b" " in run.stdout, "Ubuntu signature")
    release = meta["dists_noble-updates_InRelease"].decode()
    print("Archive signer:", KEY, re.search("^Date: .*$", release, re.M)[0])
    db = {}
    for component in ("main", "restricted", "multiverse"):
        rel = component + "/binary-amd64/Packages.xz"
        data = meta["dists_noble-updates_" + rel.replace("/", "_")]
        require(re.search(r"^ +" + sha(data) + r"\s+" + str(len(data)) + r"\s+" +
                          re.escape(rel) + "$", release, re.M), rel)
        for record in lzma.decompress(data).decode().split("\n\n"):
            if not record.startswith(("Package: linux-", "Package: nvidia-")):
                continue
            fields = dict(line.split(": ", 1) for line in record.splitlines()
                          if ": " in line and not line.startswith(" "))
            db[fields["Package"]] = fields
    return db


def members(path):
    import zstandard
    data = path.read_bytes()
    require(data[:8] == b"!<arch>\n", path)
    offset = 8
    while offset < len(data):
        name = data[offset:offset+16].strip().rstrip(b"/")
        size = int(data[offset+48:offset+58])
        start = offset + 60
        offset = start + size + size % 2
        if not name.startswith(b"data.tar"):
            continue
        stream = io.BytesIO(data[start:start+size])
        if name.endswith(b".zst"):
            stream = zstandard.ZstdDecompressor().stream_reader(stream)
        with tarfile.open(fileobj=stream, mode="r|*") as archive:
            for f in archive:
                if f.isfile() and (f.name.endswith(("/.config", ".ko")) or "/efi/kernel.efi-" in f.name):
                    yield Path(f.name).name, archive.extractfile(f).read()


def cmdline(buf):
    pe = struct.unpack_from("<I", buf, 60)[0]
    require(buf[pe:pe+4] == b"PE\0\0", "UEFI image")
    offset = pe + 24 + struct.unpack_from("<H", buf, pe+20)[0]
    for i in range(struct.unpack_from("<H", buf, pe+6)[0]):
        name, size, _, _, start = struct.unpack_from("<8sIIII", buf, offset + 40*i)
        if name == b".cmdline":
            return buf[start:start+size].rstrip(b"\0").decode().strip()
    raise ValueError("no embedded command line")


def kernels(args, meta, old_cmd):
    db = index(args, meta)
    packages, results = [], []

    def package(name, inspect=True):
        info = db[name]
        url = "https://mirrors.edge.kernel.org/ubuntu/" + info["Filename"]
        packages.append(dict(package=name, version=info["Version"], url=url, sha256=info["SHA256"],
                             checked="content" if inspect else "index only"))
        if inspect:
            return dict(members(obtain(args, url, info["SHA256"])))
        return info["Version"].split("-")[0]

    user = package("nvidia-driver-595-server-open", False)
    require(package("nvidia-kernel-common-595-server", False) == user, "userspace index")
    for abi in ABIS:
        kernel = abi + "-azure-fde"
        cfg = package("linux-headers-" + kernel)[".config"].decode()
        lsm = re.search('^CONFIG_LSM="(.*)"$', cfg, re.M)[1]
        compiled = "CONFIG_BPF_LSM=y" in cfg.splitlines()
        enabled = "bpf" in lsm.split(",")
        require(compiled and enabled == (abi in FULL and abi.startswith("7.")), kernel)
        cmd, driver, n, matched = "", "", "", ""
        if abi in FULL:
            images = package("linux-image-" + kernel)
            image, = [v for k, v in images.items() if k.startswith("kernel.efi-")]
            cmd = cmdline(image)
            require("lsm=" not in cmd and (abi != "6.17.0-1015" or cmd == old_cmd), kernel)
            mods = package("linux-modules-nvidia-595-server-open-" + kernel)
            require({"nvidia.ko", "nvidia-uvm.ko", "nvidia-modeset.ko"} <= mods.keys(), kernel)
            driver, = {re.search(rb"\x00version=([^\x00]+)", m)[1].decode() for m in mods.values()}
            for m in mods.values():
                require(b"\x00vermagic=" + kernel.encode() + b" " in m, "module ABI")
                require(m.endswith(b"~Module signature appended~\n"), "signature trailer")
            n = len(mods)
            matched = driver == user
        results.append(dict(kernel=kernel, bpf_lsm=compiled, default_lsm=lsm, default_bpf=enabled,
                            uki_cmdline=cmd, module_version=driver, modules_with_abi_and_trailer=n,
                            driver_595_server_open_in_index=user, same_version=matched))
    table(args.out, "ubuntu.csv", packages)
    table(args.out, "kernels.csv", results)
    print("Configs:", len(results), "EFI/module sets:", len(FULL), "595 server user space:", user)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path, help="Public package index ZIP, otherwise use cache")
    parser.add_argument("--fetch", action="store_true", help="Download missing public archives by pinned hash")
    parser.add_argument("--gpgv", default=shutil.which("gpgv") or "gpgv")
    args = parser.parse_args()
    require(args.out.resolve() != HERE, "choose a separate output directory")
    args.out.mkdir(exist_ok=True, parents=True)
    args.cache.mkdir(exist_ok=True, parents=True)
    required = json.loads((HERE / "metadata.json").read_bytes())
    if args.snapshot:
        with zipfile.ZipFile(args.snapshot) as z:
            meta = {k: z.read(k) for k in required}
    else:
        meta = {k: (args.cache / k).read_bytes() for k in required}
    for k, value in meta.items():
        require(sha(value) == required[k], k)
    old_cmd = historical(args)
    kernels(args, meta, old_cmd)
    sources(args, meta)
    for name in ("august-sanity.csv", "history.csv", "observations.json", "ubuntu.csv", "kernels.csv", "vllm.csv"):
        if (HERE / name).exists():
            require((HERE / name).read_bytes() == (args.out / name).read_bytes(), "changed: " + name)
    print("Static checks passed. No hardware qualification.")


if __name__ == "__main__":
    main()
