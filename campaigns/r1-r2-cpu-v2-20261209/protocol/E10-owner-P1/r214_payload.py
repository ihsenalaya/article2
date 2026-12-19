"""Read-only preflight for the fixed E10 image and model.

The caller supplies the previous receipt from the controller, never from a
Pod or from the image. Only kernel-measured, immutable verity files can be
reused. The current manifest and all small metadata files are always read.
"""
from concurrent.futures import ThreadPoolExecutor
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time

IMAGE = "cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484"
STORE = Path("/var/lib/rancher/k3s/agent/containerd/io.containerd.content.v1.content/blobs/sha256")
LIMIT = 1024 * 1024
# Linux x86_64 uapi linux/fsverity.h: _IOWR('f', 134, struct fsverity_digest)
MEASURE = 0xc0046686
VERSION = 1


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value):
    return hashlib.sha256(encode(value)).hexdigest()


def measure(handle):
    response = bytearray(struct.pack("=HH", 0, 64) + bytes(64))
    try:
        fcntl.ioctl(handle.fileno(), MEASURE, response, True)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTTY, errno.EOPNOTSUPP, errno.ENOSYS,
                         errno.EINVAL, errno.EPERM, errno.EACCES):
            return None
        raise
    alg, size = struct.unpack_from("=HH", response)
    require((alg, size) in ((1, 32), (2, 64)), "invalid fs-verity measurement")
    return str(alg) + ":" + response[4:4+size].hex()


def identity(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns,
            info.st_mode, info.st_uid, info.st_gid]


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), "non-regular payload")
    return identity(info)


def verify_file(path, size, expected, known):
    """Match the current open file to the manifest. Never use timestamps as a digest."""
    before = regular(path)
    require(before[2] == size, "payload length")
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW)) as src:
        require(before == identity(os.fstat(src.fileno())), "payload replaced before check")
        root = measure(src) if size >= LIMIT else None
        hit = root is not None and known == [expected, size, root]
        if not hit:
            actual = hashlib.file_digest(src, "sha256").hexdigest()
            require(actual == expected, "payload digest")
        require(identity(os.fstat(src.fileno())) == before and regular(path) == before,
                "payload changed during check")
    return before, ([expected, size, root] if root else None), hit


def blobs(store, image, layers=40, compressed=10036518499):
    path = store / image
    require(regular(path)[2] <= LIMIT, "oversized manifest")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == image, "manifest digest")
    spec = json.loads(raw)
    require(len(spec["layers"]) == layers and
            sum(x["size"] for x in spec["layers"]) == compressed, "image layout")
    entries = {}
    for desc in [spec["config"], *spec["layers"]]:
        digest = desc["digest"]
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and
                type(desc["size"]) is int and desc["size"] >= 0, "descriptor format")
        key = digest[7:]
        require(entries.setdefault(key, desc["size"]) == desc["size"], "conflicting sizes")
    return entries, dict(manifest=image, config=spec["config"]["digest"],
                         layers=layers, compressed_bytes=compressed, verified=True)


def inventory(model, plan, uid=0):
    names = {p["name"] for p in plan["files"]}
    require(len(names) == len(plan["files"]) and
            sum(n.endswith(".safetensors") for n in names) == 4 and
            all(n and Path(n).name == n and n not in (".", "..") for n in names),
            "model manifest")
    info = model.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o022,
            "model directory ownership")
    require({p.name for p in model.iterdir()} == names, "model inventory")
    state = {name: regular(model / name) for name in sorted(names)}
    require(all(v[6] == uid and not v[5] & 0o022 for v in state.values()), "model ownership")
    return state


def scan(store, model, plan, scope, prior, *, image=IMAGE, layers=40,
         compressed=10036518499, uid=0):
    start = time.monotonic()
    key = fingerprint([VERSION, scope, plan, image])
    known = prior.get("measured", {}) if isinstance(prior, dict) and prior.get("key") == key else {}
    if not isinstance(known, dict):
        known = {}
    manifest, receipt = blobs(store, image, layers, compressed)
    before = inventory(model, plan, uid)
    jobs = []
    for name, size in manifest.items():
        jobs.append(("oci/" + name, store / name, size, name))
    for desc in plan["files"]:
        path = model / desc["name"]
        size = desc["size"]
        require(before[path.name][2] == size, "model length")
        if desc.get("sha256"):
            jobs.append(("model/" + path.name, path, size, desc["sha256"]))
        else:
            body = path.read_bytes()
            git_blob = b"blob " + str(len(body)).encode() + b"\0" + body
            require(hashlib.sha1(git_blob).hexdigest() == desc["git_blob"], "model metadata")
    # Two readers bound memory and disk pressure. Schedule the largest files first.
    jobs.sort(key=lambda job: job[2], reverse=True)
    def check(job):
        name, path, size, digest = job
        return verify_file(path, size, digest, known.get(name))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(check, jobs))
    measured, stamps = {}, {}
    hits = saved = 0
    for (name, path, size, digest), (stamp, proof, hit) in zip(jobs, results):
        if name.startswith("oci/"):
            stamps[path.name] = stamp
        if proof:
            measured[name] = proof
        if hit:
            hits += 1
            saved += size
    require(before == inventory(model, plan, uid), "model changed during scan")
    return dict(image=receipt, model=before, blobs=stamps, key=key, measured=measured,
                metrics=dict(hits=hits, bytes_reused=saved, files_hashed=len(jobs)-hits,
                             elapsed_ms=round((time.monotonic()-start)*1000)))


def finish(store, model, plan, scope, result, status, *, image=IMAGE, layers=40,
           compressed=10036518499, uid=0):
    entries, receipt = blobs(store, image, layers, compressed)
    require(result["key"] == fingerprint([VERSION, scope, plan, image]) and
            receipt == result["image"] and status["id"] == receipt["config"] and
            "docker.io/vllm/vllm-openai@sha256:" + image in status["repoDigests"],
            "image or scope changed")
    require({name:regular(store/name) for name in entries} == result["blobs"],
            "image changed after scan")
    current = inventory(model, plan, uid)
    require(current == result["model"], "model changed after scan")
    # Keep the exact four-field shape used by sample.inventory() throughout inference.
    return receipt, {k:v[:4] for k,v in current.items()}


def guest():
    here = Path.cwd()
    require(os.geteuid() == 0 and here.stat().st_uid == 0 and
            stat.S_IMODE(here.stat().st_mode) == 0o700 and
            Path(__file__).resolve().parent == here, "untrusted session")
    sys.path.insert(0, str(here))
    from sample import MODEL, F
    require(F == here, "wrong session")
    plan = json.loads((here/"verified/H100-R3-20261217/inputs.json").read_bytes())["model"]
    request = json.load(sys.stdin)
    state = here/"payload-scan.json"
    if sys.argv[1:] == ["scan"]:
        row = scan(STORE, MODEL, plan, request["scope"], request["prior"])
        with state.open("xb") as target:
            target.write(encode(row))
        print(encode(dict(sha256=hashlib.sha256(encode(row)).hexdigest(),
                          receipt={k:row[k] for k in ("key","measured")}, metrics=row["metrics"])).decode())
    elif sys.argv[1:] == ["finish"]:
        raw = state.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == request["sha256"], "scan receipt mismatch")
        status = json.loads(Path("image-local.json").read_bytes())["status"]
        receipt, observed = finish(STORE, MODEL, plan, request["scope"], json.loads(raw), status)
        for name, data in [("model-stat", encode(observed)), ("verified-image", encode(receipt)),
                           ("verified-model", b"verified " + str(len(observed)).encode() + b" model files " +
                            plan["revision"].encode() + b"\n")]:
            with Path(name).open("xb") as target:
                target.write(data)
    else:
        raise ValueError("invalid verification step")


if __name__ == "__main__":
    guest()
