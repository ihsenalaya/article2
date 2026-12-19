"""Repack the two private N10 OCI seeds with pinned static Linux P1 binaries.

No build service, credential, registry, cluster or archive extraction is used.
The immutable replacement references are recorded only after a full readback.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile

OCI = "application/vnd.oci.image."
PLATFORM = {"architecture": "amd64", "os": "linux"}
SEEDS = {
    "agent": ("agent/guest/images/agent-h0trees5.oci.tar", "agent-h0trees5", "0:0",
              "9cf24dd20bbab1f75162b42a877321c132fb43ad6a757bebfa64575465020a0d",
              b"runtime-guard-ebpf-agent/cmd/agent"),
    "manager": ("controller/manager-e10.oci.tar", "manager", "65532:65532",
                "f870560a36511f0d2a49df0e523ebd96d953edba1853af03d1a46cb5175937d1",
                b"runtime-guard-operator/cmd"),
}
STATIC = {
    "etc/passwd": "22b607d1ff7c8b7ed41f95f4924a7bfbfc1ad0fec973006f616893423348b752",
    "etc/group": "2b93ca255826bb40ea3c6967a1dcc901cb866f50990b65a75c725f774a98d0c7",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def pack(files, executable=""):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), 0o755 if name == executable else 0o644
            tar.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


def members(data, executable=""):
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for item in tar:
            require(item.isfile() and item.name not in entries and item.uid == item.gid == 0,
                    "unexpected OCI member")
            if executable:
                require(item.mode == (0o755 if item.name == executable else 0o644), "bad layer permissions")
            entries[item.name] = tar.extractfile(item).read()
    return entries


def inspect(data, entry, user):
    files = members(data)
    require(json.loads(files.pop("oci-layout")) == {"imageLayoutVersion": "1.0.0"}, "layout")

    def get(desc):
        raw = files.pop("blobs/sha256/" + desc["digest"].removeprefix("sha256:"))
        require("sha256:" + sha(raw) == desc["digest"] and len(raw) == desc["size"], "blob mismatch")
        return raw

    [ref] = json.loads(files.pop("index.json"))["manifests"]
    manifest = json.loads(get(ref))
    config = json.loads(get(manifest["config"]))
    [compressed] = manifest["layers"]
    require(compressed["mediaType"] == OCI + "layer.v1.tar+gzip", "layer media type")
    layer = gzip.decompress(get(compressed))
    require(not files and config["rootfs"] == {"type": "layers", "diff_ids": ["sha256:" + sha(layer)]},
            "unexpected blob or rootfs")
    require(ref["platform"] == PLATFORM and all(config[k] == v for k, v in PLATFORM.items()), "platform")
    cfg = config["config"]
    require(cfg == {"Entrypoint": ["/" + entry], "User": user, "WorkingDir": "/", "Labels": cfg["Labels"]},
            "unexpected runtime configuration")
    contents = members(layer, entry)
    require(set(contents) == {entry, *STATIC}, "unexpected file in image")
    for name, digest in STATIC.items():
        require(sha(contents[name]) == digest, "changed account database")
    return ref, contents


def check_binary(raw, module):
    require(raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", raw, 16) == (2, 62),
            "require an amd64 ELF executable")
    phoff, = struct.unpack_from("<Q", raw, 32)
    width, count = struct.unpack_from("<HH", raw, 54)
    require(width == 56 and count > 0 and
            all(struct.unpack_from("<I", raw, phoff + width * i)[0] not in (2, 3) for i in range(count)),
            "require a statically linked executable")
    require(b"path\tgithub.com/ihsenalaya/" + module + b"\n" in raw and b"build\tCGO_ENABLED=0\n" in raw
            and b"build\tGOOS=linux\n" in raw and b"build\t-trimpath=true\n" in raw,
            "unexpected executable or build flags")


def build(which, seed, binary):
    _, entry, user, digest, module = SEEDS[which]
    require(sha(seed) == digest, "wrong N10 seed")
    original, content = inspect(seed, entry, user)
    check_binary(binary, module)
    content[entry] = binary
    layer = pack(content, entry)
    output = {"oci-layout": wire({"imageLayoutVersion": "1.0.0"})}

    def add(data, kind):
        output["blobs/sha256/" + sha(data)] = data
        return dict(mediaType=OCI + kind, digest="sha256:" + sha(data), size=len(data))

    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=6) as stream:
        stream.write(layer)
    descriptor = add(buf.getvalue(), "layer.v1.tar+gzip")
    cfg = dict(PLATFORM, config=dict(Entrypoint=["/" + entry], User=user, WorkingDir="/",
               Labels={"io.runtimeguard.executable.sha256": sha(binary)}),
               rootfs=dict(type="layers", diff_ids=["sha256:" + sha(layer)]))
    manifest = dict(schemaVersion=2, mediaType=OCI + "manifest.v1+json",
                    config=add(wire(cfg), "config.v1+json"), layers=[descriptor])
    ref = add(wire(manifest), "manifest.v1+json")
    repo = "runtimeguard.invalid/h0/" + entry
    tag = repo + ":owner-p1-" + sha(binary)[:12]
    ref.update(platform=PLATFORM, annotations={"io.containerd.image.name": tag,
               "org.opencontainers.image.ref.name": tag})
    output["index.json"] = wire(dict(schemaVersion=2, mediaType=OCI + "index.v1+json", manifests=[ref]))
    data = pack(output)
    actual, checked = inspect(data, entry, user)
    require(actual == ref and checked == content, "image readback failed")
    return data, dict(image=repo + "@" + ref["digest"], archive_sha256=sha(data),
                      binary_sha256=sha(binary), seed_sha256=digest, seed_manifest=original["digest"],
                      entrypoint="/" + entry, user=user, files=sorted(checked))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n10-out", type=Path, required=True)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the repository")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, exist_ok=False)
    report = {}
    for name, (path, *_) in SEEDS.items():
        data, report[name] = build(name, (args.n10_out / path).read_bytes(), (args.bin / name).read_bytes())
        out = args.output / (name + ".oci.tar")
        out.write_bytes(data)
        require(sha(out.read_bytes()) == report[name]["archive_sha256"], "archive write failure")
    (args.output / "images.json").write_bytes(wire(report) + b"\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
