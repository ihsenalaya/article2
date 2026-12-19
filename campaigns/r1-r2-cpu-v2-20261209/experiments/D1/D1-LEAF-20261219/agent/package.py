#!/usr/bin/env python3
"""Package the static agent in a reproducible single-layer OCI archive."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def add(archive, name, data, mode=0o644):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    entry.mode = mode
    archive.addfile(entry, io.BytesIO(data))


def main(root):
    agent = (root / "agent").read_bytes()
    assert agent[:5] == b"\x7fELF\x02" and agent[18:20] == b"\x3e\x00"
    tag = "localhost/runtimeguard-d1-agent:workload-" + sha(agent)[:16]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as layer:
        add(layer, "agent", agent, 0o755)
    plain = buf.getvalue()
    config = dict(architecture="amd64", os="linux", config=dict(Entrypoint=["/agent"], User="0"),
                  rootfs=dict(type="layers", diff_ids=["sha256:" + sha(plain)]))
    target = root / "revision.oci.tar"
    with tarfile.open(target, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        def put(kind, data):
            digest = sha(data)
            add(tar, "blobs/sha256/" + digest, data)
            return dict(size=len(data), digest="sha256:" + digest,
                        mediaType="application/vnd.oci.image." + kind)

        add(tar, "oci-layout", encode({"imageLayoutVersion": "1.0.0"}))
        cfg = put("config.v1+json", encode(config))
        layer = put("layer.v1.tar+gzip", gzip.compress(plain, compresslevel=6, mtime=0))
        root_manifest = put("manifest.v1+json", encode(dict(schemaVersion=2,
                            mediaType="application/vnd.oci.image.manifest.v1+json",
                            config=cfg, layers=[layer])))
        root_manifest.update(platform=dict(os="linux", architecture="amd64"),
                             annotations={"io.containerd.image.name": tag,
                                          "org.opencontainers.image.ref.name": tag})
        add(tar, "index.json", encode(dict(schemaVersion=2, mediaType="application/vnd.oci.image.index.v1+json",
                                           manifests=[root_manifest])))

    with tarfile.open(target) as tar:
        def blob(desc):
            data = tar.extractfile("blobs/" + desc["digest"].replace(":", "/")).read()
            assert len(data) == desc["size"] and "sha256:" + sha(data) == desc["digest"]
            return data
        manifest = json.loads(blob(json.load(tar.extractfile("index.json"))["manifests"][0]))
        assert json.loads(blob(manifest["config"])) == config
        assert gzip.decompress(blob(manifest["layers"][0])) == plain

    info = dict(revision=dict(architecture="linux/amd64", tag=tag, digest=root_manifest["digest"],
                              config=cfg["digest"], binary_sha256=sha(agent),
                              archive_sha256=sha(target.read_bytes())))
    (root / "oci.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print(json.dumps(info))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
