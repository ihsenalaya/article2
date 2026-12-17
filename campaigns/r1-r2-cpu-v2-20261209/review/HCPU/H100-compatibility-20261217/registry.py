"""Verify public image indexes, amd64 manifests and configuration digests. No layers."""
import hashlib
import re
import json
import urllib.request

def get(url, headers=None):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}),timeout=15) as response:
        return response.read(4000000)

def main():
    name = "vllm/vllm-openai"
    scope = "repository:" + name + ":pull"
    token = json.loads(get("https://auth.docker.io/token?service=registry.docker.io&scope=" + scope))["token"]
    base = "https://registry-1.docker.io/v2/" + name + "/"
    accept = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"
    headers = {"Authorization": "Bearer " + token, "Accept": accept}
    def read(what, digest):
        data = get(base + what + "/" + digest, headers)
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(digest)
        return json.loads(data)
    rows = []
    for tag in ("v0.34.0", "v0.35.0"):
        source = "https://hub.docker.com/v2/repositories/" + name + "/tags/" + tag
        current = json.loads(get(source))
        index = read("manifests", current["digest"])
        amd, = [x["digest"] for x in index["manifests"] if x.get("platform", {}).get("architecture") == "amd64" and x["platform"]["os"] == "linux"]
        if not any(x["digest"] == amd for x in current["images"]):
            raise ValueError("Docker Hub metadata disagreement")
        manifest = read("manifests", amd)
        cfg = manifest["config"]["digest"]
        config = read("blobs", cfg)
        env = dict(x.split("=", 1) for x in config["config"]["Env"] if "=" in x)
        row = dict(tag=tag, source=source, updated=current["last_updated"], index=current["digest"],
                   linux_amd64=amd, config=cfg, created=config["created"],
                   cuda_env=env.get("CUDA_VERSION"), python_env=env.get("PYTHON_VERSION"),
                   layer_bytes=sum(x["size"] for x in manifest["layers"]))
        rev = config["config"]["Labels"]["org.opencontainers.image.revision"]
        row["revision"] = rev
        row["cudart_env"] = env.get("NV_CUDA_CUDART_VERSION")
        row["python_build_args"] = sorted({s for x in config["history"] for s in
                                          re.findall(r'PYTHON_VERSION=([\d\.]+)', x.get('created_by', ''))})
        hashes = {}
        for file in ("vllm/platforms/cuda.py", "vllm/utils/platform_utils.py",
                     "vllm/v1/worker/gpu/buffer_utils.py", "docker/Dockerfile"):
            data = get("https://raw.githubusercontent.com/vllm-project/vllm/" + rev + "/" + file)
            hashes[file] = hashlib.sha256(data).hexdigest()
        row["source_sha256_at_revision"] = hashes
        rows.append(row)
    print(json.dumps(rows, indent=2))

if __name__ == "__main__":
    main()
