"""Run a bounded collector failure drill in a new disposable kind cluster."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
CRD = HERE.parents[3] / "operator/config/crd/bases/aiops.imperium.io_runtimeplacementevidences.yaml"
IMAGE = "kindest/node@sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661"
NS = "qcpu-recovery"
TYPE = "runtimeplacementevidences.aiops.imperium.io"


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def save(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def observe(path, event, marker=None):
    until = time.monotonic() + 15
    while time.monotonic() < until:
        if path.exists():
            for line in path.read_bytes().splitlines(keepends=True):
                if not line.endswith(b"\n"):
                    continue
                row = json.loads(line)
                if row["type"] == event and (marker is None or
                        row["object"]["metadata"]["labels"]["step"] == marker):
                    return row
        time.sleep(0.05)
    raise RuntimeError("Missing " + event + " in " + path.name)


def exercise(binary, out, cfg, ctx):
    def k(*args, body=None):
        return sp.check_output(["kubectl", "--kubeconfig", cfg, "--context", ctx, "-n", NS, *args],
                               input=body, timeout=30)

    def ack(name, step):
        marker = {"labels": {"step": step}}
        if step == "1":
            ref = dict(namespace=NS, name=name)
            obj = dict(apiVersion="aiops.imperium.io/v1alpha1", kind="RuntimePlacementEvidence",
                       metadata=dict(name=name, namespace=NS, **marker),
                       spec=dict(nodeName="synthetic", targetRef=ref, policyRef=ref))
            raw = k("create", "-f", "-", "-ojson", body=json.dumps(obj).encode())
        else:
            raw = k("patch", TYPE, name, "--type=merge", "-p", json.dumps(dict(metadata=marker)), "-ojson")
        meta = json.loads(raw)["metadata"]
        save(out / (name+"-"+step+".json"), (json.dumps(meta, indent=2)+"\n").encode())

    def command(name, path):
        return [binary, "--context", ctx, "--kubeconfig", cfg, "--namespace", NS,
                "--name", name, "--duration", "90s", "--out", path]

    k("create", "namespace", NS)
    k("create", "-f", CRD)
    k("wait", "--for=condition=Established", "crd/"+TYPE, "--timeout=20s")
    steps = {}
    for phase in ("interrupted", "relist", "retry"):
        name = "fixture-b" if phase == "retry" else "fixture-a"
        path = out / (phase+".jsonl")
        with sp.Popen(command(name, path)) as proc:
            try:
                observe(path, "WATCH_OPEN")
                if phase != "relist":
                    ack(name, "1")
                    first = observe(path, "ADDED", "1")
                if phase == "interrupted":
                    cursor = first["resource_version"]
                    proc.kill()
                else:
                    if phase == "retry":
                        for step in ("2", "3"):
                            ack(name, step)
                            observe(path, "MODIFIED", step)
                    else:
                        observe(path, "SNAPSHOT", "3")
                    proc.terminate()
                steps[phase] = proc.wait(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
        if phase == "interrupted":
            before = path.read_bytes()
            refusal = sp.run(command(name, path), capture_output=True, timeout=8)
            require(refusal.returncode != 0 and b"file exists" in refusal.stderr and
                    path.read_bytes() == before, "Original was not protected")
            steps["overwrite_refused"] = True
            for step in ("2", "3"):
                ack(name, step)
        elif phase == "relist":
            query = urlencode(dict(watch="true", resourceVersion=cursor, timeoutSeconds=4,
                                  fieldSelector="metadata.name="+name))
            url = "/apis/aiops.imperium.io/v1alpha1/namespaces/"+NS+"/runtimeplacementevidences?"
            history = sp.run(["kubectl", "--kubeconfig", cfg, "--context", ctx, "get", "--raw",
                              url+query], capture_output=True, timeout=15)
            save(out / "retrospective.jsonl", history.stdout)
            history.check_returncode()
            steps["requested_cursor"] = cursor
    return steps


def main(binary, out):
    os.umask(0o077)
    expected = next(row.split()[0] for row in (HERE.parent/"local/binaries.sha256").read_text().splitlines()
                    if row.endswith("  images/collect-evidence"))
    require(hashlib.sha256(binary.read_bytes()).hexdigest() == expected, "Unexpected collector")
    out.mkdir(mode=0o700)
    name = "qcpu-recovery-" + secrets.token_hex(5)
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp)/"config"
        env = dict(os.environ, KUBECONFIG=str(cfg))
        def clusters():
            return sp.check_output(["kind","get","clusters"], env=env, text=True, timeout=20).splitlines()
        require(name not in clusters(), "Name already in use")
        try:
            sp.run(["kind", "create", "cluster", "--name", name, "--image", IMAGE,
                    "--kubeconfig", cfg, "--wait", "100s"], check=True, env=env, timeout=200)
            result = exercise(binary, out, cfg, "kind-"+name)
        finally:
            sp.run(["kind", "delete", "cluster", "--name", name, "--kubeconfig", cfg],
                   check=True, env=env, timeout=90)
            require(name not in clusters(), "Disposable cluster still present")
        result.update(cluster_removed=True, image=IMAGE, collector=expected,
                      crd_sha256=hashlib.sha256(CRD.read_bytes()).hexdigest())
        save(out/"session.json", (json.dumps(result, indent=2)+"\n").encode())


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]))
