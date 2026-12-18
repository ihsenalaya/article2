#!/usr/bin/env python3
"""Stage H0 Linux/amd64 executables locally. No credentials, registry push or host access."""
import argparse, hashlib, io, json, os, subprocess, tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
R7 = HERE.parent
REPO = R7.parents[3]
R5 = R7.parent / "H100-R5-20261217"
SRC = "7101769f387f07572b78fb3a90954ae1ec68c66a"
GO = [
    ("ebpf-agent", "./cmd/agent", "images/agent"),
    ("operator", "./cmd", "images/manager"),
    ("operator", "./cmd/gpu-decision", "external/bin/gpu-decision"),
    ("operator", "./cmd/verify-evidence", "external/bin/verify-evidence"),
    (R7 / "assignment-r7", ".", "guest/opt/runtimeguard/h100/observe-assignment"),
    (R7.parent / "HCPU-Trust-20261217/platform", "./cmd/replay-nras", "external/bin/replay-nras"),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(path):
    # Do not silently attribute changed sources to the original build.
    subprocess.run(["git","diff","--quiet",SRC,"--","ebpf-agent","operator",
                    str(R7.relative_to(REPO)/"assignment-r7"),
                    str((R7.parent/"HCPU-Trust-20261217/platform").relative_to(REPO))],
                   cwd=REPO, check=True)
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1",
               GOFLAGS="", GOWORK="off", GOTOOLCHAIN="local", GOTELEMETRY="off",
               GOMAXPROCS="1", GOMEMLIMIT="420MiB", GOPROXY="off")
    version = subprocess.check_output(["go", "version"], env=env, text=True).split()[2]
    if version != "go1.25.0":
        raise RuntimeError("expected Go 1.25.0")
    for folder, package, name in GO:
        out = path / name
        out.parent.mkdir(parents=True, exist_ok=True)
        print("Building", name, flush=True)
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-p=1", "-buildvcs=false",
                        "-ldflags=-s -w -buildid=", "-o", str(out), package],
                       cwd=REPO / folder, env=env, check=True)
    (path / "SOURCE").write_bytes((SRC + "\n" + version + " linux/amd64 CGO_ENABLED=0\n").encode())

def compact(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def tar_item(tar, name, data, mode):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), mode
    info.uid = info.gid = info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def image(path, binary, user):
    """Single-platform OCI image for local containerd import, without a remote registry."""
    import gzip
    program = (path / "images" / binary).read_bytes()
    base = "application/vnd.oci.image."
    repository = "runtimeguard.invalid/h0/" + binary
    tag = repository + ":" + SRC[:12]
    archive = path / "guest" / "images" / (binary + ".oci.tar")
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as tar:
        def blob(mime, data):
            h = sha(data)
            tar_item(tar, "blobs/sha256/" + h, data, 0o644)
            return dict(mediaType=base+mime, digest="sha256:"+h, size=len(data))
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w", format=tarfile.USTAR_FORMAT) as fs:
            tar_item(fs, binary, program, 0o755)
            tar_item(fs, "etc/passwd", b"root:x:0:0:root:/:/nonexistent\nnonroot:x:65532:65532::/:/nonexistent\n", 0o644)
            tar_item(fs, "etc/group", b"root:x:0:\nnonroot:x:65532:\n", 0o644)
        raw = layer.getvalue()
        compressed = io.BytesIO()
        with gzip.GzipFile(mode="wb", fileobj=compressed, compresslevel=5, mtime=0) as f:
            f.write(raw)
        part = blob("layer.v1.tar+gzip", compressed.getvalue())
        meta = blob("config.v1+json", compact(dict(
            architecture="amd64", os="linux", rootfs=dict(type="layers", diff_ids=["sha256:"+sha(raw)]),
            config=dict(User=user, Entrypoint=["/"+binary], WorkingDir="/",
                        Labels={"org.opencontainers.image.revision": SRC})) ))
        desc = blob("manifest.v1+json", compact(dict(schemaVersion=2,
                   mediaType=base+"manifest.v1+json", layers=[part], config=meta)))
        desc.update(platform=dict(os="linux", architecture="amd64"),
                    annotations={"io.containerd.image.name": tag,
                                 "org.opencontainers.image.ref.name": tag})
        tar_item(tar, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}', 0o644)
        tar_item(tar, "index.json", compact(dict(schemaVersion=2, mediaType=base+"index.v1+json",
                                                  manifests=[desc])), 0o644)
    return dict(binary_sha256=sha(program), image=repository+"@"+desc["digest"], tag=tag,
                archive_sha256=sha(archive.read_bytes()), source=SRC, base="scratch")


def material(path):
    guest = path / "guest"
    ext = path / "external"
    host = guest / "opt/runtimeguard/h100"
    config = guest / "pending"
    k3s = R7 / "k3s-r7"
    for src in (R5 / "runtime.py", R5 / "startup.py", k3s / "h0_entry.py",
                k3s / "plugin_gate.py", R7 / "relay/relay.py"):
        put(host / src.name, src.read_bytes())
    for name in ("plugin-gate.sha256", "rendered.sha256", "bundle-root"):
        put(host / name, (k3s / (name+".review")).read_bytes())
    for name in ("config-v3.toml.tmpl", "runtimeclass.json", "plugin-migrated.json"):
        put(config / name, (k3s / (name+".review")).read_bytes())
    for name in ("check_binding.py", "prepare.py", "plugin_gate.py", "plugin-ref.json",
                 "plugin-bootstrap.json", "k3s-toml"):
        put(ext / "k3s" / name, (k3s / name).read_bytes())
    for name in ("project.py", "request.py"):
        put(ext / "nras" / name, (R7 / "nras" / name).read_bytes())
    for name in ("verify_cache.py", "cache_bundle.py"):
        put(guest / "cache" / name, (R7 / name).read_bytes())
    # No model weights or signed records. Bring exactly the source tree referenced by the cached launcher.
    pilot = R7 / "stage/pilot"
    put(guest / "cache/pilot/SHA256SUMS", (pilot / "SHA256SUMS").read_bytes())
    for row in (pilot / "SHA256SUMS").read_text().splitlines():
        _, rel = row.split("  ", 1)
        if not (pilot / rel).resolve().is_relative_to(pilot.resolve()):
            raise ValueError("outside frozen pilot")
        source = REPO / rel[7:] if rel.startswith("frozen/") else pilot / rel
        if source == R7.parent / "H100-R3-20261217/stage.py":
            source = R7 / "stage/stage.py"
        raw = source.read_bytes()
        if sha(raw) != row[:64]:
            raise ValueError("pilot digest drift")
        put(guest / "cache/pilot" / rel, raw)
    for name in ("runtimesecuritypolicies", "runtimeplacementevidences"):
        f = REPO / f"operator/config/crd/bases/aiops.imperium.io_{name}.yaml"
        put(config / "crds" / f.name, f.read_bytes())
    put(config / "crds/decision.yaml", subprocess.check_output(
        ["git","show",SRC+":deploy/kind/upstream-aiplacementdecision-crd.yaml"], cwd=REPO))
    put(config / "manager-role.yaml", (REPO / "operator/config/rbac/role.yaml").read_bytes())
    put(config / "relay.service", (HERE / "relay.service").read_bytes())



def inference_plan(engine):
    # Pending render only. A matching live H0 dispatch client is mandatory.
    img = "vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484"
    env = {"HF_HUB_OFFLINE":"1", "TRANSFORMERS_OFFLINE":"1", "VLLM_NO_USAGE_STATS":"1",
           "DO_NOT_TRACK":"1", "VLLM_CONFIDENTIAL_COMPUTE":"1", "VLLM_RAISE_ON_LOGIT_NANS":"1",
           "VLLM_USE_FLASHINFER_SAMPLER":"0", "RG_AUTHORIZED_PHASE":"H0",
           "HF_HOME":"/tmp/hf", "HOME":"/tmp", "XDG_CACHE_HOME":"/tmp/cache",
           "TRITON_CACHE_DIR":"/tmp/triton", "CUDA_CACHE_PATH":"/tmp/cuda"}
    c = dict(name="vllm", image=img, imagePullPolicy="Never",
             command=["__PINNED_H0_DISPATCH__"], args=["H0-"+engine, "/models/Qwen2.5-7B-Instruct"],
             resources={"limits":{"nvidia.com/gpu":1}}, env=[dict(name=k,value=v) for k,v in env.items()],
             securityContext=dict(allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
                                  capabilities={"drop":["ALL"]}, seccompProfile=dict(type="RuntimeDefault")),
             volumeMounts=[])
    pod = dict(restartPolicy="Never", runtimeClassName="nvidia", automountServiceAccountToken=False,
               enableServiceLinks=False, nodeName="__H0_NODE__", containers=[c], volumes=[])
    for name, folder, dest in [("model","qwen-a09a3545/model","/models/Qwen2.5-7B-Instruct"),
                               ("locked","verified-01","/opt/rg-verified")]:
        pod["volumes"].append(dict(name=name, hostPath=dict(
            path="/var/lib/runtimeguard-h0/"+folder, type="Directory")))
        c["volumeMounts"].append(dict(name=name, mountPath=dest, readOnly=True))
    for name, dest, mode, size in [("tmp","/tmp","","12Gi"), ("shm","/dev/shm","Memory","4Gi")]:
        pod["volumes"].append(dict(name=name, emptyDir=dict(medium=mode,sizeLimit=size)))
        c["volumeMounts"].append(dict(name=name, mountPath=dest))
    return dict(apiVersion="v1", kind="Pod", metadata=dict(namespace="rg-h0",
                generateName="rg-h0-"+engine+"-", labels={"app.kubernetes.io/name":"rg-h0"}), spec=pod)


def workload_plan(images):
    ns = "aiops-system"
    group = "aiops.imperium.io"
    rbac = "rbac.authorization.k8s.io/v1"
    a, op = "h0-agent", "h0-manager"
    trust = "/etc/runtimeguard-public"
    def role_rule(g, resources, verbs):
        return dict(apiGroups=[g], resources=resources.split(), verbs=verbs.split())
    rules = [
        role_rule("", "pods", "get list watch patch update"),
        role_rule("", "configmaps", "get list watch"),
        role_rule(group, "aiplacementdecisions runtimesecuritypolicies", "get list watch"),
        role_rule(group, "runtimesecuritypolicies/status", "get update patch"),
        role_rule(group, "runtimeplacementevidences", "get list watch create update patch"),
        role_rule(group, "runtimeplacementevidences/status", "get update patch")]
    items = [dict(apiVersion="v1", kind="Namespace", metadata=dict(name=ns)),
             dict(apiVersion=rbac, kind="ClusterRole", metadata=dict(name=a), rules=rules)]
    for name, role in [(a, a), (op, "manager-role")]:
        items.append(dict(apiVersion="v1", kind="ServiceAccount", metadata=dict(name=name, namespace=ns)))
        items.append(dict(apiVersion=rbac, kind="ClusterRoleBinding", metadata=dict(name=name),
            subjects=[dict(kind="ServiceAccount", namespace=ns, name=name)],
            roleRef=dict(apiGroup="rbac.authorization.k8s.io", kind="ClusterRole", name=role)))
    # An unbound plan cannot run. A protected ConfigMap and a specific selected node are required.
    keyref = dict(name="h0-live-assignment")
    def variable(name):
        return dict(name=name, valueFrom=dict(configMapKeyRef=dict(keyref, key=name)))
    agent_image = images["agent"]["image"]
    for name, kind, binary in [(op, "Deployment", "manager"), (a, "DaemonSet", "agent")]:
        labels = {"app.kubernetes.io/name": name}
        ctr = dict(name=binary, image=images[binary]["image"], imagePullPolicy="Never",
                   env=[dict(name="AGENT_IMAGE_DIGEST", value=agent_image)],
                   securityContext=dict(runAsNonRoot=True, runAsUser=65532, allowPrivilegeEscalation=False,
                           readOnlyRootFilesystem=True, capabilities=dict(drop=["ALL"]),
                           seccompProfile=dict(type="RuntimeDefault")))
        pod = dict(serviceAccountName=name, containers=[ctr], nodeSelector={"kubernetes.io/hostname":"__H0_NODE__"})
        spec = dict(selector=dict(matchLabels=labels), template=dict(metadata=dict(labels=labels), spec=pod))
        if name == a:
            ctr["securityContext"] = dict(privileged=True, runAsUser=0, readOnlyRootFilesystem=True)
            ctr["env"].extend([dict(name="NODE_NAME", valueFrom=dict(fieldRef=dict(fieldPath="spec.nodeName"))),
                variable("H0_SESSION"), variable("ASSIGNMENT_KEY_HEX"),
                dict(name="LSM_PATH", value="/host/sys/kernel/security/lsm"),
                dict(name="CGROUP_ROOT", value="/host/sys/fs/cgroup")])
            ctr["args"] = ["--worker-trust-validation=true", "--benchmark-mode-enabled=false",
                "--poll-interval=1s", "--gpu-session=$(H0_SESSION)", "--gpu-verifier-key-hex=$(ASSIGNMENT_KEY_HEX)",
                "--gpu-permit-file="+trust+"/permit.json", "--tpm-pin-file="+trust+"/tpm.json",
                "--trust-anchor-pin-path="+trust+"/decision.pub"]
            pod.update(hostPID=True, volumes=[])
            ctr["volumeMounts"] = []
            for v, source, dest, typ, ro in [
                ("sys","/sys","/host/sys","Directory",True),
                ("trust","/run/rg-h0-agent",trust,"Directory",True),
                ("state","/var/lib/runtime-guard-agent","/var/lib/runtime-guard-agent","Directory",False),
                ("tpm","/dev/tpmrm0","/dev/tpmrm0","CharDevice",False)]:
                pod["volumes"].append(dict(name=v, hostPath=dict(path=source, type=typ)))
                ctr["volumeMounts"].append(dict(name=v, mountPath=dest, readOnly=ro))
        else:
            spec.update(replicas=1, strategy={"type":"Recreate"})
            ctr["args"] = ["--leader-elect=false", "--metrics-bind-address=0"]
        items.append(dict(apiVersion="apps/v1", kind=kind, metadata=dict(namespace=ns, name=name), spec=spec))
    return dict(apiVersion="v1", kind="List", items=items)


def inventory(root):
    records = [sha(f.read_bytes())+"  "+f.relative_to(root).as_posix()
               for f in sorted(root.rglob("*")) if f.is_file() and f != root / "SHA256SUMS"]
    put(root / "SHA256SUMS", ("\n".join(records)+"\n").encode())


def finish(path):
    material(path)
    images = {k:image(path,k,v) for k,v in [("agent","0:0"),("manager","65532:65532")]}
    guest = path / "guest"
    put(guest / "pending/agent-manager.json.in", json.dumps(workload_plan(images), indent=2).encode()+b"\n")
    for engine in ("transformers", "vllm"):
        put(guest / ("pending/"+engine+".pod.json.in"), json.dumps(inference_plan(engine),indent=2).encode()+b"\n")
    put(guest / "pending/isolation.json", compact(dict(apiVersion="v1",kind="List",items=[
        dict(apiVersion="v1", kind="Namespace", metadata=dict(name="rg-h0")),
        dict(apiVersion="networking.k8s.io/v1", kind="NetworkPolicy",
             metadata=dict(name="private-h0",namespace="rg-h0"),
             spec=dict(podSelector={},policyTypes=["Ingress","Egress"],ingress=[],egress=[]))
    ]))+b"\n")
    for area in ("guest","external"):
        root = path / area
        put(root / "images.json", json.dumps(images, sort_keys=True, indent=2).encode()+b"\n")
        put(root / "SOURCE", (path/"SOURCE").read_bytes())
        inventory(root)
        file = path / (area + ".tar")
        with tarfile.open(file,"w",format=tarfile.PAX_FORMAT) as tar:
            for f in sorted(root.rglob("*")):
                if f.is_file():
                    mode = 0o755 if f.parent.name=="bin" or f.name in (
                        "h0_entry.py","startup.py","plugin_gate.py","observe-assignment","relay.py") else 0o644
                    tar_item(tar,f.relative_to(root).as_posix(),f.read_bytes(),mode)
        print(file.name, file.stat().st_size, sha(file.read_bytes()), flush=True)
    inventory(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("destination", type=Path)
    opt = cli.parse_args()
    output = opt.destination.resolve()
    if output.is_relative_to(REPO) or output.exists():
        raise SystemExit("use a new folder outside the repository")
    output.mkdir(parents=True, mode=0o700)
    build(output)
    finish(output)
