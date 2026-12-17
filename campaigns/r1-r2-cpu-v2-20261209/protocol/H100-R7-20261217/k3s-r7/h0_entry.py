#!/usr/bin/python3 -I
"""K3s path adapter for the exact R5 wrapper. Uses the R5 create hook unchanged."""
import hashlib
from pathlib import Path
import sys
import types

ROOT = Path("/opt/runtimeguard/h100")
ORIGINAL = "52e85ff6069f8b623751abadf12e810314d1298142c034874d9c6b34a4c169d2"
ROOTS = ("/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io",)


def load_runtime(data, bundles):
    if hashlib.sha256(data).hexdigest() != ORIGINAL or bundles not in ROOTS:
        raise ValueError("unapproved runtime or bundle base")
    runtime = types.ModuleType("pinned_r5")
    exec(compile(data, str(ROOT / "runtime.py"), "exec"), runtime.__dict__)
    runtime.BUNDLES = Path(bundles)
    return runtime


def read(path):
    if path.resolve() != path or not path.is_file():
        raise ValueError("unsafe file")
    for p in (path, *path.parents):
        st = p.stat()
        if st.st_uid or st.st_mode & 0o022:
            raise ValueError("unsafe permissions")
    return path.read_bytes()


if __name__ == "__main__":
    runtime = load_runtime(read(ROOT / "runtime.py"), read(ROOT / "bundle-root").decode().strip())
    pin = runtime.parse(runtime.trusted_file(ROOT / "host.json"))
    runtime.require(pin["namespace"] not in ("kube-system", "kube-public", "kube-node-lease", "default")
                    and pin["action"] in ("H0-transformers", "H0-vllm", "H0-device-positive", "H0-device-negative"),
                    "H0 only")
    if "create" in sys.argv[1:]:
        helper = read(ROOT / "plugin_gate.py")
        runtime.require(hashlib.sha256(helper).hexdigest()==read(ROOT / "plugin-gate.sha256").decode().strip(),
                        "plugin guard drift")
        gate=types.ModuleType("pinned_gate")
        exec(compile(helper,str(ROOT/"plugin_gate.py"),"exec"),gate.__dict__)
        gate.verify_host_config()
        original=runtime.add_hook
        def bound_hook(spec,namespace):
            runtime.require(spec["annotations"]["io.kubernetes.cri.sandbox-uid"]==pin["uid"], "foreign UID")
            return original(spec,namespace)
        runtime.add_hook=bound_hook
    runtime.execute(sys.argv[1:])
