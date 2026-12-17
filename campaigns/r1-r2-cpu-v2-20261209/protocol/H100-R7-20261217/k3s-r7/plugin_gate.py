#!/usr/bin/python3 -I
"""Restricted runtime for one pinned K3s device-plugin Pod. Never handles the model."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

PIN = Path("/opt/runtimeguard/h100/plugin-pin.json")
NVIDIA = Path("/usr/bin/nvidia-container-runtime")
BUNDLES = ("/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io",)
IMAGE = "nvcr.io/nvidia/k8s-device-plugin@sha256:"
PLUGIN = "nvidia-device-plugin"
HANDLER = "rg-nvplugin"
IMAGE_SHA = "c62cc3a8b7c35422067b0f8f7e9b04c935245d86edf1e16257951bee79f5a5ca"
SOCKET_DIR = "/var/lib/kubelet/device-plugins"
UID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
SHA = re.compile(r"[0-9a-f]{64}")
CRI = "io.kubernetes.cri."


def require(ok, why):
    if not ok:
        raise ValueError(why)


def parse(data):
    def unique(kv):
        require(len(kv) == len(dict(kv)), "duplicate JSON key")
        return dict(kv)
    return json.loads(data, object_pairs_hook=unique)


def trusted(path):
    require(path.is_absolute() and path.resolve() == path and path.is_file(), "unsafe host file")
    for p in (path, *path.parents):
        st = p.stat()
        require(st.st_uid == 0 and not st.st_mode & 0o022, "unprotected host file")
    return path.read_bytes()


def validate_pin(pin):
    require(pin["bundles"] in BUNDLES and UID.fullmatch(pin["uid"]) and UID.fullmatch(pin["controller_uid"])
            and UID.fullmatch(pin["boot"]) and re.fullmatch(PLUGIN + "-[a-z0-9]{5}", pin["pod"])
            and pin["plugin_sha256"] == IMAGE_SHA and SHA.fullmatch(pin["nvidia_sha256"])
            and type(pin["deadline"]) is int and pin["deadline"] > 0, "missing or invalid pin")


def approve_create(spec, pin, now, boot):
    validate_pin(pin)
    require(now < pin["deadline"] and pin["boot"] == boot, "closed or changed host")
    a = spec["annotations"]
    require(a[CRI+"sandbox-namespace"] == "kube-system" and a[CRI+"sandbox-uid"] == pin["uid"]
            and a[CRI+"sandbox-name"] == pin["pod"], "unbound Pod")
    require(not any(spec.get("hooks", {}).values()), "unexpected hooks")
    proc = spec["process"]
    kind = a[CRI+"container-type"]
    env = {}
    for value in proc.get("env", []):
        key, sep, val = value.partition("=")
        require(key and sep and key not in env and not key.startswith("BASH_FUNC_") and (not key.startswith("LD_") or (key == "LD_LIBRARY_PATH" and val == "/lib/distroless/")), "unsafe environment")
        env[key] = val
    if kind == "sandbox":
        require(proc["args"] == ["/pause"] and not any(k.startswith(("NVIDIA_", "LD_")) for k in env), "wrong sandbox")
        return
    require(kind == "container" and a[CRI+"container-name"] == PLUGIN
            and a[CRI+"image-name"] == IMAGE + pin["plugin_sha256"], "unexpected plugin identity")
    require(proc["args"] == [PLUGIN] and proc["cwd"] == "/app" and proc.get("noNewPrivileges") is True
            and proc["user"]["uid"] == 0 and proc["user"]["gid"] == 0
            and not any(proc["capabilities"].values()), "modified command or capabilities")
    # OCI image configuration, then the four explicit Pod overrides.
    required = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/busybox",
        "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
        "OPENSSL_CONF": "/etc/ssl/openssl-nofips.cnf",
        "OPENSSL_MODULES": "/usr/lib/x86_64-linux-gnu/ossl-modules/",
        "LD_LIBRARY_PATH": "/lib/distroless/",
        "NVIDIA_VISIBLE_DEVICES": "all",
        "NVIDIA_DRIVER_CAPABILITIES": "utility",
        "NVIDIA_DISABLE_REQUIRE": "false",
        "FAIL_ON_INIT_ERROR": "true"
    }
    require(all(env.get(k)==v for k,v in required.items()), "plugin configuration drift")
    require(set(env)-required.keys() <= {"HOSTNAME", "HOME", "KUBERNETES_SERVICE_HOST",
            "KUBERNETES_SERVICE_PORT","KUBERNETES_SERVICE_PORT_HTTPS","KUBERNETES_PORT",
            "KUBERNETES_PORT_443_TCP","KUBERNETES_PORT_443_TCP_PROTO","KUBERNETES_PORT_443_TCP_PORT",
            "KUBERNETES_PORT_443_TCP_ADDR"}, "unexpected environment")
    require(env.get("HOSTNAME",pin["pod"]) == pin["pod"], "hostname mismatch")
    mounts = [m for m in spec["mounts"] if m["destination"] == SOCKET_DIR]
    require(len(mounts) == 1 and mounts[0]["source"] == SOCKET_DIR, "missing plugin socket")
    for m in spec["mounts"]:
        if m["type"] == "bind" or set(m.get("options", [])) & {"bind", "rbind"}:
            require(m["destination"] in (SOCKET_DIR, "/etc/hosts", "/etc/resolv.conf", "/etc/hostname",
                                          "/dev/termination-log", "/dev/shm"), "unexpected bind mount")


def bundle(args, base, cwd):
    # Reject alternate lifecycle entry points, config overrides and ambiguous bundle flags.
    rest = list(args)
    while rest and rest[0].startswith("-"):
        key, sep, _ = rest.pop(0).partition("=")
        if key in ("--log", "--root", "--log-format", "--rootless"):
            if not sep:
                require(rest and not rest[0].startswith("-"), "missing global option")
                rest.pop(0)
        else:
            require(key in ("--systemd-cgroup", "--debug"), "unknown global option")
    require(rest, "missing command")
    verb = rest.pop(0)
    if verb != "create":
        require(verb in {"start", "state", "delete", "kill", "ps", "pause", "resume", "update", "events", "features"}
                and not set(rest) & {"create", "exec", "restore", "run", "checkpoint"}, "unsupported lifecycle")
        return None
    require(base in BUNDLES and rest and SHA.fullmatch(rest[-1]), "invalid container ID")
    folder = Path(base) / rest.pop()
    paths = []
    while rest:
        key, sep, value = rest.pop(0).partition("=")
        if key in ("-b", "--bundle", "--pid-file", "--console-socket"):
            if not sep:
                require(rest and not rest[0].startswith("-"), "missing option")
                value = rest.pop(0)
            if key in ("-b", "--bundle"):
                paths.append(value)
        else:
            require(key in ("--no-pivot", "--no-new-keyring") and not sep, "unknown create option")
    require(len(paths) <= 1 and (paths[0] if paths else cwd) == folder.as_posix(), "bundle drift")
    return folder / "config.json"


def verify_host_config():
    conf = Path("/var/lib/rancher/k3s/agent/etc/containerd")
    digest = trusted(PIN.parent/"rendered.sha256").decode().strip()
    require(SHA.fullmatch(digest) and hashlib.sha256(trusted(conf/"config.toml")).hexdigest()==digest,
            "K3s render drift")
    imports = conf/"config-v3.toml.d"
    require(not imports.is_symlink(), "linked import directory")
    if imports.exists():
        st = imports.stat()
        require(imports.is_dir() and st.st_uid == 0 and not st.st_mode & 0o022
                and not any(imports.glob("*.toml")), "foreign override")


def execute(args):
    pin = parse(trusted(PIN))
    validate_pin(pin)
    require(hashlib.sha256(trusted(NVIDIA)).hexdigest() == pin["nvidia_sha256"], "runtime drift")
    target = bundle(args, pin["bundles"], str(Path.cwd()))
    if target:
        verify_host_config()
        approve_create(parse(trusted(target)), pin, time.time(), Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    os.execv(str(NVIDIA), [str(NVIDIA), *args])


if __name__ == "__main__":
    try:
        execute(sys.argv[1:])
    except Exception as exc:
        print("Restricted plugin runtime refused:", type(exc).__name__, file=sys.stderr)
        raise SystemExit(126)
