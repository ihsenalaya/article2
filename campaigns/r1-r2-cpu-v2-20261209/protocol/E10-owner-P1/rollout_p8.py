"""Private guest utility for one E10 owner session, executed as root on K3s.

prepare pins the N10 configuration and an optional archived A3 tmpfiles
origin. Reconciliation follows the rollback timer and precedes diagnostics.
diagnostics uses the P1 agent with the N10 strict manager. activate changes
only the two policy schema properties, manager image and launch flags.
verify requires an idle namespace and empty RuntimeGuard tables. restore is
idempotent, including interrupted per-object updates. Only the prior N10
Pod may span a host reboot. A missing lastState then requires independent
CRI evidence of the sole post-boot replacement. Every P8 controller must
start and remain at zero restarts. No Azure operations.
"""
import argparse
import calendar
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import time
import types
import sys
import traceback

SYSTEM = "aiops-system"
ROOT = Path("/var/lib/runtimeguard-h0")
PIN = Path("/run/rg-h0-agent/decision.pub")
HOST = Path("/opt/runtimeguard/h100")
STAMP = "runtimeguard.io/h0-session"
MGR = "deployment/h0-manager"
DS = "daemonset/h0-agent"
CA = "configmap/attestation-scheduler-public-key"
CFG = "configmap/h0-live-assignment"
CRD = "crd/runtimesecuritypolicies.aiops.imperium.io"
KINDS = {MGR: "Deployment", DS: "DaemonSet", CA: "ConfigMap", CFG: "ConfigMap", CRD: "CustomResourceDefinition"}
IMAGE = "runtimeguard.invalid/h0/"
BASE = IMAGE + "manager@sha256:f61da3554fd3d9f87f49334984265873824232dff3291bc14bde5b27a613b3d8"
ORIGINAL = IMAGE + "agent-h0trees5@sha256:0d55e6f26020bbf070fa31ba11428b8ac86ca2aeb796f57a61a7c2b68d187756"
STRICT = IMAGE + "manager@sha256:3c6333f49499c63422245af318b010b4fa979d16405629c205069295a6cdfaac"
PREVIOUS = {
    ORIGINAL: ("agent-original.oci.tar", "7ede0d023770d8fd43101f66a1be5231b30dbc452c2018b1f39a68b8424d42e7",
               "06b0ce97ef53daed598a9d47d95bdb6f8de80439c78a711105e2f9be283b15ef"),
    BASE: ("manager-original.oci.tar", "045bafd243b18a86654c53797a7a2a647b71c1a176f1594e8e70fb3e6bbe759a",
           "91f7044c88760ecc1977bec666eee9d3ed5d399df15cbea9b1b7038ab5996cc2"),
    STRICT: ("manager-e10.oci.tar", "f870560a36511f0d2a49df0e523ebd96d953edba1853af03d1a46cb5175937d1",
             "247045e558d9bfda1f90f090f1b8805de3341b2c90c4633c6a119967acf783db"),
}
AGENT_ARGS = ["--worker-trust-validation=true", "--benchmark-mode-enabled=false", "--poll-interval=1s",
              "--gpu-session=$(H0_SESSION)", "--gpu-verifier-key-hex=$(ASSIGNMENT_KEY_HEX)",
              "--gpu-permit-file=/etc/runtimeguard-public/permit.json", "--tpm-pin-file=/etc/runtimeguard-public/tpm.json",
              "--trust-anchor-pin-path=/etc/runtimeguard-public/decision.pub", "--evidence-interval=2s"]
MANAGER_ARGS = ["--leader-elect=false", "--metrics-bind-address=0"]


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def wire(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(name):
    return json.loads(Path(name).read_bytes())


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def hex64(value):
    return bool(re.fullmatch("[a-f0-9]{64}", value))


def run(*args, timeout=16, raw=b""):
    return subprocess.run(args, input=raw, check=True, capture_output=True, timeout=timeout).stdout


def kub(*args, **kwargs):
    scope = () if "-n" in args or "-A" in args else ("-n", SYSTEM)
    return run("k3s", "kubectl", "--request-timeout=" + str(kwargs.get("timeout", 16) - 2) + "s",
               *scope, *args, **kwargs)


def get(resource):
    obj = json.loads(kub("get", resource, "-o", "json"))
    check_id(resource, obj)
    return obj


def check_id(resource, obj):
    meta = obj["metadata"]
    require(obj["kind"] == KINDS[resource] and meta["name"] == resource.split("/")[1]
            and meta.get("namespace", "") == ("" if resource == CRD else SYSTEM)
            and meta["uid"] and meta["resourceVersion"] and not meta.get("deletionTimestamp"), "wrong resource")


def field(key):
    return "data" if key in (CA, CFG) else "spec"


def container(spec):
    [c] = spec["template"]["spec"]["containers"]
    return c


def props(spec):
    [v] = spec["versions"]
    require(v["name"] == "v1alpha1" and v["served"] and v["storage"] and "status" in v["subresources"],
            "unsupported policy CRD")
    return v["schema"]["openAPIV3Schema"]["properties"]


def profiles(before, prior, env, decision, images, crd):
    """Build the only three recognized states, retaining all unrelated fields."""
    require(set(before) == set(KINDS), "missing rollback object")
    for key, obj in before.items():
        check_id(key, obj)
    baseline = {key: obj[field(key)] for key, obj in before.items()}
    for key in (CA, CFG):
        require(baseline[key] == prior[key.split("/")[1]], "foreign prior anchors")
    for settings, public, pattern in ((baseline[CFG], baseline[CA]["publicKeyHex"], r"e10n10-[0-9a-f]{14}"),
                                      (env, decision, r"e10p8-[0-9a-f]{14}")):
        require(set(settings) == {"H0_SESSION", "ASSIGNMENT_KEY_HEX"} and re.fullmatch(pattern, settings["H0_SESSION"])
                and hex64(public) and hex64(settings["ASSIGNMENT_KEY_HEX"]), "malformed session")
    require(set(baseline[CA]) == {"publicKeyHex"} and len({decision, baseline[CA]["publicKeyHex"],
            env["ASSIGNMENT_KEY_HEX"], baseline[CFG]["ASSIGNMENT_KEY_HEX"]}) == 4, "public anchor reuse")
    for key, name, image, args in ((MGR, "manager", BASE, MANAGER_ARGS), (DS, "agent", ORIGINAL, AGENT_ARGS)):
        spec = baseline[key]
        c = container(spec)
        require(spec["template"]["metadata"]["annotations"][STAMP] == baseline[CFG]["H0_SESSION"]
                and c["name"] == name and c["image"] == image and c["imagePullPolicy"] == "Never"
                and not c.get("command") and not c.get("envFrom") and c["args"] == args
                and c["env"][0] == {"name": "AGENT_IMAGE_DIGEST", "value": ORIGINAL}, "wrong prior workload")
        if key == MGR:
            require(len(c["env"]) == 1 and spec["replicas"] == 1, "manager configuration")
        else:
            require([v["name"] for v in c["env"]] == ["AGENT_IMAGE_DIGEST", "NODE_NAME", "H0_SESSION",
                    "ASSIGNMENT_KEY_HEX", "LSM_PATH", "CGROUP_ROOT"], "agent environment")
            for v in c["env"][2:4]:
                require(v["valueFrom"]["configMapKeyRef"] == dict(name="h0-live-assignment", key=v["name"]),
                        "wrong source for verifier anchor")
            require([v["value"] for v in c["env"][4:]] == ["/host/sys/kernel/security/lsm", "/host/sys/fs/cgroup"],
                    "wrong host path")
    diagnostic = copy.deepcopy(baseline)
    diagnostic[CA] = {"publicKeyHex": decision}
    diagnostic[CFG] = env
    for key in (MGR, DS):
        diagnostic[key]["template"]["metadata"]["annotations"][STAMP] = env["H0_SESSION"]
        container(diagnostic[key])["env"][0]["value"] = images["agent"]["image"]
    container(diagnostic[DS])["image"] = images["agent"]["image"]
    manager = container(diagnostic[MGR])
    manager["image"] = STRICT
    manager["env"].append(dict(name="RG_E10_STRICT_RETIREMENT", value="true"))
    active = copy.deepcopy(diagnostic)
    for key, role, entry in ((MGR, "manager", "manager"), (DS, "agent", "agent-h0trees5")):
        desc = images[role]
        require(desc["image"].startswith(IMAGE + entry + "@sha256:") and hex64(desc["image"].split(":")[-1])
                and desc["image"] not in PREVIOUS and hex64(desc["archive_sha256"]) and hex64(desc["binary_sha256"]),
                "bad replacement image")
        c = container(active[key])
        c["image"] = desc["image"]
        c["env"][0]["value"] = images["agent"]["image"]
    container(active[MGR])["args"].append("--require-owner")
    require(crd["metadata"]["name"] == CRD.split("/")[1], "unrelated CRD")
    target, source = props(active[CRD]), props(crd["spec"])
    for part, key in (("spec", "ownerRequirements"), ("status", "attestation")):
        fields = target[part]["properties"]
        require(key not in fields, "foreign owner schema")
        fields[key] = source[part]["properties"][key]
    return {"base": baseline, "diagnostics": diagnostic, "activate": active}


def patch(key, original, live, states, target):
    check_id(key, live)
    m = live["metadata"]
    f = field(key)
    require(m["uid"] == original["metadata"]["uid"] and live[f] in [state[key] for state in states.values()],
            "foreign change or recreated object")
    if live[f] == states[target][key]:
        return []
    return [dict(op="test", path="/metadata/" + k, value=m[k]) for k in ("uid", "resourceVersion")] + [
        dict(op="test", path="/" + f, value=live[f]), dict(op="replace", path="/" + f, value=states[target][key])]


def apply(key, record, target):
    for attempt in range(3):
        ops = patch(key, record["before"][key], get(key), record["states"], target)
        if not ops:
            return
        try:
            kub("patch", key, "--type=json", "--patch-file=/dev/stdin", raw=wire(ops))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise
            time.sleep(0.5)
            continue
        require(not patch(key, record["before"][key], get(key), record["states"], target), "patch not retained")
        return


def idle():
    require(not json.loads(kub("-n", "rg-h0", "get", "pods", "-o", "json"))["items"], "active Pod")
    require(not json.loads(kub("get", "runtimesecuritypolicies,aiplacementdecisions", "-A", "-o", "json"))["items"],
            "active policy or decision")


def hardware():
    stop = time.monotonic() + 70
    while True:
        try:
            [node] = json.loads(kub("get", "nodes", "-o", "json", timeout=7))["items"]
            status = node["status"]
            if (status["nodeInfo"]["bootID"] == boot() and status["allocatable"].get("nvidia.com/gpu") == "1"
                    and any(c["type"] == "Ready" and c["status"] == "True" for c in status["conditions"])):
                break
        except (subprocess.SubprocessError, ValueError, KeyError):
            pass
        require(time.monotonic() < stop, "K3s readiness timeout")
        time.sleep(1)
    require(os.uname().release == "7.0.0-1019-azure-fde" and Path("/dev/tpmrm0").is_char_device()
            and "bpf" in Path("/sys/kernel/security/lsm").read_text().strip().split(","), "wrong host")
    require(re.search(rb"CC status:\s+ON$", run("nvidia-smi", "conf-compute", "-f"), re.M)
            and re.search(rb"Ready state:\s+ready$", run("nvidia-smi", "conf-compute", "-grs"), re.M | re.I)
            and not run("nvidia-smi", "--query-compute-apps=pid", "--format=csv,noheader").strip(), "GPU not idle/ready")
    require((HOST / "enrolled-a2.json").is_file() and (HOST / "relay.key").is_file()
            and not (HOST / "host.json").exists(), "unexpected relay state")
    for name in ("device", "guest_device.py"):
        require(sha(HOST / name) == sha(name), "changed device helper")


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def entry(path):
    return Path(path).read_text().strip()


def ctr(*args):
    return run("k3s", "ctr", "--namespace", "k8s.io", "images", *args, timeout=60)


def ensure(image, details):
    file, expected, _ = details
    require(sha(file) == expected, "unverified OCI archive")
    if image not in ctr("ls", "-q").decode().splitlines():
        ctr("import", "--digests", file)
    if image not in ctr("ls", "-q").decode().splitlines():
        # Some ctr versions retain only the annotated tag after import.
        with tarfile.open(file, "r:") as archive:
            [item] = json.load(archive.extractfile("index.json"))["manifests"]
        tag = item["annotations"]["io.containerd.image.name"]
        digest = image.split("@")[1]
        listing = [row.split() for row in ctr("list").decode().splitlines()]
        require(tag.startswith(image.split("@")[0] + ":") and item["digest"] == digest
                and [row[2] for row in listing if row[0] == tag] == [digest], "unverified OCI tag")
        ctr("tag", tag, image)
    listing = [row.split() for row in ctr("list").decode().splitlines()]
    require([row[2] for row in listing if row[0] == image] == [image.split("@")[1]], "missing immutable image")


def boot_policy():
    # The guest uses python -IB. Never search a mutable import path.
    source = Path(__file__).with_name("boot_pin.py")
    raw = source.read_bytes()
    require(not source.is_symlink() and hashlib.sha256(raw).hexdigest() ==
            "e93771538b401c14eaca414c14ee79fa28af4d5c2c4156e7039c09d352f58eb1",
            "wrong boot reconciliation code")
    module = types.ModuleType("boot_pin")
    exec(compile(raw, str(source), "exec"), module.__dict__)
    require(module.PIN == PIN, "wrong boot pin path")
    return module.Host()


def reconcile(record):
    require(boot() == record["boot"] and read("boot-pin.before.json") == record["boot_pin"],
            "foreign boot snapshot")
    baseline = record["states"]["base"]
    # Recheck the stored resource UIDs, both anchors and the expected images.
    # No workloads or outstanding device grants may coexist with a pin change.
    idle()
    for key in KINDS:
        live = get(key)
        require(live["metadata"]["uid"] == record["before"][key]["metadata"]["uid"]
                and live[field(key)] == baseline[key], "changed prior state")
    require(all(not os.path.lexists(PIN.parent / name) for name in ("permit.json", "tpm.json")),
            "unretired permit")
    ready = boot_policy().reconcile(record["boot_pin"]["observed"], baseline[CA]["publicKeyHex"].encode(), atomic)
    atomic(Path("boot-pin.ready.json"), wire(dict(boot=record["boot"], verified=ready)))


def sync_pin(record, target):
    require(read("boot-pin.before.json") == record["boot_pin"], "foreign boot evidence")
    if target == "base" and not Path("boot-pin.ready.json").exists():
        # Interrupted preparation. The original workload must still be idle.
        reconcile(record)
    ready = read("boot-pin.ready.json")
    require(ready["boot"] == record["boot"] == boot() and ready["verified"]["source"] == "n10",
            "unverified bootstrap")
    old = record["states"]["base"][CA]["publicKeyHex"].encode()
    new = record["states"]["activate"][CA]["publicKeyHex"].encode()
    boot_policy().select(old, new, old if target == "base" else new, atomic)


HOOKS = ("lsm_exec", "lsm_file_open", "lsm_connect")


def attachment_ids(programs, links):
    require(type(programs) is list and type(links) is list, "invalid LSM reads")
    found = {}
    for name in HOOKS:
        pairs = [(p["id"], link["id"]) for p in programs if p["type"] == "lsm" and p["name"] == name
                 for link in links if link.get("prog_id") == p["id"]]
        require(len(pairs) <= 1 and all(type(n) is int and n > 0 for pair in pairs for n in pair),
                "ambiguous LSM attachment")
        if pairs:
            found[name] = list(pairs[0])
    for pos in (0, 1):
        require(len({v[pos] for v in found.values()}) == len(found), "duplicate LSM identity")
    return found


def observe_links(identity, current, save):
    # N10 retirement used up to eight one-second observations. Only an
    # incomplete inventory may be reread, never a new agent or ambiguous pair.
    for index in range(8):
        record = dict(index=index, start_ns=time.monotonic_ns(), before=current())
        record["programs"] = [dict(id=p["id"], name=p["name"], type=p["type"])
                              for p in json.loads(run("bpftool", "-j", "prog", "show"))
                              if p["type"] == "lsm" or p.get("name") in HOOKS]
        record["links"] = [dict(id=l["id"], prog_id=l.get("prog_id"))
                           for l in json.loads(run("bpftool", "-j", "link", "show"))]
        record.update(after=current(), end_ns=time.monotonic_ns())
        save(record)
        require(record["before"] == record["after"] == identity, "agent changed during LSM read")
        active = attachment_ids(record["programs"], record["links"])
        if set(active) == set(HOOKS):
            return active
        if index < 7:
            time.sleep(1)
    raise RuntimeError("unconfirmed LSM hooks")


def tables():
    maps = json.loads(run("bpftool", "-j", "map", "show"))
    ids = {}
    for name in ("exec_rules", "file_rules", "net_rules", "cgroup_configs"):
        [ident] = [m["id"] for m in maps if m.get("name") == name]
        require(type(ident) is int and ident > 0 and
                json.loads(run("bpftool", "-j", "map", "dump", "id", str(ident))) == [], "residual table")
        ids[name] = ident
    return ids


INCIDENT = Path("controller-failure.json")
PRIVATE = Path("controller-failure-private")
STAGES = ("prepare", "diagnostics", "activate", "verify", "restore")
OBSERVATIONS = ("current", "previous", "pods", "cri")
CAUSES = ("unknown", "prior-exit", "restarted", "process-missing", "process-changed", "api-timeout",
          "command-failed", "agent-load-failure", "enforce-not-confirmed", "foreign-image", "unknown-flag",
          "invalid-configuration", "panic", "oom", "previous-container", "termination", "timeout",
          "controller-inactive", "agent-mode", "unverified-identity", "timer-unconfirmed", "other")
STATES = ("unknown", "waiting", "terminated", "running", "missing", "ambiguous")
REASONS = ("unknown", "Error", "OOMKilled", "CrashLoopBackOff", "ContainerCannotRun", "Completed",
           "ContainerCreating", "CreateContainerConfigError", "RunContainerError", "ImagePullBackOff",
           "StartError", "ErrImagePull", "ContainerStatusUnknown", "Failed", "PodInitializing")


def number(x):
    return x if type(x) is int and 0 <= x < (1 << 31) else None


def cause(exc):
    if isinstance(exc, FileNotFoundError) and re.fullmatch(r"/proc/\d+/(?:cgroup|exe|stat|mountinfo)", str(exc.filename)):
        return "process-missing"
    if isinstance(exc, subprocess.CalledProcessError):
        return "command-failed"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "api-timeout"
    return {"controller restarted": "restarted", "previous termination": "prior-exit",
            "wrong CRI process": "process-changed", "container changed": "process-changed",
            "process changed": "process-changed", "LSM initialization failed": "agent-load-failure",
            "live executable mismatch": "foreign-image", "agent mode or cgroup view": "agent-mode",
            "timer unconfirmed": "timer-unconfirmed"}.get(str(exc), "other")


def log_hint(raw):
    for needle, hint in ((b"flag provided but not defined", "unknown-flag"), (b"unknown flag", "unknown-flag"),
                         (b"panic:", "panic"), (b"failed to load", "agent-load-failure"),
                         (b"invalid configuration", "invalid-configuration"), (b"out of memory", "oom")):
        if needle in raw.lower():
            return hint
    return "unknown"


def empty_component():
    return dict(state="unknown", ready=False, restart_count=None, exit_code=None, previous_exit_code=None,
                reason="unknown", hint="unknown", files={})


def component_snapshot(key, folder, end):
    """No body, name, PID or free-form reason is exported. Keep full files on the guest."""
    role = key.split("/")[1].removeprefix("h0-")
    row = empty_component()

    def save(kind, operation):
        if time.monotonic() >= end:
            return None
        name = folder / (role + "-" + kind)
        try:
            body = operation()
            atomic(name, body)
            row["files"][kind] = hashlib.sha256(body).hexdigest()
            return body
        except Exception as exc:
            if isinstance(exc, subprocess.CalledProcessError):
                atomic(name.with_suffix(".err"), exc.stderr or b"")
            return None

    pods = save("pods", lambda: kub("get", "pods", "-l", "app.kubernetes.io/name=h0-" + role,
                                    "-o", "json", timeout=5))
    if pods is None:
        return row
    live = [obj for obj in json.loads(pods)["items"] if not obj["metadata"].get("deletionTimestamp")]
    if len(live) != 1:
        row["state"] = "ambiguous" if live else "missing"
        return row
    pod = live[0]
    name = pod["metadata"]["name"]
    require(re.fullmatch(r"h0-" + role + "-[a-z0-9-]+", name), "unexpected Pod label")
    st = [item for item in pod.get("status", {}).get("containerStatuses", []) if item.get("name") == role]
    cid = None
    if len(st) == 1:
        status = st[0]
        state = status.get("state", {})
        prev = status.get("lastState", {}).get("terminated", {})
        row["state"] = next((k for k in ("running", "waiting", "terminated") if k in state), "unknown")
        info = state.get(row["state"], {})
        why = info.get("reason", prev.get("reason"))
        row.update(ready=status.get("ready") is True, restart_count=number(status.get("restartCount")),
                   exit_code=number(info.get("exitCode")), previous_exit_code=number(prev.get("exitCode")),
                   reason=why if why in REASONS else "unknown")
        cid = status.get("containerID", "").removeprefix("containerd://")
    for kind in ("current", "previous"):
        args = ("--previous",) if kind == "previous" else ()
        raw = save(kind, lambda: kub("logs", "pod/" + name, "-c", role, "--timestamps=true", "--tail=-1",
                                     *args, timeout=5))
        if raw is not None and row["hint"] == "unknown":
            row["hint"] = log_hint(raw)
    if cid and hex64(cid):
        raw = save("cri", lambda: run("k3s", "crictl", "inspect", cid, timeout=4))
        if raw:
            details = json.loads(raw)["status"]
            if details.get("id") == cid and details.get("state") == "CONTAINER_EXITED":
                row["state"] = "terminated"
                row["exit_code"] = number(details.get("exitCode"))
                why = details.get("reason")
                if why in REASONS:
                    row["reason"] = why
    return row


def validated(summary):
    require(set(summary) == {"schema", "stage", "cause", "code", "monotonic_ns", "agent", "manager"}
            and summary["schema"] == "rg-p4-controller-failure-v1" and summary["stage"] in STAGES
            and summary["cause"] in CAUSES and (summary["code"] is None or number(summary["code"]) is not None)
            and type(summary["monotonic_ns"]) is int and 0 < summary["monotonic_ns"] < 2**64, "invalid diagnostic")
    for role in ("agent", "manager"):
        row = summary[role]
        require(set(row) == set(empty_component()) and row["state"] in STATES and row["reason"] in REASONS
                and row["hint"] in CAUSES and type(row["ready"]) is bool and type(row["files"]) is dict,
                "invalid controller diagnostic")
        for field in ("exit_code", "previous_exit_code", "restart_count"):
            require(row[field] is None or number(row[field]) is not None, "invalid controller number")
        require(all(name in OBSERVATIONS and hex64(val) for name, val in row["files"].items()),
                "invalid diagnostic references")
    return summary


def snapshot_failure(command, exc):
    """Preserve the first failure before rollback. Never let a diagnostic prevent retirement."""
    if INCIDENT.exists():
        return
    try:
        PRIVATE.mkdir(mode=0o700)
        atomic(PRIVATE / "traceback", traceback.format_exc().encode())
        summary = dict(schema="rg-p4-controller-failure-v1", stage=command, cause=cause(exc),
                       code=number(getattr(exc, "returncode", None)), monotonic_ns=time.monotonic_ns())
        for role, key in (("agent", DS), ("manager", MGR)):
            try:
                summary[role] = component_snapshot(key, PRIVATE, time.monotonic() + 16)
            except Exception:
                summary[role] = empty_component()
                atomic(PRIVATE / (role + "-capture.err"), traceback.format_exc().encode())
        atomic(INCIDENT, wire(validated(summary)))
    except Exception:
        # Keep the primary failure and the independent timer. Never print an exception body here.
        print("controller diagnostic incomplete", file=sys.stderr)


def summary_only():
    if not os.path.lexists(INCIDENT):
        return {}
    m = INCIDENT.lstat()
    require(stat.S_ISREG(m.st_mode) and m.st_uid == os.geteuid() and m.st_nlink == 1
            and stat.S_IMODE(m.st_mode) == 0o600 and 0 < m.st_size < 16384, "wrong diagnostic file")
    return validated(read(INCIDENT))


def process_identity(cid):
    cri = json.loads(run("k3s", "crictl", "inspect", cid))
    pid = int(cri["info"]["pid"])
    proc = Path("/proc") / str(pid)
    require(pid > 1 and cri["status"]["id"] == cid and cri["status"]["state"] == "CONTAINER_RUNNING"
            and cid in entry(proc / "cgroup"), "wrong CRI process")
    begin = int(entry(proc / "stat").rsplit(") ", 1)[1].split()[19])
    require(begin > 0, "wrong CRI process")
    return proc, begin


def timer_state(unit):
    try:
        output = run("systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState")
    except subprocess.CalledProcessError as exc:
        if exc.returncode not in (4, 5) or not exc.stdout:
            raise
        output = exc.stdout
    fields = dict(line.split("=", 1) for line in output.decode().splitlines() if "=" in line)
    return fields.get("LoadState"), fields.get("ActiveState")


def stop_verified_timer(record):
    """Called only after re-verifying the exact restoration target and recording it."""
    name = record["unit"] + ".timer"
    require(record["unit"] == "rg-" + Path.cwd().name + "-restore-controllers", "foreign timer")
    inactive = {("loaded", "inactive"), ("not-found", "inactive")}
    state = timer_state(name)
    if state in inactive:
        return
    require(state == ("loaded", "active"), "timer unconfirmed")
    try:
        run("systemctl", "stop", name)
    except subprocess.CalledProcessError as exc:
        if exc.returncode != 5:
            raise
    require(timer_state(name) in inactive, "timer unconfirmed")


P7 = ROOT / "e10p7-c55309591879e6"
# P7 restored both original binaries, then released the VM before the
# independent closing pass. Require the exact guest-side restoration
# receipt, diagnostic record and bootstrap files, then recheck the
# controller processes and resource identities on the new boot.
P7_BOOT_SHA = "211ffdaccd50e02d30916fc99cd1a71467ce6ac1133d45ad576aa196e302c0a6"
P7_FILES = {
    "rollout.py": "4f4b18531e1afb3aaac13bb05176fb381844dbb478361dd3250cf0976a3d9e69",
    "boot_pin.py": "e93771538b401c14eaca414c14ee79fa28af4d5c2c4156e7039c09d352f58eb1",
    "prior-config.json": "b377c32f4fcf39460df0d60476dd0296c8af46b0750aa16ef3fc5d93b8f10833",
    "boot-pin.before.json": "3127260b36966bed5092a0cc5d4d7e2922a331cbfd8b012e0ea3a7d0e5aa3d8e",
    "boot-pin.ready.json": "d227607e5c6c4d9e091aa7df8f6ff7a548803c78d5ff0aeec7294053bf8d0f6c",
    "p6-checked.json": "13d8d418911dc478c5e0622873ed6a80d57deb0bf2dcfa410c062ee96e664a67",
    "controller-failure.json": "37893e02aff88b3abb84a30aa427f6064570054e26b5072d20f204dd0b1213c1",
    "restored-controllers.json": "22bab228f67b03650b040e81a0b594ad868a6176dd65b203e07304ed02e6bddd",
}


def p7_file(name):
    m = P7.lstat()
    require(stat.S_ISDIR(m.st_mode) and m.st_uid == os.geteuid()
            and stat.S_IMODE(m.st_mode) == 0o700, "untrusted P7 directory")
    path = P7 / name
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.geteuid()
            and stat.S_IMODE(meta.st_mode) == 0o600 and 0 < meta.st_size <= 4194304, "untrusted P7 file")
    raw = path.read_bytes()
    if name in P7_FILES:
        require(hashlib.sha256(raw).hexdigest() == P7_FILES[name], "foreign P7 file")
    return raw


def previous_location():
    """Return only line numbers from the bounded diagnostic of the pinned P7 rollout."""
    unavailable = dict(available=False, lines=[])
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        # Keep each parent open through the next lookup. No shell, traversal or direct log export.
        parent = os.open(P7, flags | os.O_DIRECTORY)
        try:
            meta = os.fstat(parent)
            if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
                return unavailable
            folder = os.open("controller-failure-private", flags | os.O_DIRECTORY, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            meta = os.fstat(folder)
            if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
                return unavailable
            fd = os.open("traceback", flags | os.O_NONBLOCK, dir_fd=folder)
        finally:
            os.close(folder)
        try:
            meta = os.fstat(fd)
            if not (stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_nlink == 1
                    and stat.S_IMODE(meta.st_mode) == 0o600 and 0 < meta.st_size <= 65536):
                return unavailable
            raw = os.read(fd, 65537)
            if len(raw) != meta.st_size or os.fstat(fd).st_ctime_ns != meta.st_ctime_ns:
                return unavailable
        finally:
            os.close(fd)
    except OSError:
        return unavailable
    source = re.escape(os.fsencode(P7 / "rollout.py"))
    frame = re.compile(rb'  File "(?:' + source + rb'|(?:\./)?rollout\.py)", line ([1-9][0-9]{0,2}), in \w+')
    lines = []
    for line in raw.splitlines():
        match = frame.fullmatch(line)
        if match and int(match[1]) <= 977:
            lines.append(int(match[1]))
            if len(lines) > 24:
                return unavailable
    return dict(available=bool(lines), lines=lines)


def validate_prior(before, states):
    """Read the actual P7 restoration marker and compare it with live N10 objects."""
    require(hashlib.sha256(boot().encode()).hexdigest() != P7_BOOT_SHA, "no new boot")
    for name in P7_FILES:
        if name != "restored-controllers.json":
            p7_file(name)
    atomic(Path("p7-location.json"), wire(previous_location()))
    receipt = p7_file("restored-controllers.json")
    old = json.loads(receipt)
    atomic(Path("p7-receipt.private.json"), receipt)
    snapshot = json.loads(p7_file("rollout.json"))
    require(old["boot"] == snapshot["boot"] and hashlib.sha256(old["boot"].encode()).hexdigest() == P7_BOOT_SHA
            and snapshot["unit"] == "rg-" + P7.name + "-restore-controllers"
            and snapshot["states"]["base"] == states["base"]
            and snapshot["states"]["activate"][CFG]["H0_SESSION"] == P7.name
            and old["session"] == states["base"][CFG]["H0_SESSION"] == "e10n10-8c534da8d7137f",
            "unconfirmed P7 baseline")
    for key in KINDS:
        require(snapshot["before"][key]["metadata"]["uid"] == before[key]["metadata"]["uid"]
                and snapshot["before"][key][field(key)] == before[key][field(key)], "replaced P7 resource")
    for key, role, image in ((MGR, "manager", BASE), (DS, "agent", ORIGINAL)):
        row = old[role]
        require(row["image"] == image and row["binary_sha256"] == PREVIOUS[image][2] and
                row["pod"] and re.fullmatch("containerd://[a-f0-9]{64}", row["container"]), "wrong P7 executable")
    require(set(old["maps"]) == {"exec_rules", "file_rules", "net_rules", "cgroup_configs"}
            and all(type(v) is int and v > 0 for v in old["maps"].values())
            and set(old["hooks"]) == set(HOOKS)
            and all(len(v) == 2 and all(type(x) is int and x > 0 for x in v) for v in old["hooks"].values()),
            "incomplete P7 receipt")
    return old, hashlib.sha256(receipt).hexdigest()


def verify_bootstrap(before, states):
    old, digest = validate_prior(before, states)
    record = dict(boot=boot(), before=before, images=PREVIOUS)
    identity = {}
    for key, role in ((MGR, "manager"), (DS, "agent")):
        identity[role] = process(key, record, states["base"], previous=old[role])
    idle()
    for key in KINDS:
        current = get(key)
        require(current["metadata"]["uid"] == before[key]["metadata"]["uid"]
                and current[field(key)] == states["base"][key], "prior resource drift")
    require(record["boot"] == boot(), "boot changed")
    atomic(Path("p7-checked.private.json"), wire(dict(boot=record["boot"], controller=identity)))
    atomic(Path("p7-checked.json"), wire(dict(verified=True, receipt_sha256=digest)))


def cri_reboot(st, uid, previous):
    # P7 checked for zero restarts before recording restoration. Some kubelets
    # preserve the count across reboot but omit the old terminated state.
    # Require the CRI's own attempt ordinal, exact Pod/container identity,
    # and a fresh start in this boot. Never infer it from an absent PID.
    cid = st["containerID"].removeprefix("containerd://")
    require(hex64(cid) and st["containerID"] == "containerd://" + cid and
            st["name"] in ("manager", "agent"), "unidentified bootstrap controller")
    cri = json.loads(run("k3s", "crictl", "inspect", cid))["status"]
    labels = cri["labels"]
    meta = cri["metadata"]
    require(cri["id"] == cid and cri["state"] == "CONTAINER_RUNNING"
            and labels["io.kubernetes.pod.uid"] == uid == previous["pod"]
            and labels["io.kubernetes.pod.namespace"] == SYSTEM
            and labels["io.kubernetes.container.name"] == meta["name"] == st["name"]
            and type(meta["attempt"]) is int and meta["attempt"] == 1, "unconfirmed bootstrap restart")
    [btime] = [int(x[6:]) for x in Path("/proc/stat").read_text().splitlines() if x.startswith("btime ")]
    started = str(cri["startedAt"])
    if re.fullmatch(r"[1-9][0-9]{18}", started):
        ns = int(started)
    else:
        match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", started)
        require(match, "non-UTC CRI start")
        seconds = calendar.timegm(time.strptime(match[1], "%Y-%m-%dT%H:%M:%S"))
        ns = seconds * 10**9 + int((match[2] or "").ljust(9, "0"))
    require(0 < btime * 10**9 <= ns <= time.time_ns(), "CRI process from another boot")
    proof = dict(boot=boot(), boot_time_s=btime, started_ns=ns, uid=uid, attempt=meta["attempt"],
                 original_container=previous["container"], container=st["containerID"])
    file = Path("p7-restart-" + st["name"] + ".private.json")
    if file.exists():
        require(read(file) == proof, "bootstrap identity changed")
    else:
        atomic(file, wire(proof))


def check_status(st, uid, previous):
    count = st["restartCount"]
    last = st.get("lastState", {}).get("terminated")
    if previous is not None and type(count) is int and count == 1:
        require(hashlib.sha256(boot().encode()).hexdigest() != P7_BOOT_SHA and uid == previous["pod"] and previous["container"] != st.get("containerID"),
                "controller restarted")
        known = (last or {}).get("containerID")
        if known:
            require(known == previous["container"], "controller restarted")
        else:
            require("running" in st["state"], "no active bootstrap process")
            cri_reboot(st, uid, previous)
    else:
        require(type(count) is int and count == 0, "controller restarted")
        require(last is None, "previous termination")
    require("terminated" not in st["state"], "previous termination")


def process(key, record, state, previous=None):
    name = key.split("/")[1]
    deadline = time.monotonic() + 42
    selected = None
    while True:
        require(time.monotonic() < deadline, "timed out waiting for " + name)
        pods = json.loads(kub("get", "pods", "-l", "app.kubernetes.io/name=" + name, "-o", "json"))["items"]
        live = [p for p in pods if not p["metadata"].get("deletionTimestamp")]
        if not live:
            require(selected is None, "lost running Pod")
            time.sleep(.5)
            continue
        [pod] = live
        meta = pod["metadata"]
        [owner] = [v for v in meta["ownerReferences"] if v.get("controller")]
        if key == MGR:
            require(owner["kind"] == "ReplicaSet", "unexpected manager owner")
            rs = json.loads(kub("get", "replicaset/" + owner["name"], "-o", "json"))
            require(rs["metadata"]["uid"] == owner["uid"], "replaced ReplicaSet")
            [owner] = [v for v in rs["metadata"]["ownerReferences"] if v.get("controller")]
        require(owner["kind"] == KINDS[key] and owner["name"] == name
                and owner["uid"] == record["before"][key]["metadata"]["uid"], "foreign owner")
        [c] = pod["spec"]["containers"]
        expected = container(state[key])
        require(all(c.get(k) == expected.get(k) for k in ("name", "image", "env", "args", "command", "envFrom"))
                and meta["annotations"][STAMP] == state[CFG]["H0_SESSION"], "wrong realized container")
        status = pod["status"].get("containerStatuses", [])
        if status:
            [st] = status
            if (previous is not None and selected is None and meta["uid"] == previous["pod"]
                    and st.get("containerID") == previous["container"] and hashlib.sha256(boot().encode()).hexdigest() != P7_BOOT_SHA):
                # K3s can expose the previous boot's persisted status until
                # kubelet has published its first fresh state. Do not bind it.
                time.sleep(.5)
                continue
            if (previous is not None and selected is None and meta["uid"] == previous["pod"]
                    and st.get("restartCount") == 1 and not st.get("containerID")
                    and st.get("state", {}).get("waiting", {}).get("reason") == "ContainerCreating"
                    and hashlib.sha256(boot().encode()).hexdigest() != P7_BOOT_SHA):
                time.sleep(.5)
                continue
            check_status(st, meta["uid"], previous)
        if not status or not status[0]["ready"]:
            require(selected is None, "readiness lost")
            time.sleep(.5)
            continue
        [st] = status
        require(st["name"] == c["name"] and "running" in st["state"],
                "unexpected container status")
        cid = st["containerID"].removeprefix("containerd://")
        require(hex64(cid) and st["containerID"] == "containerd://" + cid and selected in (None, (meta["uid"], cid)),
                "container changed")
        selected = (meta["uid"], cid)
        proc, birth = process_identity(cid)
        if key == DS:
            log = kub("logs", "pod/" + meta["name"], "--tail=-1")
            modes = [line for line in log.splitlines() if b"determined enforcement mode" in line]
            require(b"failed to load" not in log.lower(), "LSM initialization failed")
            if not modes:
                time.sleep(.5)
                continue
            require(all(re.findall(rb"(?:^|\s)mode=([^\s]+)", line) == [b"enforce"] for line in modes)
                    and any(" / /host/sys/fs/cgroup " in line and " - cgroup2 " in line
                            for line in entry(proc / "mountinfo").splitlines()), "agent mode or cgroup view")
        digest = sha(proc / "exe")
        require(digest == record["images"][c["image"]][2], "live executable mismatch")
        require(process_identity(cid) == (proc, birth) and boot() == record["boot"], "process changed")
        refreshed = json.loads(kub("get", "pod/" + meta["name"], "-o", "json"))
        [observed] = refreshed["status"]["containerStatuses"]
        check_status(observed, refreshed["metadata"]["uid"], previous)
        require(not refreshed["metadata"].get("deletionTimestamp") and
                refreshed["metadata"]["uid"] == meta["uid"] and observed["containerID"] == st["containerID"]
                and observed["ready"] and "running" in observed["state"]
                and observed["restartCount"] == st["restartCount"], "process changed")
        return dict(pod=meta["uid"], container=st["containerID"], binary_sha256=digest, image=c["image"])


def verify(record, target):
    state = record["states"][target]
    idle()
    require(boot_policy().read(PIN)[0] == state[CA]["publicKeyHex"].encode(), "public key mismatch")
    for key in KINDS:
        require(not patch(key, record["before"][key], get(key), record["states"], target), "configuration drift")
    manager, agent = process(MGR, record, state), process(DS, record, state)

    def current():
        [p] = [p for p in json.loads(kub("get", "pods", "-l", "app.kubernetes.io/name=h0-agent",
                                         "-o", "json"))["items"] if not p["metadata"].get("deletionTimestamp")]
        [st] = p["status"]["containerStatuses"]
        [c] = p["spec"]["containers"]
        require(st["ready"] and not st["restartCount"] and boot() == record["boot"], "agent not stable")
        return [p["metadata"]["uid"], st["containerID"], c["image"]]

    def log(sample):
        with open("controller-links.jsonl", "ab") as f:
            f.write(wire(sample) + b"\n")
            f.flush()
            os.fsync(f.fileno())

    expected = [agent["pod"], agent["container"], agent["image"]]
    result = dict(boot=boot(), session=state[CFG]["H0_SESSION"], manager=manager, agent=agent,
                  hooks=observe_links(expected, current, log), maps=tables())
    require(result["boot"] == record["boot"] and current() == expected, "boot or agent changed")
    return result


def arm(record):
    name = record["unit"]
    run("systemd-run", "--quiet", "--unit=" + name, "--on-calendar=@" + str(record["stop"]),
        "--timer-property=AccuracySec=1s", "--working-directory=" + str(Path.cwd()),
        "--property=Restart=on-failure", "--property=RestartSec=8s",
        "--property=StartLimitIntervalSec=360s", "--property=StartLimitBurst=8",
        "/usr/bin/python3", "-IB", str(Path.cwd() / "rollout.py"), "restore")
    run("systemctl", "is-active", "--quiet", name + ".timer")


def check_deadline(stop, now):
    # The proposed P8 lease is capped at 75 minutes and USD 8.73.
    # Schedule no later than the lease cutoff less the exit reserve and
    # guest controller rollback lead. The owner enforces the actual start.
    require(type(stop) is int and now + 180 < stop <= min(now + 4500, 1797683400) - 900 - 345,
            "invalid restoration deadline")


def prepare():
    require(not Path("rollout.json").exists(), "already prepared")
    report = Path("boot-pin.observed.json")
    require(not os.path.lexists(report), "boot observations already exist")
    atomic(report, wire(dict(schema="rg-pin-observation-v1", boot=boot(), session=Path.cwd().name,
                             files=boot_policy().observe())))
    hardware()
    idle()
    env = read("env.json")
    require(env["H0_SESSION"] == Path.cwd().name, "session path mismatch")
    evidence = json.loads(kub("get", "crd/runtimeplacementevidences.aiops.imperium.io", "-o", "json"))
    fields = props(evidence["spec"])["status"]["properties"]
    require(fields["trustBinding"]["type"] == "string" and fields["lossUnknown"]["type"] == "boolean",
            "required N10 report schema absent")
    before = {key: get(key) for key in KINDS}
    images = read("images.json")
    states = profiles(before, read("prior-config.json"), env, entry("decision.pub"), images, read("owner-crd.json"))
    verify_bootstrap(before, states)
    require(not any(os.path.lexists(path) for path in ("boot-pin.before.json", "boot-pin.ready.json")),
            "boot evidence already exists")
    before_pin = dict(boot=boot(), session=env["H0_SESSION"],
                      observed=boot_policy().inspect(states["base"][CA]["publicKeyHex"].encode()))
    atomic(Path("boot-pin.before.json"), wire(before_pin))
    require(all(not os.path.lexists(PIN.parent / file) for file in ("permit.json", "tpm.json")), "unretired permit")
    stop = int(entry("operator-stop"))
    check_deadline(stop, time.time())
    record = dict(boot=before_pin["boot"], boot_pin=before_pin, before=before, states=states, images=dict(PREVIOUS), stop=stop,
                  unit="rg-" + env["H0_SESSION"] + "-restore-controllers", previous_pin=PIN.exists())
    for name in ("agent", "manager"):
        item = images[name]
        record["images"][item["image"]] = [name + ".oci.tar", item["archive_sha256"], item["binary_sha256"]]
    # Do not touch the live schema during preflight. Ask K3s admission to
    # validate the generated CEL additions before changing the deployment.
    ops = patch(CRD, before[CRD], get(CRD), states, "activate")
    kub("patch", CRD, "--type=json", "--patch-file=/dev/stdin", "--dry-run=server", raw=wire(ops))
    atomic(Path("rollout.json"), wire(record))
    arm(record)
    reconcile(record)
    for image, args in record["images"].items():
        ensure(image, args)
    atomic(Path("prepared.json"), wire(dict(boot=record["boot"], stop=stop)))
    return dict(prepared=True, boot=record["boot"], stop=stop)


def change(record, target):
    require(target in ("diagnostics", "activate", "base"), "unknown transition")
    idle()
    if target == "base" and Path("restored-controllers.json").exists():
        observed = verify(record, "base")
        require(observed == read("restored-controllers.json"), "drift after verified rollback")
        if time.time() < record["stop"] - 2:
            stop_verified_timer(record)
        return observed
    if target != "base":
        require(not Path("restored-controllers.json").exists() and Path("prepared.json").exists(),
                "not ready to launch")
        require(time.time() + 130 < record["stop"], "too late to roll out")
        run("systemctl", "is-active", "--quiet", record["unit"] + ".timer")
        require(not Path(target + ".json").exists(), "stage already entered")
        require(all(not os.path.lexists(PIN.parent / file) for file in ("permit.json", "tpm.json")), "live permit or TPM pin")
        if target == "activate":
            require(verify(record, "diagnostics") == read("diagnostics.json"), "diagnostic identity drift")
        else:
            require(not Path("activate.json").exists(), "downgrade denied")
    else:
        for image in (BASE, ORIGINAL):
            ensure(image, record["images"][image])
    for key in KINDS:
        patch(key, record["before"][key], get(key), record["states"], target)
    sync_pin(record, target)
    # Update public anchors first, then the supervisor, then the agent. The
    # schema must outlive the retiring P1 binaries on rollback.
    for key in ((CA, CFG, MGR, DS) if target == "base" else (CRD, CA, CFG, MGR, DS)):
        apply(key, record, target)
    for key in (MGR, DS):
        kub("rollout", "status", key, "--timeout=80s", timeout=88)
    if target == "base":
        apply(CRD, record, target)
    observed = verify(record, target)
    if target == "activate":
        prior = read("diagnostics.json")
        require(all(observed[k] == prior[k] for k in ("boot", "agent", "maps", "hooks", "session")),
                "agent changed between diagnostics and owner profile")
    marker = "restored-controllers" if target == "base" else target
    atomic(Path(marker + ".json"), wire(observed))
    if target == "base" and time.time() < record["stop"] - 2:
        stop_verified_timer(record)
    return observed


def execute(command):
    if command == "summary":
        return summary_only()
    if command == "prepare":
        try:
            return prepare()
        except Exception as exc:
            snapshot_failure("prepare", exc)
            raise
    record = read("rollout.json")
    require(record["boot"] == boot() and record["states"]["activate"][CFG]["H0_SESSION"] == Path.cwd().name,
            "stale reservation or reboot")
    if command == "restore":
        try:
            return change(record, "base")
        except Exception as exc:
            snapshot_failure("restore", exc)
            raise
    require(not INCIDENT.exists() and not PRIVATE.exists(), "failed reservation")
    require(not Path("restored-controllers.json").exists(), "reservation is closed")
    require(command != "diagnostics" or not Path("activate.json").exists(), "downgrade denied")
    try:
        if command == "verify":
            obs = verify(record, "activate")
            require(obs == read("activate.json"), "post-run identity drift")
            atomic(Path("verified.json"), wire(obs))
            return obs
        marker = Path(command + ".json")
        if marker.exists():
            observed = verify(record, command)
            require(observed == read(marker), "controller identity changed")
            return observed
        return change(record, command)
    except Exception as exc:
        snapshot_failure(command, exc)
        change(record, "base")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "diagnostics", "activate", "verify", "restore", "summary"])
    args = parser.parse_args()
    os.umask(0o077)
    cwd = Path.cwd()
    require(os.geteuid() == 0 and cwd.parent == ROOT and re.fullmatch("e10p8-[a-f0-9]{14}", cwd.name)
            and cwd.stat().st_uid == 0 and stat.S_IMODE(cwd.stat().st_mode) == 0o700
            and Path(__file__).resolve() == cwd / "rollout.py", "wrong guest context")
    with open(".controllers.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            print(json.dumps(execute(args.command), sort_keys=True))
        except Exception as exc:
            # Raw command lines, messages, credentials and logs stay on the guest.
            print("controller check failed: " + cause(exc), file=sys.stderr)
            raise SystemExit(75) from None


if __name__ == "__main__":
    main()
