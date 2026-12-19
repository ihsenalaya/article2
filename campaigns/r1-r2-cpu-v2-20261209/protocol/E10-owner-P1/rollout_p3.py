"""Private guest utility for one E10 owner session, executed as root on K3s.

prepare pins the N10 configuration and an optional archived A3 tmpfiles
origin. Reconciliation follows the rollback timer and precedes diagnostics.
diagnostics uses the P1 agent with the N10 strict manager. activate changes
only the two policy schema properties, manager image and launch flags.
verify requires an idle namespace and empty RuntimeGuard tables. restore is
idempotent, including interrupted per-object updates. No Azure operations.
"""
import argparse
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
                                      (env, decision, r"e10p3-[0-9a-f]{14}")):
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


def process(key, record, state):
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
        if not status or not status[0]["ready"]:
            require(selected is None, "readiness lost")
            time.sleep(.5)
            continue
        [st] = status
        require(st["name"] == c["name"] and st["restartCount"] == 0 and "running" in st["state"],
                "unexpected container status")
        cid = st["containerID"].removeprefix("containerd://")
        require(hex64(cid) and st["containerID"] == "containerd://" + cid and selected in (None, cid),
                "container changed")
        selected = cid
        cri = json.loads(run("k3s", "crictl", "inspect", cid))
        pid = int(cri["info"]["pid"])
        proc = Path("/proc") / str(pid)
        require(pid > 1 and cri["status"]["id"] == cid and cid in entry(proc / "cgroup"), "wrong CRI process")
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
    require(not any(os.path.lexists(path) for path in ("boot-pin.before.json", "boot-pin.ready.json")),
            "boot evidence already exists")
    before_pin = dict(boot=boot(), session=env["H0_SESSION"],
                      observed=boot_policy().inspect(states["base"][CA]["publicKeyHex"].encode()))
    atomic(Path("boot-pin.before.json"), wire(before_pin))
    require(all(not os.path.lexists(PIN.parent / file) for file in ("permit.json", "tpm.json")), "unretired permit")
    stop = int(entry("operator-stop"))
    require(time.time() + 180 < stop < time.time() + 8100 and stop <= 1797670920 - 900 - 345, "invalid restoration deadline")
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
        run("systemctl", "stop", record["unit"] + ".timer")
    return observed


def execute(command):
    if command == "prepare":
        return prepare()
    record = read("rollout.json")
    require(record["boot"] == boot() and record["states"]["activate"][CFG]["H0_SESSION"] == Path.cwd().name,
            "stale reservation or reboot")
    if command == "verify":
        obs = verify(record, "activate")
        require(obs == read("activate.json"), "post-run identity drift")
        atomic(Path("verified.json"), wire(obs))
        return obs
    if command == "restore":
        return change(record, "base")
    require(not Path("restored-controllers.json").exists(), "reservation is closed")
    require(command != "diagnostics" or not Path("activate.json").exists(), "downgrade denied")
    marker = Path(command + ".json")
    if marker.exists():
        observed = verify(record, command)
        require(observed == read(marker), "controller identity changed")
        return observed
    try:
        return change(record, command)
    except Exception:
        change(record, "base")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "diagnostics", "activate", "verify", "restore"])
    args = parser.parse_args()
    os.umask(0o077)
    cwd = Path.cwd()
    require(os.geteuid() == 0 and cwd.parent == ROOT and re.fullmatch("e10p3-[a-f0-9]{14}", cwd.name)
            and cwd.stat().st_uid == 0 and stat.S_IMODE(cwd.stat().st_mode) == 0o700
            and Path(__file__).resolve() == cwd / "rollout.py", "wrong guest context")
    with open(".controllers.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        print(json.dumps(execute(args.command), sort_keys=True))


if __name__ == "__main__":
    main()
