"""Enroll the existing E9 workers under an exclusive reservation and restore them.

Public outputs contain hashes, public key references, boot IDs and workload
controller identities. Original templates stay inside the private reservation.
"""
import copy
import hashlib
import json
import re
import secrets
import time
from pathlib import Path

from transport import ssh, kub, send, LAB, BUILD, HERE

A, B = "runtimeguard-worker-a", "runtimeguard-worker-b"
DS = "runtime-guard-agent-system"
OP = "runtime-guard-operator-system"
MANAGER = "deployment/runtime-guard-operator-controller-manager"
IDENTITY = "/var/lib/runtimeguard/t-node-v1"
RC = "rgstartup"
ROOT = "/opt/rg-s"
SOCK = "/run/rg-s"
HOOK = LAB / "s-r2-offline-20261216/all/bin/revision-hook"
HOOK_SHA = "0ab4cdc983c75cb603142672616d29b97fc3283d6a1d62e5d9798688e25b85aa"
BASE = json.loads((HERE / "images.json").read_bytes())
PINS = json.loads((HERE / "pins.json").read_bytes())
OCI = json.loads((HERE / "oci.json").read_bytes())["revision"]
AGENT = "localhost/runtimeguard-r-agent@" + OCI["digest"]
FLAGS = ["--poll-interval=1s", "--evidence-interval=30s", "--watch-revocation=true",
         "--worker-trust-validation=true", "--node-key-dir=/rg-identity"]
CORE = {"lsm_exec", "lsm_file_open", "lsm_connect"}
EXTENDED = CORE | {"lsm_file_perm", "lsm_sock_send", "lsm_sock_recv"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def save(path, data):
    tmp = path.with_suffix(".writing")
    tmp.write_bytes(encode(data) + b"\n")
    tmp.replace(path)


def log(path, **data):
    with path.open("ab") as stream:
        stream.write(encode(dict(utc_ns=time.time_ns(), **data)) + b"\n")


def wait(check, why, seconds=100):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(2)
    raise TimeoutError(why)


def scope(workers):
    require(tuple(workers) in ((A,), (A, B)), "unexpected worker list")


def node(host, n=None):
    raw = json.loads(kub("get node " + host + " -ojson"))
    status = raw["status"]
    if not any(x["type"] == "Ready" and x["status"] == "True" for x in status["conditions"]):
        return None
    pods = int(status["allocatable"]["pods"])
    if n is not None and (pods != n or int(status["capacity"]["pods"]) != n):
        return None
    return dict(uid=raw["metadata"]["uid"], pods=pods,
                cpu=int(status["capacity"]["cpu"]), podCIDR=raw["spec"].get("podCIDR"),
                kubelet=status["nodeInfo"]["kubeletVersion"],
                kernel=status["nodeInfo"]["kernelVersion"],
                runtime=status["nodeInfo"]["containerRuntimeVersion"],
                boot=status["nodeInfo"]["bootID"])


def idle(workers):
    require(not kub("get runtimesecuritypolicies -A -o name").strip(), "policies active")
    ns = json.loads(kub("get ns -o json"))["items"]
    require(not any(x["metadata"]["name"].startswith("run-rgs-") for x in ns), "lab namespace present")
    pods = json.loads(kub("get pods -A -ojson"))["items"]
    for pod in pods:
        if pod["spec"].get("nodeName") in workers:
            require(pod["metadata"]["namespace"] in (DS, "kube-system", "calico-system", "tigera-operator"),
                    "other workload on measured worker")


def get_resource(host):
    return (DS, "daemonset/runtime-guard-agent-" + host[-1]) if host != "manager" else (OP, MANAGER)


def read_template(host):
    ns, target = get_resource(host)
    obj = json.loads(kub(f"-n {ns} get {target} -ojson"))
    return obj["metadata"]["uid"], obj["spec"]["template"]["spec"]


def retarget(host, old):
    new = copy.deepcopy(old)
    c = new["containers"][0]
    manager = host == "manager"
    require(c["image"] == BASE["manager" if manager else "agent"], "unexpected baseline image")
    digest, = [v for v in c["env"] if v["name"] == "AGENT_IMAGE_DIGEST"]
    digest["value"] = AGENT
    if not manager:
        require(new["nodeSelector"]["kubernetes.io/hostname"] == host, "unexpected placement")
        c["image"] = AGENT
        c["args"] = list(FLAGS)
        c["env"] = [v for v in c["env"] if v["name"] != "AGENT_SIGNING_KEY_HEX"]
        c["env"].append(dict(name="RG_S_GATE", value="required"))
        for name, mount, src in [("rg-identity", "/rg-identity", IDENTITY), ("rg-gate", SOCK, SOCK)]:
            c["volumeMounts"].append(dict(name=name, mountPath=mount))
            new["volumes"].append(dict(name=name, hostPath=dict(path=src, type="Directory")))
    return new


def switch(host, snapshot, restore=False):
    ns, target = get_resource(host)
    uid, live = read_template(host)
    old = snapshot["template"]
    new = retarget(host, old)
    require(uid == snapshot["uid"] and live in (old, new), "unexpected concurrent template change")
    desired = old if restore else new
    if live != desired:
        patch = [dict(op="test", path="/metadata/uid", value=uid),
                 dict(op="test", path="/spec/template/spec", value=live),
                 dict(op="replace", path="/spec/template/spec", value=desired)]
        kub(f"-n {ns} patch {target} --type=json --patch-file=/dev/stdin", body=encode(patch))
    kub(f"-n {ns} rollout status {target} --timeout=95s", timeout=110)
    require(read_template(host) == (uid, desired), "template verification failed")
    return dict(uid=uid, sha256=sha(encode(desired)), original=sha(encode(old)))


def agent(host, expected=AGENT):
    pods = json.loads(kub(f"-n {DS} get pods --field-selector spec.nodeName={host} -ojson"))["items"]
    matches = [p for p in pods if p["metadata"]["name"].startswith("runtime-guard-agent-" + host[-1] + "-")
               and not p["metadata"].get("deletionTimestamp")]
    if len(matches) != 1:
        return None
    pod = matches[0]
    cs = pod["status"].get("containerStatuses", [])
    if not cs or not cs[0]["ready"] or cs[0].get("imageID") != expected:
        return None
    c = cs[0]
    return dict(uid=pod["metadata"]["uid"], pod=pod["metadata"]["name"], image=c["imageID"],
                container=c["containerID"], restarts=c["restartCount"], ready=True)


def manager():
    lease = json.loads(kub(f"-n {OP} get lease a63b8c7f.imperium.io -ojson"))
    leader = lease["spec"].get("holderIdentity", "").split("_")[0]
    for p in json.loads(kub(f"-n {OP} get pods -ojson"))["items"]:
        if p["metadata"]["name"] != leader or p["metadata"].get("deletionTimestamp"):
            continue
        cs = p["status"].get("containerStatuses", [])
        if (cs and cs[0]["ready"] and cs[0]["imageID"] == BASE["manager"]
                and b"Starting workers" in kub(f"-n {OP} logs {leader} --tail=-1")):
            return dict(uid=p["metadata"]["uid"], pod=leader, image=cs[0]["imageID"])
    return None


def load_agent(host):
    ctr = "sudo -n ctr -n k8s.io images"

    def refs():
        lines = ssh(host, ctr + " ls").decode().splitlines()[1:]
        return {parts[0]: parts[2] for parts in map(str.split, lines) if len(parts) >= 3}

    existing = refs()
    require(existing.get(OCI["tag"], OCI["digest"]) == OCI["digest"], "agent tag collision")
    if existing.get(AGENT) != OCI["digest"]:
        raw = (BUILD / "revision.oci.tar").read_bytes()
        require(sha(raw) == OCI["archive_sha256"], "agent OCI digest")
        ssh(host, ctr + " import --platform linux/amd64 --digests -", body=raw, timeout=240)
        imported = refs()
        require(imported.get(OCI["tag"]) == OCI["digest"], "agent manifest digest")
        if AGENT not in imported:
            ssh(host, ctr + " tag " + OCI["tag"] + " " + AGENT)
    images = json.loads(ssh(host, "sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json"))
    digests = {s for i in images["images"] for s in (i.get("repoDigests") or [])}
    require({AGENT, BASE["busybox"]} <= digests, "agent or BusyBox not in local image store")
    return dict(image=AGENT, busybox=BASE["busybox"], initial_refs=[r for r in (AGENT, OCI["tag"]) if r in existing])


def hooks(host, extended):
    def bpf(args):
        return json.loads(ssh(host, "sudo -n /usr/sbin/bpftool -j " + args))

    live = {x["prog_id"] for x in bpf("link show") if x.get("attach_type") == "lsm_mac"}
    progs = [x for x in bpf("prog show") if x["id"] in live and x.get("name") in EXTENDED]
    wanted = EXTENDED if extended else CORE
    if len(progs) != len(wanted) or {x["name"] for x in progs} != wanted:
        return None
    linked = {i for x in progs for i in x["map_ids"]}
    maps = {m["name"]: m for m in bpf("map show") if m["id"] in linked}
    if not {"exec_rules", "file_rules", "net_rules", "cgroup_configs", "events", "event_counters"} <= set(maps):
        return None
    for name in ("exec_rules", "file_rules", "net_rules"):
        if bpf("map dump id " + str(maps[name]["id"])):
            return None
    return dict(hooks={x["name"]: x["id"] for x in progs},
                maps={k: dict(id=m["id"], capacity=m["max_entries"]) for k, m in maps.items()})


def baseline(host):
    """Recheck the agent and its maps together after an asynchronous VM boot."""
    snapshot = agent(host, BASE["agent"])
    if not snapshot:
        return None
    observed = hooks(host, False)
    if observed and agent(host, BASE["agent"]) == snapshot:
        return dict(original_agent=snapshot, original_maps=observed)
    return None


def inspect_worker(host):
    n = wait(lambda: node(host), "worker readiness")
    require(n["cpu"] == 8, "eight vCPU required")
    info = ssh(host, "hostname -s; cat /proc/sys/kernel/random/boot_id; nproc; "
               "timedatectl show -p NTPSynchronized --value; stat -fc %T /sys/fs/cgroup; "
               f"sudo -n stat -c '%u %a %s' {IDENTITY}/seed; sudo -n cat {IDENTITY}/public.hex").decode().splitlines()
    require(info == [host, n["boot"], "8", "yes", "cgroup2fs", "0 600 32", PINS[host]],
            "worker identity, clock or CPU mismatch")
    ssh(host, "sudo -n test ! -e /opt/rg-s && sudo -n test ! -e /run/rg-s")
    n.update(public_pin=PINS[host], ntp=True,
             kubelet_sha256=ssh(host, "sudo -n sha256sum /var/lib/kubelet/config.yaml").decode().split()[0],
             **wait(lambda: baseline(host), "baseline agent, three hooks and empty maps", 265))
    return n


def initialize(host, owner):
    # Both paths were checked at enrollment. mkdir deliberately fails on a race.
    ssh(host, f"sudo -n mkdir -m 700 {ROOT} && "
              f"printf '%s\\n' {owner} | sudo -n tee {ROOT}/owner >/dev/null && "
              f"sudo -n mkdir -m 700 {SOCK}")
    for path, dest in [(HERE / "host.py", "host.py"), (HERE / "runtime.py", "runtime"),
                       (HOOK, "startup-hook")]:
        send(host, path, ROOT + "/" + dest, root=True)
    return json.loads(ssh(host, "sudo -n python3 -B /opt/rg-s/host.py install", timeout=160))


def setup(workers, private, out):
    scope(workers)
    private, out = Path(private), Path(out)
    state = private / "setup-private.json"
    require(not state.exists(), "reservation is not fresh")
    require(sha(HOOK.read_bytes()) == HOOK_SHA, "startup hook build")
    require(len(set(PINS.values())) == 2, "worker signing keys must differ")
    require(kub("get --raw=/readyz").strip() == b"ok", "API not ready")
    idle(workers)
    require(not kub("get runtimeclass rgstartup --ignore-not-found -o name").strip(),
            "another runtime already present")
    before = {h: inspect_worker(h) for h in workers}
    owner = secrets.token_hex(16)
    templates = {}
    for h in ["manager", *workers]:
        uid, original = read_template(h)
        retarget(h, original)
        templates[h] = dict(uid=uid, template=original)
    save(state, dict(owner=owner, workers=before, templates=templates))
    (private / "staging").touch()
    report = dict(workers=before, runtime={}, images={}, templates={}, agents={}, maps={},
                  flags=FLAGS, hook_sha256=HOOK_SHA, utc_ns=time.time_ns())
    for h in workers:
        (private / "progress").touch()
        report["images"][h] = load_agent(h)
        report["runtime"][h] = initialize(h, owner)
        log(out / "setup.jsonl", host=h, runtime=report["runtime"][h], images=report["images"][h])
    rc = dict(apiVersion="node.k8s.io/v1", kind="RuntimeClass", handler=RC,
              metadata=dict(name=RC, labels={"rg-e9-owner": owner}))
    if len(workers) == 1:
        rc["scheduling"] = dict(nodeSelector={"kubernetes.io/hostname": A})
    kub("create -f -", body=encode(rc))
    for h in ["manager", *workers]:
        report["templates"][h] = switch(h, templates[h])
        (private / "progress").touch()
    report["manager"] = wait(manager, "manager election")
    for h in workers:
        identity = wait(lambda: agent(h), "agent readiness")
        require(identity["restarts"] == 0, "agent restarted at startup")
        report["agents"][h] = identity
        report["maps"][h] = wait(lambda: hooks(h, True), "six active hooks and empty tables", 55)
        require(report["maps"][h]["maps"]["events"]["capacity"] == 1048576, "ring capacity")
        ssh(h, "sudo -n test -S /run/rg-s/agent.sock")
        check = wait(lambda: node(h), "restored readiness")
        require(check["boot"] == before[h]["boot"], "worker reboot")
        log(out / "setup.jsonl", host=h, agent=identity, maps=report["maps"][h])
    save(out / "setup.json", report)
    return report


def snapshot(workers, private):
    scope(workers)
    state = json.loads((private / "setup-private.json").read_bytes())
    require(set(state["workers"]) == set(workers), "reservation scope mismatch")
    require(re.fullmatch("[0-9a-f]{32}", state["owner"]), "reservation ID")
    return state


def apply_limit(host, n, state, out):
    initial = state["workers"][host]
    current = wait(lambda: node(host), "worker offline")
    require(current["uid"] == initial["uid"] and current["boot"] == initial["boot"],
            "worker changed during reservation")
    argv = [host, state["owner"], str(n), str(initial["pods"]), initial["kubelet_sha256"]]
    record = json.loads(ssh(host, "sudo -n python3 -B - " + " ".join(argv),
                            body=(HERE / "kubelet_limit.py").read_bytes(), timeout=165))
    log(out / "limits.jsonl", change=record)
    observed = wait(lambda: node(host, n), "maxPods not effective", 125)
    require(observed["boot"] == initial["boot"], "worker reboot at capacity change")
    log(out / "limits.jsonl", host=host, observed=observed)
    return record


def limit(workers, n, private, out):
    private, out = Path(private), Path(out)
    state = snapshot(workers, private)
    require(n in (110, 250), "unsupported maxPods")
    idle(workers)
    result = {}
    for h in workers:
        if node(h, n):
            log(out / "limits.jsonl", host=h, requested=n, observed=node(h, n), changed=False)
            continue
        result[h] = apply_limit(h, n, state, out)
        enrolled = json.loads((out / "setup.json").read_bytes())["agents"][h]
        require(wait(lambda: agent(h), "agent after kubelet restart") == enrolled, "agent changed")
        require(wait(lambda: hooks(h, True), "links after kubelet restart"), "missing hooks")
    return result


def restore_host(host, state, out):
    result = {}
    s = ssh(host, "if sudo -n test -e /opt/rg-s; then sudo -n cat /opt/rg-s/owner; fi").decode().strip()
    if not s:
        return dict(staged=False)
    require(s == state["owner"], "host enrollment mismatch")
    initial = state["workers"][host]
    result["limit"] = apply_limit(host, initial["pods"], state, out)
    require(result["limit"]["after"] == initial["kubelet_sha256"], "kubelet restoration digest")
    if ssh(host, "if sudo -n test -f /opt/rg-s/host.py; then echo installed; fi").strip():
        # Run the local, pinned helper even if staging was interrupted during a transfer.
        result["runtime"] = json.loads(ssh(host, "sudo -n python3 -B - restore",
                                           body=(HERE / "host.py").read_bytes(), timeout=160))
    result["socket"] = json.loads(ssh(host, "sudo -n python3 -B -", body=(HERE / "socket_check.py").read_bytes()))
    invocations = ssh(host, "if sudo -n test -f /opt/rg-s/invocations.jsonl; then sudo -n cat /opt/rg-s/invocations.jsonl; fi")
    if invocations:
        (out / (host + "-invocations.jsonl")).write_bytes(invocations)
    cleanup = """
from pathlib import Path
import sys
root = Path('/opt/rg-s')
sock = Path('/run/rg-s')
if root.is_symlink() or (root/'owner').read_text().strip() != sys.argv[1]:
    raise RuntimeError('ownership changed')
allowed = {'host.py', 'initial.toml', 'staged.toml', 'initial-kubelet.yaml', 'startup-hook',
           'runtime', 'invocations.jsonl', 'owner'}
if any(p.name not in allowed or p.is_symlink() or not p.is_file() for p in root.iterdir()):
    raise RuntimeError('unexpected runtime files')
if sock.exists():
    sock.rmdir()
for name in sorted(allowed - {'owner'}):
    (root/name).unlink(missing_ok=True)
(root/'owner').unlink()
root.rmdir()
"""
    ssh(host, "sudo -n python3 -I - " + state["owner"], body=cleanup.encode())
    ssh(host, "sudo -n test ! -e /opt/rg-s && sudo -n test ! -e /run/rg-s")
    result["clean"] = True
    return result


def restore(workers, private, out):
    private, out = Path(private), Path(out)
    scope(workers)
    if not (private / "setup-private.json").exists():
        return dict(staged=False)
    state = snapshot(workers, private)
    idle(workers)
    result = dict(templates={}, workers={}, errors={})
    errors = []

    def step(name, fn):
        try:
            value = fn()
            log(out / "restore.jsonl", step=name, value=value)
            return value
        except Exception as exc:
            result["errors"][name] = type(exc).__name__
            log(out / "restore.jsonl", step=name, error=type(exc).__name__)
            errors.append(exc)
            return None

    def drop_class():
        body = kub("get runtimeclass rgstartup --ignore-not-found -ojson")
        if body.strip():
            obj = json.loads(body)
            require(obj["metadata"]["labels"]["rg-e9-owner"] == state["owner"] and obj["handler"] == RC,
                    "foreign runtime class")
            kub("delete runtimeclass -l rg-e9-owner=" + state["owner"] + " --timeout=45s")
        require(not kub("get runtimeclass rgstartup --ignore-not-found -o name").strip(), "runtime class remains")
        return True

    result["runtimeclass_removed"] = step("runtimeclass", drop_class)
    for h in [*workers, "manager"]:
        result["templates"][h] = step("template-" + h, lambda: switch(h, state["templates"][h], True))
    for h in workers:
        if result["templates"][h]:
            result["workers"][h] = step("restore-" + h, lambda: restore_host(h, state, out))
            step("baseline-" + h, lambda: wait(lambda: agent(h, BASE["agent"]), "baseline agent missing"))
            step("maps-" + h, lambda: wait(lambda: hooks(h, False), "baseline maps", 45))
    step("manager", lambda: wait(manager, "baseline manager election", 60))
    result.update(complete=not errors, utc_ns=time.time_ns())
    save(out / "restored.json", result)
    if errors:
        raise errors[0]
    return result
